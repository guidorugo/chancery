"""SoftHSM / PKCS#11 key backend (A1).

The CA private key lives inside a PKCS#11 token and never enters Python memory.
pyca/cryptography cannot sign with a PKCS#11 key (its builders type-check the
key object), so we reproduce pyca's exact DER a different way:

  1. pyca builds and signs the object with a *throwaway* key of the same
     algorithm. The TBS (to-be-signed) bytes are independent of *which* key
     signs — they depend only on the signature AlgorithmIdentifier
     (sha256WithRSAEncryption / ecdsa-with-SHA256), which the same-algorithm
     throwaway reproduces exactly.
  2. the token signs those TBS bytes with the CA's real key.
  3. asn1crypto reassembles the object with the token's signature swapped in.

Because RSA PKCS#1 v1.5 is deterministic, the DER produced here is
byte-identical to what the software backend produced from the same key — the
differential test in tests/test_softhsm.py asserts exactly that.

Certificates and CRLs use the throwaway TBS-swap above. OCSP is different: pyca
refuses to sign an OCSP response when the signing key differs from the responder
certificate, so the response is assembled directly with asn1crypto. To reproduce
pyca's exact CertID, the CertID is lifted from a throwaway pyca OCSP *request*
rather than recomputed. Covers RSA, EC and EdDSA for certificates, CRLs, OCSP, and CA key
generation/import.

Ed25519 / Ed448 (F5, 2.20.0): the token holds a CKK_EC_EDWARDS key (CKA_EC_PARAMS
= the curve OID, 1.3.101.112 / 1.3.101.113) and signs the raw TBS bytes with
CKM_EDDSA — no digest, exactly like pyca's `sign(key, None)`. EdDSA is
deterministic, so certificates and CRLs are byte-identical to the software
backend, like RSA. The throwaway key is cached per algorithm for the process
(G5-2), and both objects of a generated pair carry the SKI as CKA_ID.

Post-quantum (F23, 3.9.0): no SoftHSM release implements an ML-DSA / ML-KEM
mechanism, so with a released module a post-quantum CA key is refused here at
generation, import and migration (`supports_key_type`). Issuing *for* a
post-quantum subject key is unaffected: the TBS bytes are reused as pyca wrote
them, whatever key they describe.

ML-DSA in the token — EXPERIMENTAL BRANCH `experimental/softhsm-ml-dsa`, written
with an AI coding assistant; not part of any Chancery release. SoftHSM's
unreleased `main` branch implements PKCS#11 3.2 ML-DSA; the image of this branch
builds it from a pinned commit (see the Dockerfile). Where the token's mechanism
list has CKM_ML_DSA_KEY_PAIR_GEN and CKM_ML_DSA (`ml_dsa_available` — the
library version is 2.7 either way and says nothing), this backend

  * generates a CKK_ML_DSA key pair in the token (CKA_PARAMETER_SET on the public
    template selects ML-DSA-44 / -65 / -87; the private key is non-extractable),
  * signs the TBS bytes with CKM_ML_DSA and no mechanism parameter: pure ML-DSA
    over the message itself with an empty context, which is what RFC 9881 puts
    into X.509 and what pyca's `sign(key, None)` does. The 2420 / 3309 /
    4627-byte result is the signatureValue as it stands,
  * uses a throwaway ML-DSA key of the same parameter set for the TBS, exactly
    like the other algorithms.

ML-DSA signing is hedged (randomised) in the token and in pyca alike, so there is
no byte parity to assert; the tests compare the TBS bytes and verify the
signature, as they do for ECDSA. Not possible, and refused with the reason:
importing an existing ML-DSA key (`import_ca_key`, hence `keys migrate-to-hsm`)
— C_CreateObject wants the expanded private key, pyca hands out the seed only.
"""
import logging
import threading
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
from cryptography.x509 import ocsp

from asn1crypto import x509 as asn1_x509, crl as asn1_crl, ocsp as asn1_ocsp
from asn1crypto import algos, core

from flask import current_app

from .base import KeyBackend, OcspResponseSpec
from . import pkcs11_session
from .. import pqc
from ..crypto_utils import hash_for_key, signature_hash_name

logger = logging.getLogger(__name__)


# NIST curve name (asn1crypto NamedCurve) and pyca curve class by key size.
_EC_CURVE_NAME = {256: "secp256r1", 384: "secp384r1", 521: "secp521r1"}
_EC_CURVE_BY_SIZE = {256: ec.SECP256R1, 384: ec.SECP384R1, 521: ec.SECP521R1}
# Edwards curves: PKCS#11 v3 CKA_EC_PARAMS is the curve's OID (SoftHSM also
# accepts the PrintableString form); pyca classes for the raw point/scalar.
_ED = {
    "ED25519": {"oid": "1.3.101.112", "public": ed25519.Ed25519PublicKey,
                "private": ed25519.Ed25519PrivateKey, "alg": "ed25519"},
    "ED448": {"oid": "1.3.101.113", "public": ed448.Ed448PublicKey,
              "private": ed448.Ed448PrivateKey, "alg": "ed448"},
}

# Experimental branch: python-pkcs11's name (pkcs11.mechanisms.MLDSAParameterSet)
# for each ML-DSA key type, and what each PKCS#11 module answered about ML-DSA
# (module path -> bool). A module's mechanism list cannot change while a process
# runs, so one question per process is enough; "could not ask" is never stored.
_ML_DSA_PARAMETER_SET = {"ML-DSA-44": "ML_DSA_44", "ML-DSA-65": "ML_DSA_65", "ML-DSA-87": "ML_DSA_87"}
_ml_dsa_seen = {}

# G5-2: one throwaway key per algorithm per process (generating an RSA-2048
# key for every signature was the dominant cost of the HSM path).
_throwaway_cache = {}
_throwaway_lock = threading.Lock()


class Pkcs11Backend(KeyBackend):
    name = "softhsm"
    keeps_keys_outside_the_row = True

    # -- helpers -------------------------------------------------------------
    def supports_key_type(self, key_type) -> bool:
        if pqc.hsm_capable(key_type):
            return True
        # Experimental branch: an ML-DSA key, when the module in use can hold one.
        return pqc.is_signature(key_type) and self.ml_dsa_available()

    def supports_key_import(self, key_type) -> bool:
        # The token generates ML-DSA keys but cannot take an existing one.
        return pqc.hsm_capable(key_type)

    @staticmethod
    def ml_dsa_available() -> bool:
        """Whether the PKCS#11 module in use generates and signs with ML-DSA keys.

        Asked of the token's mechanism list, once per process and module. The
        library is not even loaded while the HSM backend is not configured
        (no module file or no user PIN): the answer is then False, and a caller
        without a token still gets its refusal before any session is opened.
        """
        import os
        try:
            cfg = current_app.config
        except RuntimeError:
            return False
        module = cfg.get("PKCS11_MODULE")
        if not module or not cfg.get("PKCS11_USER_PIN") or not os.path.exists(module):
            return False
        seen = _ml_dsa_seen.get(module)
        if seen is None:
            from pkcs11 import Mechanism
            try:
                wanted = {Mechanism.ML_DSA_KEY_PAIR_GEN, Mechanism.ML_DSA}
                seen = wanted <= pkcs11_session.mechanisms()
            except Exception:
                # no token yet, an old python-pkcs11 without the names, ...: not an
                # answer, so it is asked again next time
                logger.debug("PKCS#11: could not read the mechanism list", exc_info=True)
                return False
            _ml_dsa_seen[module] = seen
        return seen

    def _refuse_unsupported(self, key_type):
        if not self.supports_key_type(key_type):
            raise ValueError(pqc.HSM_REFUSAL.format(key_type=key_type))

    def _ca_key_info(self, ca):
        """('RSA', None), ('EC', curve), ('ED25519', None), ('ED448', None) or
        ('ML-DSA-65', None) from the CA's key_type/key_size columns — not the
        certificate, which does not yet exist while a root CA is being self-signed."""
        if ca.key_type == "RSA":
            return "RSA", None
        if ca.key_type in _ED:
            return ca.key_type, None
        if pqc.is_signature(ca.key_type):
            # Experimental branch. A CA whose ML-DSA key was created in the token
            # and that now runs on a module without the mechanism (a release
            # image) gets the reason here instead of a PKCS#11 error.
            self._refuse_unsupported(ca.key_type)
            return ca.key_type, None
        if ca.key_type == "EC":
            # HSM-1: fail with a clear error (not a raw KeyError) for an EC curve
            # the backend doesn't support — otherwise `keys migrate-to-hsm` would
            # scrub the software key and then brick the CA on first sign.
            curve_cls = _EC_CURVE_BY_SIZE.get(ca.key_size)
            if curve_cls is None:
                raise ValueError(
                    f"EC key on an unsupported curve (size {ca.key_size}); the HSM "
                    "backend supports P-256, P-384, and P-521 only.")
            return "EC", curve_cls()
        self._refuse_unsupported(ca.key_type)
        raise ValueError("Unsupported CA key type for the HSM backend.")

    def _throwaway_key(self, ca):
        """A same-algorithm key pyca can sign with; only the TBS it produces is
        used (the token's signature replaces its own). Cached per algorithm."""
        key_type, curve = self._ca_key_info(ca)
        cache_key = (key_type, curve.name if curve is not None else None)
        with _throwaway_lock:
            key = _throwaway_cache.get(cache_key)
            if key is None:
                if key_type == "RSA":
                    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                elif key_type in _ED:
                    key = _ED[key_type]["private"].generate()
                elif pqc.is_signature(key_type):
                    key = pqc.generate(key_type)  # the same ML-DSA parameter set
                else:
                    key = ec.generate_private_key(curve)
                _throwaway_cache[cache_key] = key
            return key

    def _hash_name(self, ca):
        """"sha256"/"sha384"/"sha512" (or None for EdDSA) for this CA under the
        configured SIGNATURE_HASH_POLICY (F6) — from the key columns, so it
        also works while a root is being self-signed."""
        return signature_hash_name(ca.key_type, ca.key_size)

    def _hsm_sign(self, tbs_bytes, ca):
        """Sign TBS bytes inside the token; return the X.509 signatureValue.

        We sign with the single-part RSA mechanism (SHA{n}_RSA_PKCS) but the
        *raw* EC mechanism over our own digest: SoftHSM (and many hardware
        tokens) implement only CKM_ECDSA, not CKM_ECDSA_SHA{n}. The digest is
        the one the policy assigns to the key (F6), the same the software
        backend uses, so the output stays equivalent.
        """
        from pkcs11.exceptions import NoSuchKey

        key_type, _curve = self._ca_key_info(ca)
        hash_name = self._hash_name(ca)
        try:
            return self._sign_in_token(tbs_bytes, ca.key_label, key_type, hash_name)
        except NoSuchKey:
            # Another process may have created the key after this one last read
            # the token (pkcs11_session.resync explains how SoftHSM gets there):
            # read the token again and look once more.
            logger.warning("PKCS#11: no key labelled %s in this process's view of "
                           "the token; reading the token again", ca.key_label)
            pkcs11_session.resync()
            return self._sign_in_token(tbs_bytes, ca.key_label, key_type, hash_name)

    @staticmethod
    def _sign_in_token(tbs_bytes, label, key_type, hash_name):
        import hashlib
        from pkcs11 import ObjectClass, Mechanism
        from pkcs11.util.ec import encode_ecdsa_signature

        with pkcs11_session.session_scope() as session:
            priv = session.get_key(
                object_class=ObjectClass.PRIVATE_KEY, label=label
            )
            if key_type == "RSA":
                # SHA{n}_RSA_PKCS hashes and signs; the result is the PKCS#1 v1.5
                # signatureValue directly.
                mechanism = {"sha256": Mechanism.SHA256_RSA_PKCS, "sha384": Mechanism.SHA384_RSA_PKCS,
                             "sha512": Mechanism.SHA512_RSA_PKCS}[hash_name]
                return priv.sign(tbs_bytes, mechanism=mechanism)
            if key_type in _ED:
                # Pure EdDSA over the raw message: the 64/114-byte result IS the
                # signatureValue (no DER wrapping, no separate digest).
                return priv.sign(tbs_bytes, mechanism=Mechanism.EDDSA)
            if pqc.is_signature(key_type):
                # Experimental branch. Pure ML-DSA over the message itself, empty
                # context (no mechanism parameter), as RFC 9881 has it in X.509;
                # the result is the signatureValue. Hedged, so never the same twice.
                return priv.sign(tbs_bytes, mechanism=Mechanism.ML_DSA)
            # Raw ECDSA over the digest returns r||s; wrap it in the DER
            # Ecdsa-Sig-Value X.509 wants.
            digest = hashlib.new(hash_name, tbs_bytes).digest()
            raw = priv.sign(digest, mechanism=Mechanism.ECDSA)
            return encode_ecdsa_signature(raw)

    def _reassemble(self, asn1_obj, tbs_field, sig_field, ca):
        """Return DER of asn1_obj with its signature replaced by the token's,
        computed over the (unchanged) TBS bytes. The TBS is signer-independent,
        so this reproduces pyca's exact encoding."""
        tbs = asn1_obj[tbs_field]
        signature = self._hsm_sign(tbs.dump(), ca)
        return asn1_obj.__class__({
            tbs_field: tbs,
            "signature_algorithm": asn1_obj["signature_algorithm"],
            sig_field: signature,
        }).dump()

    def _sig_alg_name(self, ca):
        key_type, _ = self._ca_key_info(ca)
        if key_type in _ED:
            return _ED[key_type]["alg"]  # ed25519 / ed448: no parameters, no digest
        if pqc.is_signature(key_type):
            # asn1crypto has no name for id-ml-dsa-*; the dotted OID is accepted and,
            # as RFC 9881 requires, encoded without parameters.
            return pqc.ML_DSA[key_type]["oid"]
        return f"{self._hash_name(ca)}_{'rsa' if key_type == 'RSA' else 'ecdsa'}"

    @staticmethod
    def _gtime(dt):
        """DER GeneralizedTime in UTC with whole-second precision (RFC 5280
        profile: no fractional seconds, trailing 'Z'). pyca truncates the same
        way, so this keeps output byte-compatible."""
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return core.GeneralizedTime(dt.astimezone(timezone.utc).replace(microsecond=0))

    def _ocsp_cert_status(self, spec):
        status = spec.cert_status
        if status == ocsp.OCSPCertStatus.GOOD:
            return asn1_ocsp.CertStatus(name="good", value=core.Null())
        if status == ocsp.OCSPCertStatus.REVOKED:
            revoked = {"revocation_time": self._gtime(spec.revocation_time)}
            if spec.revocation_reason is not None:
                revoked["revocation_reason"] = spec.revocation_reason.name
            return asn1_ocsp.CertStatus(
                name="revoked", value=asn1_ocsp.RevokedInfo(revoked)
            )
        return asn1_ocsp.CertStatus(name="unknown", value=core.Null())

    # -- key lifecycle -------------------------------------------------------
    @staticmethod
    def _refuse_taken_label(session, label):
        """Search the token for `label` before an object is created under it.

        Labels are generated to be unique, so the refusal is a backstop (two
        objects with one label would make every later lookup ambiguous). The
        search itself is what must not be dropped: it is the only thing that
        makes SoftHSM load what other processes have created, and it has to
        happen before this process creates anything (pkcs11_session.resync)."""
        from pkcs11 import Attribute
        if list(session.get_objects({Attribute.LABEL: label})):
            raise ValueError(f"The HSM token already holds an object labelled {label!r}.")

    def generate_ca_key(self, key_type, key_size, *, label, secret=None):
        from pkcs11 import KeyType, Attribute
        from pkcs11.util.ec import encode_named_curve_parameters

        self._refuse_unsupported(key_type)  # F23: before a session is even opened
        with pkcs11_session.session_scope() as session:
            self._refuse_taken_label(session, label)
            if key_type == "RSA":
                pub, _priv = session.generate_keypair(
                    KeyType.RSA, key_size, store=True, label=label,
                    id=label.encode()[:32],
                    private_template={
                        Attribute.TOKEN: True, Attribute.PRIVATE: True,
                        Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False,
                        Attribute.SIGN: True,
                    },
                    public_template={Attribute.TOKEN: True, Attribute.VERIFY: True},
                )
                n = int.from_bytes(pub[Attribute.MODULUS], "big")
                e = int.from_bytes(pub[Attribute.PUBLIC_EXPONENT], "big")
                public_key = rsa.RSAPublicNumbers(e, n).public_key()
            elif key_type == "EC":
                params = encode_named_curve_parameters(_EC_CURVE_NAME[key_size])
                pub, _priv = session.generate_keypair(
                    KeyType.EC, key_size, store=True, label=label,
                    id=label.encode()[:32],
                    private_template={
                        Attribute.TOKEN: True, Attribute.PRIVATE: True,
                        Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False,
                        Attribute.SIGN: True,
                    },
                    public_template={
                        Attribute.TOKEN: True, Attribute.VERIFY: True,
                        Attribute.EC_PARAMS: params,
                    },
                )
                from pkcs11.util.ec import encode_ec_public_key
                spki = encode_ec_public_key(pub)
                public_key = serialization.load_der_public_key(spki)
            elif key_type in _ED:
                params = core.ObjectIdentifier(_ED[key_type]["oid"]).dump()
                pub, _priv = session.generate_keypair(
                    KeyType.EC_EDWARDS, store=True, label=label,
                    id=label.encode()[:32],
                    private_template={
                        Attribute.TOKEN: True, Attribute.PRIVATE: True,
                        Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False,
                        Attribute.SIGN: True,
                    },
                    public_template={
                        Attribute.TOKEN: True, Attribute.VERIFY: True,
                        Attribute.EC_PARAMS: params,
                    },
                )
                # CKA_EC_POINT is a DER OCTET STRING wrapping the raw point.
                point = pub[Attribute.EC_POINT]
                try:
                    raw = core.OctetString.load(point).native
                except Exception:
                    raw = point
                public_key = _ED[key_type]["public"].from_public_bytes(raw)
            elif pqc.is_signature(key_type):
                # Experimental branch (reached only when the module has ML-DSA):
                # CKA_PARAMETER_SET on the public template chooses the parameter
                # set; CKA_VALUE of the public object is the raw public key.
                from pkcs11.mechanisms import MLDSAParameterSet
                pub, _priv = session.generate_keypair(
                    KeyType.ML_DSA, store=True, label=label,
                    id=label.encode()[:32],
                    private_template={
                        Attribute.TOKEN: True, Attribute.PRIVATE: True,
                        Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False,
                        Attribute.SIGN: True,
                    },
                    public_template={
                        Attribute.TOKEN: True, Attribute.VERIFY: True,
                        Attribute.PARAMETER_SET: getattr(
                            MLDSAParameterSet, _ML_DSA_PARAMETER_SET[key_type]),
                    },
                )
                public_key = pqc.ML_DSA[key_type]["public"].from_public_bytes(
                    bytes(pub[Attribute.VALUE]))
            else:
                raise ValueError(f"Unsupported key type: {key_type}")

            # Tag BOTH objects with the real SKI (CKA_ID) for interop/lookup —
            # a pair whose halves carry different IDs confuses other PKCS#11
            # clients (G5-2).
            try:
                ski = x509.SubjectKeyIdentifier.from_public_key(public_key).digest
                pub[Attribute.ID] = ski
                _priv[Attribute.ID] = ski
            except Exception:
                pass
        return public_key, label

    def import_ca_key(self, private_key, *, label, secret=None):
        from pkcs11 import Attribute
        from pkcs11.util.rsa import decode_rsa_private_key
        from pkcs11.util.ec import decode_ec_private_key

        pq_name = pqc.name_of(private_key)
        if pq_name is not None:
            # No module takes ML-KEM, and one without ML-DSA takes no ML-DSA key ...
            self._refuse_unsupported(pq_name)
            # ... and the one that has ML-DSA still cannot take an EXISTING key:
            # C_CreateObject wants the expanded private key (CKA_VALUE) and answers
            # CKR_TEMPLATE_INCOMPLETE for the seed alone, which is all pyca gives.
            raise ValueError(pqc.HSM_IMPORT_REFUSAL.format(key_type=pq_name))
        if isinstance(private_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
            from pkcs11 import KeyType, ObjectClass
            key_type = "ED25519" if isinstance(private_key, ed25519.Ed25519PrivateKey) else "ED448"
            template = {
                Attribute.CLASS: ObjectClass.PRIVATE_KEY,
                Attribute.KEY_TYPE: KeyType.EC_EDWARDS,
                Attribute.EC_PARAMS: core.ObjectIdentifier(_ED[key_type]["oid"]).dump(),
                Attribute.VALUE: private_key.private_bytes_raw(),
            }
        else:
            der = private_key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
            if isinstance(private_key, rsa.RSAPrivateKey):
                template = decode_rsa_private_key(der)
            elif isinstance(private_key, ec.EllipticCurvePrivateKey):
                template = decode_ec_private_key(der)
            else:
                raise ValueError("Unsupported key type for HSM import.")

        template[Attribute.TOKEN] = True
        template[Attribute.LABEL] = label
        template[Attribute.ID] = label.encode()[:32]
        template[Attribute.PRIVATE] = True
        template[Attribute.SENSITIVE] = True
        template[Attribute.EXTRACTABLE] = False  # one-way: cannot be pulled back out
        template[Attribute.SIGN] = True
        with pkcs11_session.session_scope() as session:
            self._refuse_taken_label(session, label)
            session.create_object(template)
        return label

    def destroy_key(self, label):
        """Remove every token object carrying `label` — cleanup after a failed
        migration (G13-1), and of the key generated for a CA that was then not
        created (3.11.3), so no orphaned private object stays in the token.
        Returns the number of objects destroyed."""
        from pkcs11 import Attribute
        with pkcs11_session.session_scope() as session:
            objects = list(session.get_objects({Attribute.LABEL: label}))
            for obj in objects:
                obj.destroy()
            return len(objects)

    def load_public_key(self, ca):
        return x509.load_pem_x509_certificate(ca.certificate_pem.encode()).public_key()

    def verify_signing_key(self, ca):
        """CORE-3: prove the token holds a usable signing key for this CA by
        signing a random nonce and verifying it against the CA certificate's
        public key. Raises on failure — `keys migrate-to-hsm` calls this BEFORE
        scrubbing the software copy, so a silent/partial import can't brick the CA.
        """
        import os
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, ec as _ec

        from ..crypto_utils import HASH_ALGORITHMS

        key_type, _ = self._ca_key_info(ca)
        public_key = self.load_public_key(ca)
        nonce = os.urandom(32)
        signature = self._hsm_sign(nonce, ca)  # signs digest(nonce) in the token (raw nonce for EdDSA / ML-DSA)
        if key_type in _ED or pqc.is_signature(key_type):
            public_key.verify(signature, nonce)
            return
        digest = HASH_ALGORITHMS[self._hash_name(ca)]()
        if key_type == "RSA":
            public_key.verify(signature, nonce, padding.PKCS1v15(), digest)
        else:
            public_key.verify(signature, nonce, _ec.ECDSA(digest))

    # -- signing -------------------------------------------------------------
    def sign_certificate(self, builder, ca, *, secret=None) -> bytes:
        throwaway = self._throwaway_key(ca)
        der = builder.sign(throwaway, hash_for_key(throwaway)).public_bytes(
            serialization.Encoding.DER)
        return self._reassemble(
            asn1_x509.Certificate.load(der), "tbs_certificate", "signature_value", ca)

    def sign_crl(self, builder, ca, *, secret=None) -> bytes:
        throwaway = self._throwaway_key(ca)
        der = builder.sign(throwaway, hash_for_key(throwaway)).public_bytes(
            serialization.Encoding.DER)
        return self._reassemble(
            asn1_crl.CertificateList.load(der), "tbs_cert_list", "signature", ca)

    def sign_ocsp(self, spec: OcspResponseSpec, ca, *, secret=None) -> bytes:
        # pyca refuses to sign an OCSP response when the signing key differs from
        # the responder cert, so assemble it with asn1crypto. To reproduce pyca's
        # exact CertID (issuer name/key hashes, request-mirrored hash algorithm),
        # lift it from a throwaway pyca OCSP *request* rather than recomputing.
        issuer = x509.load_der_x509_certificate(spec.issuer_cert_der)
        subject = x509.load_der_x509_certificate(spec.subject_cert_der)
        req = ocsp.OCSPRequestBuilder().add_certificate(
            subject, issuer, spec.algorithm).build()
        cert_id = asn1_ocsp.OCSPRequest.load(
            req.public_bytes(serialization.Encoding.DER)
        )["tbs_request"]["request_list"][0]["req_cert"]

        responder_key_hash = x509.SubjectKeyIdentifier.from_public_key(
            issuer.public_key()).digest

        response_data = asn1_ocsp.ResponseData({
            "responder_id": asn1_ocsp.ResponderId(
                name="by_key", value=responder_key_hash),
            "produced_at": self._gtime(datetime.now(timezone.utc)),
            "responses": [asn1_ocsp.SingleResponse({
                "cert_id": cert_id,
                "cert_status": self._ocsp_cert_status(spec),
                "this_update": self._gtime(spec.this_update),
                "next_update": self._gtime(spec.next_update),
            })],
        })
        signature = self._hsm_sign(response_data.dump(), ca)
        basic = asn1_ocsp.BasicOCSPResponse({
            "tbs_response_data": response_data,
            "signature_algorithm": algos.SignedDigestAlgorithm(
                {"algorithm": self._sig_alg_name(ca)}),
            "signature": signature,
        })
        return asn1_ocsp.OCSPResponse({
            "response_status": "successful",
            "response_bytes": asn1_ocsp.ResponseBytes({
                "response_type": "basic_ocsp_response",
                "response": basic,
            }),
        }).dump()

    # -- capabilities --------------------------------------------------------
    def can_export(self) -> bool:
        return False
