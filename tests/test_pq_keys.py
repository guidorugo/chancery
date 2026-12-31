"""F23: post-quantum key types — ML-DSA-44/65/87 wherever a signature key is
offered (CA, certificate, CSR, renewal, CRL, OCSP) and ML-KEM-768/1024 for
directly created certificates only. Software backend; what the PKCS#11 backend
does with them is in test_softhsm.py."""
import os
import re
from datetime import datetime, timedelta, timezone

import pytest
from asn1crypto import algos, core, keys as asn1_keys, pem as asn1_pem
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from app.models.audit_log import AuditLog
from app.models.ca import CertificateAuthority
from app.models.certificate import Certificate
from app.services import (ca_service, cert_service, crl_service, crypto_utils, csr_service,
                          ocsp_service, policy, pqc, profile_service)

PASSPHRASE = "test-passphrase"
JSON = {"Accept": "application/json"}
ML_DSA = (("ML-DSA-44", mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, SignatureAlgorithmOID.ML_DSA_44, 10496),
          ("ML-DSA-65", mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, SignatureAlgorithmOID.ML_DSA_65, 15616),
          ("ML-DSA-87", mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, SignatureAlgorithmOID.ML_DSA_87, 20736))
ML_KEM = (("ML-KEM-768", mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 9472),
          ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 12544))
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER
SPKI = serialization.PublicFormat.SubjectPublicKeyInfo
KU_BITS = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
           "key_agreement", "key_cert_sign", "crl_sign")


@pytest.fixture(autouse=True)
def _seed_profiles(app, db):
    with app.app_context():
        profile_service.ensure_builtins()


@pytest.fixture(autouse=True)
def _fresh_ocsp_caches():
    ocsp_service._response_cache.clear()
    with ocsp_service._responder_key_lock:
        ocsp_service._responder_key_cache.clear()
    yield
    ocsp_service._response_cache.clear()


def _root(name, key_type, key_size=0, **kw):
    return ca_service.create_root_ca(name=name, subject_attrs={"CN": name}, key_type=key_type,
                                     key_size=key_size, validity_days=3650, passphrase=PASSPHRASE, **kw)


def _leaf(ca, cn, key_type, key_size=0, **kw):
    return cert_service.create_certificate(ca, {"CN": cn}, [cn], 90, PASSPHRASE,
                                           key_type=key_type, key_size=key_size, **kw)


def _x(model):
    return x509.load_pem_x509_certificate(model.certificate_pem.encode())


def _usages(cert):
    """The Key Usage bits a certificate asserts, as a set of names."""
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku.critical
    return {bit for bit in KU_BITS if getattr(ku.value, bit)}


def _spki(key):
    return key.public_key().public_bytes(DER, SPKI)


def _tlv(tag, content):
    """One DER element — enough ASN.1 to forge the objects no library builds."""
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def _unknown_algorithm(der, key):
    """`der` (a CSR or certificate for the Ed25519 `key`) with the key's
    algorithm OID rewritten to one no library knows (1.3.101.114) — what an
    SLH-DSA or ML-KEM-512 object looks like to pyca: it parses, but
    `public_key()` raises UnsupportedAlgorithm."""
    spki = _spki(key)
    patched = spki.replace(bytes.fromhex("06032b6570"), bytes.fromhex("06032b6572"))
    assert patched != spki and der.count(spki) == 1
    return der.replace(spki, patched)


def _self_signed_ca(key, cn, sign_with=None, algorithm=None, public_key=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    public_key = public_key or key.public_key()
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(public_key)
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .sign(sign_with or key, algorithm))


def _pkcs8(key, inner):
    """PKCS#8 PEM for `key`'s algorithm with `inner` as the privateKey OCTET
    STRING contents — the RFC 9881 forms OpenSSL writes and pyca does not read."""
    oid = pqc.ML_DSA[pqc.name_of(key)]["oid"]
    info = _tlv(0x30, _tlv(0x02, b"\x00") + _tlv(0x30, core.ObjectIdentifier(oid).dump()) + _tlv(0x04, inner))
    return asn1_pem.armor("PRIVATE KEY", info)


def _encrypt_pkcs8(key_pem, password):
    """`key_pem` (any PKCS#8 "PRIVATE KEY") as an "ENCRYPTED PRIVATE KEY":
    PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC — what `openssl pkey -aes256` writes.
    pyca only encrypts keys it can serialise itself, hence by hand."""
    der = asn1_pem.unarmor(key_pem)[2]
    salt, iv = os.urandom(16), os.urandom(16)
    kek = PBKDF2HMAC(hashes.SHA256(), 32, salt, 2048).derive(password)
    padder = sym_padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(kek), modes.CBC(iv)).encryptor()
    data = encryptor.update(padder.update(der) + padder.finalize()) + encryptor.finalize()
    info = asn1_keys.EncryptedPrivateKeyInfo({
        "encryption_algorithm": {"algorithm": "pbes2", "parameters": {
            "key_derivation_func": {"algorithm": "pbkdf2", "parameters": {
                "salt": algos.Pbkdf2Salt(name="specified", value=salt), "iteration_count": 2048,
                "prf": {"algorithm": "sha256", "parameters": core.Null()}}},
            "encryption_scheme": {"algorithm": "aes256_cbc", "parameters": iv}}},
        "encrypted_data": data})
    return asn1_pem.armor("ENCRYPTED PRIVATE KEY", info.dump())


# ---------------------------------------------------------------------------
# helpers / policy
# ---------------------------------------------------------------------------

class TestHelpers:
    def test_key_type_lists(self):
        assert crypto_utils.KEY_TYPES == ("RSA", "EC", "ED25519", "ED448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
        assert crypto_utils.KEM_KEY_TYPES == ("ML-KEM-768", "ML-KEM-1024")
        assert crypto_utils.CERTIFICATE_KEY_TYPES == crypto_utils.KEY_TYPES + crypto_utils.KEM_KEY_TYPES
        assert profile_service.KEY_TYPES == crypto_utils.CERTIFICATE_KEY_TYPES
        # the models' columns hold the longest name
        longest = max(len(t) for t in crypto_utils.CERTIFICATE_KEY_TYPES)
        assert CertificateAuthority.key_type.type.length >= longest
        assert Certificate.key_type.type.length >= longest

    def test_generate_key_and_key_info(self, app):
        with app.app_context():
            for name, private_cls, public_cls, _oid, bits in ML_DSA:
                key = crypto_utils.generate_key(name, 4096)   # the size is ignored
                assert isinstance(key, private_cls) and isinstance(key.public_key(), public_cls)
                assert crypto_utils.key_info(key) == crypto_utils.key_info(key.public_key()) == (name, bits)
                assert len(key.public_key().public_bytes_raw()) * 8 == bits
                assert crypto_utils.hash_for_key(key) is None
                assert crypto_utils.signs_without_digest(key.public_key())
                assert crypto_utils.key_display(name, bits) == name
                assert pqc.is_pq(name) and pqc.is_signature(name) and not pqc.is_kem(name)
                assert not pqc.hsm_capable(name) and not pqc.pkcs12_capable(name)
            for name, private_cls, public_cls, bits in ML_KEM:
                with pytest.raises(ValueError, match="key-encapsulation key and cannot sign"):
                    crypto_utils.generate_key(name)
                key = crypto_utils.generate_key(name, kem=True)
                assert isinstance(key, private_cls) and isinstance(key.public_key(), public_cls)
                assert crypto_utils.key_info(key) == (name, bits)
                assert pqc.is_kem(name) and not pqc.is_signature(name)
            assert crypto_utils.key_display("RSA", 2048) == "RSA 2048"
            assert crypto_utils.key_display("ED25519", 256) == "ED25519 256"
            assert not crypto_utils.signs_without_digest(rsa.generate_private_key(65537, 2048))
            assert pqc.hsm_capable("RSA") and pqc.pkcs12_capable("ED448") and not pqc.is_pq("EC")

    def test_no_digest_under_either_signature_policy(self, app, monkeypatch):
        with app.app_context():
            for hash_policy in ("legacy", "match-curve"):
                monkeypatch.setitem(app.config, "SIGNATURE_HASH_POLICY", hash_policy)
                monkeypatch.setitem(app.config, "RSA_SIGNATURE_HASH", "sha512")
                for name, *_rest, bits in ML_DSA:
                    assert crypto_utils.signature_hash_name(name, bits) is None
                    assert crypto_utils.hash_for_key_params(name, bits) is None

    def test_key_policy(self, app):
        with app.app_context():
            for name, private_cls, *_ in ML_DSA:
                policy.enforce_key_strength(name, None)
                policy.enforce_public_key_strength(private_cls.generate().public_key())
            for name, private_cls, *_ in ML_KEM:
                public_key = private_cls.generate().public_key()
                with pytest.raises(ValueError, match="key-encapsulation"):
                    policy.enforce_key_strength(name, None)
                with pytest.raises(ValueError, match=f"{name} is a key-encapsulation key"):
                    policy.enforce_public_key_strength(public_key)
                policy.enforce_key_strength(name, None, kem=True)
                policy.enforce_public_key_strength(public_key, kem=True)
            assert "ML-DSA-44/65/87" in policy.UNSUPPORTED_KEY_ALGORITHM
            with pytest.raises(ValueError, match="Unsupported key type: ML-DSA-99"):
                crypto_utils.generate_key("ML-DSA-99")
            with pytest.raises(ValueError, match="Unsupported key type: ml-dsa-65"):
                crypto_utils.generate_key("ml-dsa-65")   # names are exact, like "ED25519"

    def test_key_usage_rules(self):
        sig = {"digital_signature": True, "key_encipherment": False, "content_commitment": False,
               "data_encipherment": False, "key_agreement": False}
        kem = dict(sig, digital_signature=False, key_encipherment=True)
        everything = dict.fromkeys(pqc.KU_FIELDS, True)
        for name, *_ in ML_DSA:
            assert pqc.allowed_key_usages(name) == ("digital_signature", "content_commitment")
            assert pqc.key_usage(name, None) == pqc.key_usage(name, {}) == sig
            assert pqc.key_usage(name, everything) == dict(sig, content_commitment=True)
            # an absent field means what it means to the certificate builder (on for these two)
            assert pqc.key_usage(name, {"content_commitment": False}) == sig
            with pytest.raises(ValueError, match="can only sign"):
                pqc.key_usage(name, dict(kem))
            with pytest.raises(ValueError, match="can only sign"):
                pqc.key_usage(name, dict.fromkeys(pqc.KU_FIELDS, False))
        for name, *_ in ML_KEM:
            assert pqc.allowed_key_usages(name) == ("key_encipherment",)
            assert pqc.key_usage(name, None) == pqc.key_usage(name, everything) == kem
            with pytest.raises(ValueError, match="can only encapsulate"):
                pqc.key_usage(name, dict(sig))
        # anything classical is returned as given, None included
        request = {"digital_signature": True, "key_agreement": True}
        assert pqc.key_usage("EC", request) is request and pqc.key_usage("RSA", None) is None
        assert pqc.allowed_key_usages("ED25519") is None


# ---------------------------------------------------------------------------
# CA / certificate lifecycle
# ---------------------------------------------------------------------------

class TestLifecycle:
    def test_pq_hierarchy_and_mixed_leaves(self, app, db):
        with app.app_context():
            root = _root("PQ Root", "ML-DSA-87")
            assert (root.key_type, root.key_size, root.key_backend) == ("ML-DSA-87", 20736, "software")
            assert root.key_display == "ML-DSA-87" and root.is_exportable and not root.pkcs12_exportable
            rc = _x(root)
            assert isinstance(rc.public_key(), mldsa.MLDSA87PublicKey)
            assert rc.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_87
            assert rc.signature_hash_algorithm is None
            rc.verify_directly_issued_by(rc)
            # RFC 9881 §5: a CA key signs certificates and CRLs, and enciphers nothing
            assert _usages(rc) == {"digital_signature", "key_cert_sign", "crl_sign"}
            crl = x509.load_pem_x509_crl(root.crl_pem.encode())
            assert crl.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_87
            assert crl.is_signature_valid(rc.public_key())

            inter = ca_service.create_intermediate_ca("PQ Issuing", root, {"CN": "PQ Issuing"},
                                                      "ML-DSA-65", 0, 1825, PASSPHRASE)
            assert (inter.key_type, inter.key_size) == ("ML-DSA-65", 15616)
            ic = _x(inter)
            assert ic.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_87   # signed by the root
            ic.verify_directly_issued_by(rc)

            for key_type, size, public_cls in (("RSA", 2048, rsa.RSAPublicKey), ("EC", 384, ec.EllipticCurvePublicKey),
                                               ("ED25519", 0, ed25519.Ed25519PublicKey),
                                               ("ML-DSA-44", 0, mldsa.MLDSA44PublicKey),
                                               ("ML-KEM-768", 0, mlkem.MLKEM768PublicKey)):
                leaf = _leaf(inter, f"{key_type.lower()}.example", key_type, size)
                lc = _x(leaf)
                assert isinstance(lc.public_key(), public_cls)
                assert lc.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
                assert lc.signature_hash_algorithm is None
                lc.verify_directly_issued_by(ic)
                assert leaf.key_type == key_type
            # the chain export is the three-certificate path
            chain = x509.load_pem_x509_certificates(cert_service.export_fullchain_pem(leaf).encode())
            assert [c.subject for c in chain[1:]] == [ic.subject, rc.subject]

    def test_classical_ca_issues_for_pq_keys(self, app, db):
        with app.app_context():
            root = _root("EC Root", "EC", 384)
            inter = ca_service.create_intermediate_ca("PQ Under EC", root, {"CN": "PQ Under EC"},
                                                      "ML-DSA-44", 0, 1825, PASSPHRASE)
            assert _x(inter).signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA256
            _x(inter).verify_directly_issued_by(_x(root))
            leaf = _leaf(inter, "rsa.example", "RSA", 2048)
            assert _x(leaf).signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_44
            pq_leaf = _leaf(root, "pq.example", "ML-DSA-65")
            assert (pq_leaf.key_type, pq_leaf.key_size, pq_leaf.key_display) == ("ML-DSA-65", 15616, "ML-DSA-65")
            _x(pq_leaf).verify_directly_issued_by(_x(root))
            key = crypto_utils.decrypt_private_key(pq_leaf.private_key_enc, PASSPHRASE)
            assert isinstance(key, mldsa.MLDSA65PrivateKey)
            assert _spki(key) == _x(pq_leaf).public_key().public_bytes(DER, SPKI)

    def test_a_kem_key_is_never_a_ca_or_a_request(self, app, db):
        with app.app_context():
            root = _root("KEM Guard Root", "RSA", 2048)
            for name, *_ in ML_KEM:
                with pytest.raises(ValueError, match="not for a CA"):
                    _root(f"KEM CA {name}", name)
                with pytest.raises(ValueError, match="not for a CA"):
                    ca_service.create_intermediate_ca(f"KEM Sub {name}", root, {"CN": "KEM Sub"},
                                                      name, 0, 365, PASSPHRASE)
                with pytest.raises(ValueError, match="not for a certificate"):
                    csr_service.create_csr({"CN": "kem.example"}, ["kem.example"], name, 0, PASSPHRASE)
            assert CertificateAuthority.query.count() == 1
            # nor an OCSP responder: it takes the CA's algorithm, never a KEM one
            with pytest.raises(ValueError, match="key-encapsulation"):
                crypto_utils.generate_key("ML-KEM-768", 0)

    def test_kem_certificate(self, app, db):
        with app.app_context():
            root = _root("KEM Issuer", "ML-DSA-65")
            for name, private_cls, public_cls, bits in ML_KEM:
                leaf = _leaf(root, f"{name.lower()}.example", name, 2048)
                assert (leaf.key_type, leaf.key_size, leaf.key_display) == (name, bits, name)
                lc = _x(leaf)
                assert isinstance(lc.public_key(), public_cls)
                # RFC 9935 §5: keyEncipherment is the only usage
                assert _usages(lc) == {"key_encipherment"}
                assert leaf.to_dict(detail=True)["key_usage"] == {
                    "digital_signature": False, "key_encipherment": True, "content_commitment": False,
                    "data_encipherment": False, "key_agreement": False}
                # the escrowed key is the one in the certificate, and it works
                key = crypto_utils.decrypt_private_key(leaf.private_key_enc, PASSPHRASE)
                assert isinstance(key, private_cls)
                shared_secret, ciphertext = lc.public_key().encapsulate()
                assert key.decapsulate(ciphertext) == shared_secret
                assert leaf.private_key_enc and not leaf.pkcs12_exportable

    def test_key_usage_follows_the_algorithm_under_every_profile(self, app, db):
        with app.app_context():
            root = _root("KU Root", "EC", 256)
            web, client, email = (profile_service.lookup(k) for k in ("web_server", "client_auth", "email"))
            # Web Server is digitalSignature + keyEncipherment: an ML-DSA key keeps the first only
            leaf = _leaf(root, "web.example", "ML-DSA-44", profile=web)
            assert _usages(_x(leaf)) == {"digital_signature"}
            assert leaf.to_dict(detail=True)["key_usage"]["key_encipherment"] is False
            assert leaf.to_dict(detail=True)["extended_key_usage"] == ["serverAuth", "clientAuth"]
            # Email adds contentCommitment, which a signature key may carry
            leaf = _leaf(root, "mail.example", "ML-DSA-65", profile=email)
            assert _usages(_x(leaf)) == {"digital_signature", "content_commitment"}
            # the same profiles with an ML-KEM key keep keyEncipherment alone
            for profile in (web, email):
                assert _usages(_x(_leaf(root, "kem.example", "ML-KEM-768", profile=profile))) == {"key_encipherment"}
            # Client Auth is digitalSignature only: nothing a KEM key can carry
            with pytest.raises(ValueError, match="can only encapsulate"):
                _leaf(root, "kem-client.example", "ML-KEM-1024", profile=client)
            # custom: the request's own usages are filtered the same way, or refused
            leaf = _leaf(root, "custom.example", "ML-DSA-87",
                         key_usage={"digital_signature": True, "key_encipherment": True, "content_commitment": False,
                                    "data_encipherment": True, "key_agreement": True})
            assert _usages(_x(leaf)) == {"digital_signature"}
            with pytest.raises(ValueError, match="can only sign"):
                _leaf(root, "enc-only.example", "ML-DSA-87",
                      key_usage={"digital_signature": False, "key_encipherment": True, "content_commitment": False,
                                 "data_encipherment": False, "key_agreement": False})
            # no usages requested at all: the algorithm's default, not digitalSignature + keyEncipherment
            assert _usages(_x(_leaf(root, "default.example", "ML-DSA-44"))) == {"digital_signature"}
            # and a classical key is untouched by any of this
            assert _usages(_x(_leaf(root, "rsa.example", "RSA", 2048, profile=web))) == {
                "digital_signature", "key_encipherment"}
            # refusals happen before a certificate row exists
            assert Certificate.query.filter(Certificate.common_name.in_(
                ["kem-client.example", "enc-only.example"])).count() == 0

    def test_profiles_can_allow_or_refuse_the_new_types(self, app, db):
        with app.app_context():
            root = _root("Profile Root", "RSA", 2048)
            client = profile_service.lookup("client_auth")
            client.allowed_key_types_json = '["RSA", "EC"]'   # what a profile saved before 3.9.0 holds
            db.session.commit()
            with pytest.raises(ValueError, match="does not allow ML-DSA-65 keys"):
                _leaf(root, "pq.example", "ML-DSA-65", profile=client)
            client.allowed_key_types_json = '["ML-DSA-65"]'
            db.session.commit()
            assert _leaf(root, "pq.example", "ML-DSA-65", profile=client).key_type == "ML-DSA-65"
            with pytest.raises(ValueError, match="does not allow RSA keys"):
                _leaf(root, "rsa.example", "RSA", 2048, profile=client)
            client.allowed_key_types_json = None
            db.session.commit()
            assert profile_service.validate({"name": "PQ Only", "allowed_key_types": ["ML-DSA-44", "ML-KEM-768"]}) == []
            assert profile_service.validate({"name": "Typo", "allowed_key_types": ["ML-DSA-99"]}) == [
                "Allowed key types has unknown values."]

    def test_renewal_and_rekey(self, app, db):
        with app.app_context():
            root = _root("Renew Root", "ML-DSA-44")
            for key_type, private_cls, expected in (("ML-DSA-65", mldsa.MLDSA65PrivateKey, {"digital_signature"}),
                                                    ("ML-KEM-768", mlkem.MLKEM768PrivateKey, {"key_encipherment"})):
                old = _leaf(root, f"renew-{key_type.lower()}.example", key_type,
                            profile=profile_service.lookup("web_server"))
                same = cert_service.renew_certificate(old, PASSPHRASE, validity_days=30)
                db.session.commit()
                assert same.key_type == key_type and same.private_key_enc == old.private_key_enc
                assert _x(same).public_key().public_bytes(DER, SPKI) == _x(old).public_key().public_bytes(DER, SPKI)
                assert _usages(_x(same)) == expected
                fresh = cert_service.renew_certificate(old, PASSPHRASE, validity_days=30, rekey=True, force=True)
                db.session.commit()
                assert fresh.key_type == key_type and fresh.key_size == old.key_size
                assert _x(fresh).public_key().public_bytes(DER, SPKI) != _x(old).public_key().public_bytes(DER, SPKI)
                assert isinstance(crypto_utils.decrypt_private_key(fresh.private_key_enc, PASSPHRASE), private_cls)
                assert _usages(_x(fresh)) == expected
                _x(fresh).verify_directly_issued_by(_x(root))

    def test_pkcs12_is_refused_and_pem_export_works(self, app, db):
        with app.app_context():
            root = _root("Export Root", "ML-DSA-65")
            leaf = _leaf(root, "export.example", "ML-DSA-44")
            kem = _leaf(root, "export-kem.example", "ML-KEM-768")
            for cert, name in ((leaf, "ML-DSA-44"), (kem, "ML-KEM-768")):
                with pytest.raises(ValueError, match=f"PKCS#12 export is not available for {name} keys"):
                    cert_service.export_pkcs12(cert, PASSPHRASE, "export-pw")
            with pytest.raises(ValueError, match="PKCS#12 export is not available for ML-DSA-65 keys"):
                ca_service.export_ca_pkcs12(root, PASSPHRASE, "export-pw")
            key_pem = ca_service.export_ca_key_pem(root, PASSPHRASE)
            key = serialization.load_pem_private_key(key_pem, None)
            assert isinstance(key, mldsa.MLDSA65PrivateKey) and _spki(key) == _x(root).public_key().public_bytes(DER, SPKI)
            # RFC 9881 §6: the seed form — 32 bytes behind a [0] tag, nothing else
            _label, _headers, der = asn1_pem.unarmor(key_pem)
            assert der.endswith(b"\x04\x22\x80\x20" + key.private_bytes_raw()) and len(der) == 54
            # a classical key on the same code path still exports
            rsa_leaf = _leaf(root, "rsa-export.example", "RSA", 2048)
            assert rsa_leaf.pkcs12_exportable and cert_service.export_pkcs12(rsa_leaf, PASSPHRASE, "export-pw")

    def test_reissue_and_cross_sign(self, app, db):
        with app.app_context():
            pq = _root("PQ Cross", "ML-DSA-65")
            classic = _root("RSA Cross", "RSA", 2048)
            old_serial = pq.serial_number
            ca_service.reissue_ca_certificate(pq, PASSPHRASE, validity_days=365)
            db.session.commit()
            assert pq.serial_number != old_serial
            _x(pq).verify_directly_issued_by(_x(pq))
            # each direction: the subject key stays, the issuer's algorithm signs
            alt = ca_service.cross_sign_ca(pq, classic, PASSPHRASE, validity_days=365)
            cross = x509.load_pem_x509_certificate(alt.certificate_pem.encode())
            assert isinstance(cross.public_key(), mldsa.MLDSA65PublicKey)
            assert cross.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256
            cross.verify_directly_issued_by(_x(classic))
            alt = ca_service.cross_sign_ca(classic, pq, PASSPHRASE, validity_days=365)
            cross = x509.load_pem_x509_certificate(alt.certificate_pem.encode())
            assert isinstance(cross.public_key(), rsa.RSAPublicKey)
            assert cross.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
            cross.verify_directly_issued_by(_x(pq))

    def test_the_hsm_backend_refuses_pq_keys(self, app, db):
        pytest.importorskip("pkcs11")
        with app.app_context():
            # refused before a token session is opened, so no SoftHSM is needed here
            for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
                with pytest.raises(ValueError, match=f"{name} keys cannot be held in the HSM token"):
                    _root(f"HSM {name}", name, backend="softhsm")
            root = _root("Soft Root", "RSA", 2048)
            with pytest.raises(ValueError, match="cannot be held in the HSM token"):
                ca_service.create_intermediate_ca("HSM PQ Sub", root, {"CN": "HSM PQ Sub"}, "ML-DSA-65", 0, 365,
                                                  PASSPHRASE, backend="softhsm")
            from app.services.keybackend import get_backend
            backend = get_backend("softhsm")
            assert not backend.supports_key_type("ML-DSA-65") and backend.supports_key_type("ED25519")
            assert get_backend("software").supports_key_type("ML-DSA-87")
            with pytest.raises(ValueError, match="cannot be held in the HSM token"):
                backend.import_ca_key(mldsa.MLDSA44PrivateKey.generate(), label="pq-import")
            assert CertificateAuthority.query.count() == 1


# ---------------------------------------------------------------------------
# certificate requests
# ---------------------------------------------------------------------------

class TestRequests:
    def test_generate_and_sign(self, app, db):
        with app.app_context():
            root = _root("CSR Root", "RSA", 2048)
            csr_model, key_pem, _ = csr_service.create_csr({"CN": "csr.example"}, ["csr.example"],
                                                           "ML-DSA-65", 0, None)
            db.session.commit()
            csr = x509.load_pem_x509_csr(csr_model.csr_pem.encode())
            assert csr.is_signature_valid and csr.signature_hash_algorithm is None
            assert csr.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
            assert isinstance(serialization.load_pem_private_key(key_pem, None), mldsa.MLDSA65PrivateKey)
            cert = cert_service.sign_csr(csr_model, root, 90, PASSPHRASE,
                                         profile=profile_service.lookup("web_server"))
            assert (cert.key_type, cert.key_size) == ("ML-DSA-65", 15616) and not cert.private_key_enc
            lc = _x(cert)
            lc.verify_directly_issued_by(_x(root))
            assert _usages(lc) == {"digital_signature"}   # the profile's keyEncipherment is left out
            assert cert.to_dict(detail=True)["key_usage"]["key_encipherment"] is False
            # a CSR-signed certificate renews with the same public key and the same rule
            renewed = cert_service.renew_certificate(cert, PASSPHRASE, validity_days=30)
            db.session.commit()
            assert _usages(_x(renewed)) == {"digital_signature"}

    def test_uploaded_requests(self, app, db, auth_admin):
        with app.app_context():
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "upload.example")])
            key = mldsa.MLDSA87PrivateKey.generate()
            csr = (x509.CertificateSigningRequestBuilder().subject_name(name)
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("upload.example")]), critical=False)
                   .sign(key, None))
            r = auth_admin.post("/csr/create", headers=JSON,
                                data={"mode": "upload", "csr_pem": csr.public_bytes(PEM).decode()})
            assert r.status_code == 201, r.data
            root = _root("Upload Root", "ML-DSA-44")
            r = auth_admin.post(f"/csr/{r.get_json()['id']}/sign", headers=JSON,
                                data={"ca_id": str(root.id), "validity_days": "30", "profile": "client_auth"})
            assert r.status_code == 201, r.data
            body = r.get_json()
            assert body["key_type"] == "ML-DSA-87" and body["key_size"] == 20736

            # a tampered signature is still a failed proof of possession
            der = bytearray(csr.public_bytes(DER))
            der[-5] ^= 0xFF
            bad = x509.load_der_x509_csr(bytes(der)).public_bytes(PEM).decode()
            model = csr_service.import_csr(bad)
            with pytest.raises(ValueError, match="proof-of-possession failed"):
                cert_service.sign_csr(model, root, 30, PASSPHRASE)

    def test_a_request_with_a_kem_key_is_refused(self, app, db, auth_admin):
        with app.app_context():
            # No library builds this: a KEM key cannot sign its own request. Forged by hand.
            kem = mlkem.MLKEM768PrivateKey.generate()
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kem.example")])
            info = _tlv(0x30, _tlv(0x02, b"\x00") + name.public_bytes() + _spki(kem) + _tlv(0xA0, b""))
            ml_dsa_44 = _tlv(0x30, core.ObjectIdentifier("2.16.840.1.101.3.4.3.17").dump())
            forged = x509.load_der_x509_csr(_tlv(0x30, info + ml_dsa_44 + _tlv(0x03, b"\x00" + b"\x01" * 2420)))
            assert isinstance(forged.public_key(), mlkem.MLKEM768PublicKey)
            pem = forged.public_bytes(PEM).decode()
            with pytest.raises(ValueError, match="ML-KEM-768 is a key-encapsulation key"):
                csr_service.import_csr(pem)
            r = auth_admin.post("/csr/create", headers=JSON, data={"mode": "upload", "csr_pem": pem})
            assert r.status_code == 400 and "key-encapsulation" in r.get_json()["error"]

    def test_an_algorithm_the_library_does_not_know_is_a_400(self, app, db, auth_admin):
        """SLH-DSA, ML-KEM-512, composites: pyca parses the object and raises
        UnsupportedAlgorithm for the key. That used to surface as a 500."""
        with app.app_context():
            key = ed25519.Ed25519PrivateKey.generate()
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unknown.example")])
            csr = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, None)
            pem = x509.load_der_x509_csr(_unknown_algorithm(csr.public_bytes(DER), key)).public_bytes(PEM).decode()
            with pytest.raises(ValueError, match="Unsupported key algorithm"):
                csr_service.import_csr(pem)
            r = auth_admin.post("/csr/create", headers=JSON, data={"mode": "upload", "csr_pem": pem})
            assert r.status_code == 400, r.data
            assert "ML-DSA-44/65/87" in r.get_json()["error"]

            cert = _self_signed_ca(key, "Unknown Algorithm Root")
            cert_pem = x509.load_der_x509_certificate(
                _unknown_algorithm(cert.public_bytes(DER), key)).public_bytes(PEM).decode()
            with pytest.raises(ValueError, match="Unsupported key algorithm"):
                ca_service.import_ca("Unknown Algorithm Root", cert_pem, None, PASSPHRASE)
            r = auth_admin.post("/ca/create", headers=JSON, data={
                "mode": "upload", "name": "Unknown Algorithm Root", "cert_pem": cert_pem, "cert_only": "on"})
            assert r.status_code == 400 and "Unsupported key algorithm" in r.get_json()["error"]
            assert CertificateAuthority.query.count() == 0


# ---------------------------------------------------------------------------
# revocation status
# ---------------------------------------------------------------------------

class TestRevocation:
    @staticmethod
    def _respond(ca, cert, algorithm=None):
        request = ocsp.OCSPRequestBuilder().add_certificate(_x(cert), _x(ca), algorithm or hashes.SHA256()).build()
        return ocsp.load_der_ocsp_response(
            ocsp_service.build_ocsp_response(request.public_bytes(DER), ca, PASSPHRASE))

    def test_crl_and_direct_ocsp(self, app, db):
        with app.app_context():
            root = _root("OCSP PQ Root", "ML-DSA-65")
            rc = _x(root)
            cert = _leaf(root, "status.example", "ML-DSA-44")
            resp = self._respond(root, cert)
            assert resp.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
            assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD
            assert resp.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
            rc.public_key().verify(resp.signature, resp.tbs_response_bytes)
            assert not resp.certificates   # signed by the CA key itself

            crl_service.revoke_certificate(cert.id, "key_compromise", passphrase=PASSPHRASE)
            crl = x509.load_pem_x509_crl(root.crl_pem.encode())
            assert crl.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
            assert crl.is_signature_valid(rc.public_key())
            assert crl.get_revoked_certificate_by_serial_number(int(cert.serial_number, 16)) is not None
            resp = self._respond(root, cert, hashes.SHA1())
            assert resp.certificate_status == ocsp.OCSPCertStatus.REVOKED
            rc.public_key().verify(resp.signature, resp.tbs_response_bytes)

    def test_delegated_responder_takes_the_ca_algorithm(self, app, db, monkeypatch):
        monkeypatch.setitem(app.config, "OCSP_DELEGATED_RESPONDER", True)
        with app.app_context():
            root = _root("Delegated PQ Root", "ML-DSA-44")
            cert = _leaf(root, "delegated.example", "EC", 256)
            resp = self._respond(root, cert)
            responder = ocsp_service.responder_certificate(root)
            assert responder is not None and isinstance(responder.public_key(), mldsa.MLDSA44PublicKey)
            responder.verify_directly_issued_by(_x(root))
            assert _usages(responder) == {"digital_signature"}
            assert ocsp_service.responder_status(root)["key_type"] == "ML-DSA-44"
            assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD
            assert resp.certificates == [responder]
            assert resp.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_44
            responder.public_key().verify(resp.signature, resp.tbs_response_bytes)
            assert isinstance(crypto_utils.decrypt_private_key(root.ocsp_responder_key_enc, PASSPHRASE),
                              mldsa.MLDSA44PrivateKey)


# ---------------------------------------------------------------------------
# CA import
# ---------------------------------------------------------------------------

class TestImport:
    @staticmethod
    def _material(cls=mldsa.MLDSA65PrivateKey, cn="Imported PQ Root"):
        key = cls.generate()
        cert = _self_signed_ca(key, cn)
        key_pem = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        return key, cert, cert.public_bytes(PEM).decode(), key_pem

    def test_import_with_the_seed_form_key(self, app, db):
        with app.app_context():
            key, cert, cert_pem, key_pem = self._material()
            ca = ca_service.import_ca("Imported PQ Root", cert_pem, key_pem.decode(), PASSPHRASE)
            assert (ca.key_type, ca.key_size, ca.key_backend) == ("ML-DSA-65", 15616, "software")
            assert ca.has_signing_key and ca.is_root
            leaf = _leaf(ca, "imported.example", "ML-DSA-65")
            _x(leaf).verify_directly_issued_by(cert)
            assert ca.crl_pem and x509.load_pem_x509_crl(ca.crl_pem.encode()).is_signature_valid(cert.public_key())

            # an encrypted key (as pyca writes it) with its passphrase, and the wrong one
            key2, _cert2, cert_pem2, _ = self._material(cn="Imported Encrypted Root")
            encrypted = key2.private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.BestAvailableEncryption(b"key-pass")).decode()
            with pytest.raises(ValueError, match="Check the key passphrase"):
                ca_service.import_ca("Imported Encrypted Root", cert_pem2, encrypted, PASSPHRASE,
                                     key_passphrase="wrong")
            with pytest.raises(ValueError, match="is encrypted"):
                ca_service.import_ca("Imported Encrypted Root", cert_pem2, encrypted, PASSPHRASE)
            ca2 = ca_service.import_ca("Imported Encrypted Root", cert_pem2, encrypted, PASSPHRASE,
                                       key_passphrase="key-pass")
            assert ca2.key_type == "ML-DSA-65" and ca2.has_signing_key

    @pytest.mark.parametrize("cls,expanded_len", [(mldsa.MLDSA44PrivateKey, 2560), (mldsa.MLDSA65PrivateKey, 4032),
                                                  (mldsa.MLDSA87PrivateKey, 4896)])
    def test_openssl_default_key_form_is_converted(self, app, db, cls, expanded_len):
        """`openssl genpkey -algorithm ML-DSA-65` writes seed + expanded key
        (RFC 9881 `both`); pyca reads the seed form only."""
        with app.app_context():
            key, cert, cert_pem, seed_pem = self._material(cls)
            seed = key.private_bytes_raw()
            both = _pkcs8(key, _tlv(0x30, _tlv(0x04, seed) + _tlv(0x04, b"\x5a" * expanded_len)))
            with pytest.raises(ValueError):
                serialization.load_pem_private_key(both, None)      # the reason the conversion exists
            converted = pqc.seed_form(both)
            assert serialization.load_pem_private_key(converted, None).private_bytes_raw() == seed
            assert asn1_pem.unarmor(converted)[2] == asn1_pem.unarmor(seed_pem)[2]   # byte-identical to pyca's own
            assert pqc.seed_form(seed_pem) is None                  # already the seed form
            ca = ca_service.import_ca("Imported PQ Root", cert_pem, both.decode(), PASSPHRASE)
            assert ca.key_type == pqc.name_of(key) and ca.has_signing_key
            stored = crypto_utils.decrypt_private_key(ca.private_key_enc, PASSPHRASE)
            assert stored.private_bytes_raw() == seed

    def test_key_forms_that_cannot_be_imported(self, app, db):
        with app.app_context():
            key, _cert, cert_pem, seed_pem = self._material()
            expanded_only = _pkcs8(key, _tlv(0x04, b"\x5a" * 4032))
            with pytest.raises(ValueError, match="expanded key only, without its seed"):
                ca_service.import_ca("Expanded Only", cert_pem, expanded_only.decode(), PASSPHRASE)
            # a seed that does not belong to the certificate is caught by the key/certificate match
            other = mldsa.MLDSA65PrivateKey.generate()
            both = _pkcs8(other, _tlv(0x30, _tlv(0x04, other.private_bytes_raw()) + _tlv(0x04, b"\x5a" * 4032)))
            with pytest.raises(ValueError, match="does not match the certificate"):
                ca_service.import_ca("Wrong Seed", cert_pem, both.decode(), PASSPHRASE)
            # an encrypted key cannot be looked into: the seed form imports, the OpenSSL
            # default form is refused with the command that writes the right one — after
            # the advice to check the passphrase, because about one wrong passphrase in
            # 256 fails the same way (tests/test_ca_import.py has that case as a fixture)
            own_both = _pkcs8(key, _tlv(0x30, _tlv(0x04, key.private_bytes_raw()) + _tlv(0x04, b"\x5a" * 4032)))
            encrypted_both = _encrypt_pkcs8(own_both, b"key-pass").decode()
            with pytest.raises(ValueError, match="Could not read the private key. Check the key passphrase. If it is correct") as err:
                ca_service.import_ca("Encrypted Both", cert_pem, encrypted_both, PASSPHRASE, key_passphrase="key-pass")
            assert "ml-dsa.output_formats=seed-only -aes256" in str(err.value)
            with pytest.raises(ValueError, match="Check the key passphrase"):
                ca_service.import_ca("Encrypted Both", cert_pem, encrypted_both, PASSPHRASE, key_passphrase="wrong")
            assert CertificateAuthority.query.count() == 0
            encrypted_seed = _encrypt_pkcs8(seed_pem, b"key-pass").decode()
            imported = ca_service.import_ca("Encrypted Seed", cert_pem, encrypted_seed, PASSPHRASE,
                                            key_passphrase="key-pass")
            assert imported.key_type == "ML-DSA-65" and imported.has_signing_key
            db.session.delete(imported)
            db.session.commit()
            # nothing to convert: other algorithms, garbage, a seed of the wrong length
            rsa_pem = rsa.generate_private_key(65537, 2048).private_bytes(
                PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            assert pqc.seed_form(rsa_pem) is None and pqc.seed_form(b"not a key") is None
            assert pqc.seed_form(_pkcs8(key, _tlv(0x30, _tlv(0x04, b"\x01" * 16) + _tlv(0x04, b"\x5a" * 4032)))) is None
            with pytest.raises(ValueError, match="Failed to parse private key PEM"):
                ca_service.import_ca("Garbage", cert_pem, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                                     PASSPHRASE)
            assert CertificateAuthority.query.count() == 0

    def test_a_kem_certificate_is_not_a_ca(self, app, db):
        with app.app_context():
            signer = ec.generate_private_key(ec.SECP256R1())
            kem = mlkem.MLKEM1024PrivateKey.generate()
            cert = _self_signed_ca(signer, "KEM Pretender", algorithm=hashes.SHA256(), public_key=kem.public_key())
            with pytest.raises(ValueError, match="ML-KEM-1024 is a key-encapsulation key"):
                ca_service.import_ca("KEM Pretender", cert.public_bytes(PEM).decode(), None, PASSPHRASE)
            assert CertificateAuthority.query.count() == 0

    def test_chain_bundle_and_alternate_certificate(self, app, db):
        with app.app_context():
            root_key = mldsa.MLDSA87PrivateKey.generate()
            root_cert = _self_signed_ca(root_key, "Bundle PQ Root")
            sub_key = mldsa.MLDSA44PrivateKey.generate()
            now = datetime.now(timezone.utc)
            sub_cert = (x509.CertificateBuilder()
                        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bundle PQ Sub")]))
                        .issuer_name(root_cert.subject).public_key(sub_key.public_key())
                        .serial_number(x509.random_serial_number()).not_valid_before(now)
                        .not_valid_after(now + timedelta(days=200))
                        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                        .add_extension(x509.SubjectKeyIdentifier.from_public_key(sub_key.public_key()), critical=False)
                        .sign(root_key, None))
            bundle = sub_cert.public_bytes(PEM).decode() + root_cert.public_bytes(PEM).decode()
            sub_pem = sub_key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
            ca = ca_service.import_ca("Bundle PQ Sub", bundle, sub_pem, PASSPHRASE)
            assert ca._imported_parents == ["Bundle PQ Root"]
            parent = db.session.get(CertificateAuthority, ca.parent_id)
            assert (parent.key_type, parent.has_signing_key) == ("ML-DSA-87", False)
            assert (ca.key_type, ca.has_signing_key) == ("ML-DSA-44", True)
            _x(_leaf(ca, "bundle.example", "EC", 256)).verify_directly_issued_by(sub_cert)
            # an alternate certificate whose key algorithm is unknown is a clean refusal too
            ed = ed25519.Ed25519PrivateKey.generate()
            unknown = x509.load_der_x509_certificate(
                _unknown_algorithm(_self_signed_ca(ed, "Unknown Alt").public_bytes(DER), ed)).public_bytes(PEM).decode()
            with pytest.raises(ValueError, match="Unsupported key algorithm"):
                ca_service.import_alternate_certificate(ca, unknown)


# ---------------------------------------------------------------------------
# routes / UI
# ---------------------------------------------------------------------------

def _offered(page):
    """The values of the page's `key_type` select, in order."""
    select = re.search(r'<select[^>]*id="key_type".*?</select>', page, re.S).group(0)
    return tuple(re.findall(r'<option value="([^"]+)"', select))


class TestRoutes:
    def test_forms_offer_exactly_the_central_lists(self, auth_admin, app, db):
        with app.app_context():
            _root("Form Root", "RSA", 2048)
            for path in ("/ca/create", "/csr/create"):
                page = auth_admin.get(path).get_data(as_text=True)
                assert _offered(page) == crypto_utils.KEY_TYPES, path
                assert 'id="pq_note"' in page and "FIPS 204" in page and 'id="kem_note"' not in page
            page = auth_admin.get("/certificates/create").get_data(as_text=True)
            assert _offered(page) == crypto_utils.CERTIFICATE_KEY_TYPES
            assert 'id="pq_note"' in page and 'id="kem_note"' in page and 'id="ku_limit_hint"' in page
            # the checkbox limits the script applies are the service's own rule
            limits = re.search(r"var keyUsageLimits = (\{.*?\});", page).group(1)
            assert '"ML-DSA-65": ["ku_digital_signature", "ku_content_commitment"]' in limits
            assert '"ML-KEM-768": ["ku_key_encipherment"]' in limits and "RSA" not in limits
            page = auth_admin.get("/users/profiles/new").get_data(as_text=True)
            for key_type in crypto_utils.CERTIFICATE_KEY_TYPES:
                assert f'name="kt_{key_type}"' in page

    def test_api_creates_pq_ca_and_certificates(self, auth_admin, app, db):
        with app.app_context():
            r = auth_admin.post("/ca/create", headers=JSON, data={
                "mode": "generate", "name": "API PQ CA", "cn": "API PQ CA", "key_type": "ML-DSA-65",
                "key_size": "0", "validity_days": "365", "ca_type": "root"})
            assert r.status_code == 201, r.data
            ca = r.get_json()
            assert (ca["key_type"], ca["key_size"], ca["key_backend"]) == ("ML-DSA-65", 15616, "software")
            r = auth_admin.post("/certificates/create", headers=JSON, data={
                "ca_id": str(ca["id"]), "cn": "api-pq.example", "san": "api-pq.example",
                "key_type": "ML-DSA-44", "validity_days": "30", "profile": "web_server"})
            assert r.status_code == 201, r.data
            cert = r.get_json()
            assert (cert["key_type"], cert["key_size"]) == ("ML-DSA-44", 10496)
            assert cert["key_usage"]["digital_signature"] and not cert["key_usage"]["key_encipherment"]
            r = auth_admin.post("/certificates/create", headers=JSON, data={
                "ca_id": str(ca["id"]), "cn": "api-kem.example", "key_type": "ML-KEM-1024",
                "validity_days": "30", "profile": "email"})
            assert r.status_code == 201, r.data
            kem = r.get_json()
            assert (kem["key_type"], kem["key_size"]) == ("ML-KEM-1024", 12544)
            assert [k for k, on in kem["key_usage"].items() if on] == ["key_encipherment"]
            # the browser's custom-profile form posts the one checkbox the page leaves enabled
            r = auth_admin.post("/certificates/create", headers=JSON, data={
                "ca_id": str(ca["id"]), "cn": "form-kem.example", "key_type": "ML-KEM-768",
                "validity_days": "30", "profile": "custom", "ku_key_encipherment": "on",
                "eku_emailProtection": "on"})
            assert r.status_code == 201, r.data
            assert r.get_json()["extended_key_usage"] == ["emailProtection"]

            # refusals are 400s with the reason
            r = auth_admin.post("/ca/create", headers=JSON, data={
                "mode": "generate", "name": "API KEM CA", "cn": "API KEM CA", "key_type": "ML-KEM-768",
                "validity_days": "365", "ca_type": "root"})
            assert r.status_code == 400 and "key-encapsulation" in r.get_json()["error"]
            r = auth_admin.post("/csr/create", headers=JSON, data={
                "mode": "generate", "cn": "kem-csr.example", "key_type": "ML-KEM-768"})
            assert r.status_code == 400 and "key-encapsulation" in r.get_json()["error"]
            r = auth_admin.post("/certificates/create", headers=JSON, data={
                "ca_id": str(ca["id"]), "cn": "kem-client.example", "key_type": "ML-KEM-768",
                "validity_days": "30", "profile": "client_auth"})
            assert r.status_code == 400 and "can only encapsulate" in r.get_json()["error"]
            r = auth_admin.post("/csr/create", headers=JSON, data={
                "mode": "generate", "cn": "pq-csr.example", "key_type": "ML-DSA-87", "san": "pq-csr.example"})
            assert r.status_code == 201, r.data
            assert "PRIVATE KEY" in r.get_json()["private_key_pem"]

    def test_pages_and_exports(self, auth_admin, app, db):
        with app.app_context():
            root = _root("Page PQ Root", "ML-DSA-65")
            leaf = _leaf(root, "page.example", "ML-DSA-44")
            kem = _leaf(root, "page-kem.example", "ML-KEM-768")
            classic = _leaf(root, "page-rsa.example", "RSA", 2048)

            page = auth_admin.get(f"/ca/{root.id}").get_data(as_text=True)
            assert "ML-DSA-65" in page and "ML-DSA-65 15616" not in page
            # no PKCS#12 form, the reason in its place, and the PEM key export still there
            assert 'name="format" value="pkcs12"' not in page and 'id="pkcs12_unavailable"' in page
            assert "Not available for ML-DSA-65 keys" in page and 'name="format" value="key"' in page
            rsa_root = _root("Page RSA Root", "RSA", 2048)
            page = auth_admin.get(f"/ca/{rsa_root.id}").get_data(as_text=True)
            assert 'name="format" value="pkcs12"' in page and 'id="pkcs12_unavailable"' not in page
            assert "RSA 2048" in page
            assert "ML-DSA-65" in auth_admin.get("/ca/").get_data(as_text=True)
            assert "ML-DSA-65" in auth_admin.get("/").get_data(as_text=True)

            page = auth_admin.get(f"/certificates/{leaf.id}").get_data(as_text=True)
            assert "ML-DSA-44" in page and "ML-DSA-44 10496" not in page
            assert 'value="pkcs12"' not in page and "PKCS#12 is not available for ML-DSA-44 keys" in page
            assert f"/certificates/{leaf.id}/download-key" in page
            page = auth_admin.get(f"/certificates/{kem.id}").get_data(as_text=True)
            assert "ML-KEM-768" in page and 'value="pkcs12"' not in page
            assert "PKCS#12 is not available for ML-KEM-768 keys" in page
            page = auth_admin.get(f"/certificates/{classic.id}").get_data(as_text=True)
            assert 'value="pkcs12"' in page and "PKCS#12 is not available" not in page
            listing = auth_admin.get("/certificates/").get_data(as_text=True)
            assert "ML-DSA-44" in listing and "ML-KEM-768" in listing and "RSA 2048" in listing
            assert "Generate a new ML-KEM-768 key" in auth_admin.get(
                f"/certificates/{kem.id}/renew").get_data(as_text=True)

            # the key comes out as PEM; a hand-posted PKCS#12 request is refused, not a 500
            r = auth_admin.post(f"/certificates/{leaf.id}/download-key")
            assert r.status_code == 200
            assert isinstance(serialization.load_pem_private_key(r.data, None), mldsa.MLDSA44PrivateKey)
            r = auth_admin.post(f"/certificates/{leaf.id}/download", data={"format": "pkcs12", "password": "pw"},
                                follow_redirects=True)
            assert r.status_code == 200 and b"PKCS#12 export is not available for ML-DSA-44 keys" in r.data
            r = auth_admin.post(f"/ca/{root.id}/download", data={"format": "pkcs12", "password": "pw"},
                                follow_redirects=True)
            assert r.status_code == 200 and b"PKCS#12 export is not available for ML-DSA-65 keys" in r.data
            r = auth_admin.post(f"/ca/{root.id}/download", data={"format": "key"})
            assert isinstance(serialization.load_pem_private_key(r.data, None), mldsa.MLDSA65PrivateKey)
            for fmt in ("pem", "der", "fullchain", "chain"):
                assert auth_admin.get(f"/certificates/{leaf.id}/download?format={fmt}").status_code == 200
            assert auth_admin.get(f"/public/ca/{root.id}.crt").status_code == 200
            crl = auth_admin.get(f"/public/crl/{root.id}.crl")
            assert crl.status_code == 200
            assert x509.load_der_x509_crl(crl.data).is_signature_valid(_x(root).public_key())

    def test_sign_page_shows_the_usage_limit(self, auth_admin, app, db):
        with app.app_context():
            _root("Sign Page Root", "RSA", 2048)
            pq, _key, _ = csr_service.create_csr({"CN": "sign-pq.example"}, [], "ML-DSA-65", 0, None)
            classic, _key, _ = csr_service.create_csr({"CN": "sign-rsa.example"}, [], "RSA", 2048, None)
            db.session.commit()
            page = auth_admin.get(f"/csr/{pq.id}/sign").get_data(as_text=True)
            assert 'var csrKeyUsageLimit = ["ku_digital_signature", "ku_content_commitment"];' in page
            assert "This request has an ML-DSA-65 key" in page
            page = auth_admin.get(f"/csr/{classic.id}/sign").get_data(as_text=True)
            assert "var csrKeyUsageLimit = null;" in page

    def test_profile_form_and_ca_allow_list(self, auth_admin, app, db):
        with app.app_context():
            r = auth_admin.post("/users/profiles/new", headers=JSON, data={
                "name": "PQ Signing", "default_validity_days": "90", "ku_digital_signature": "on",
                "eku_codeSigning": "on", "kt_ML-DSA-65": "on", "kt_ML-DSA-87": "on", "enabled": "on"})
            assert r.status_code == 201, r.data
            profile = r.get_json()
            assert profile["allowed_key_types"] == ["ML-DSA-65", "ML-DSA-87"]
            root = _root("Allow Root", "EC", 256)
            r = auth_admin.post("/certificates/create", headers=JSON, data={
                "ca_id": str(root.id), "cn": "signer.example", "key_type": "ML-DSA-65",
                "validity_days": "30", "profile": profile["key"]})
            assert r.status_code == 201, r.data
            r = auth_admin.post("/certificates/create", headers=JSON, data={
                "ca_id": str(root.id), "cn": "signer.example", "key_type": "ML-DSA-44",
                "validity_days": "30", "profile": profile["key"]})
            assert r.status_code == 400 and "does not allow ML-DSA-44 keys" in r.get_json()["error"]
            assert "ML-DSA-65 / ML-DSA-87" in auth_admin.get("/users/profiles").get_data(as_text=True)

    def test_openapi_lists_the_types_where_they_apply(self, auth_admin, app, db):
        with app.app_context():
            doc = auth_admin.get("/api/openapi.json").get_json()

            def enum(path):
                schema = doc["paths"][path]["post"]["requestBody"]["content"]
                properties = next(iter(schema.values()))["schema"]["properties"]
                return tuple(properties["key_type"]["enum"])

            assert enum("/ca/create") == crypto_utils.KEY_TYPES
            assert enum("/csr/create") == crypto_utils.KEY_TYPES
            assert enum("/certificates/create") == crypto_utils.CERTIFICATE_KEY_TYPES

    def test_issuance_is_audited_like_any_other(self, auth_admin, app, db):
        with app.app_context():
            r = auth_admin.post("/ca/create", headers=JSON, data={
                "mode": "generate", "name": "Audit PQ CA", "cn": "Audit PQ CA", "key_type": "ML-DSA-44",
                "validity_days": "365", "ca_type": "root"})
            ca_id = r.get_json()["id"]
            r = auth_admin.post("/certificates/create", headers=JSON, data={
                "ca_id": str(ca_id), "cn": "audit.example", "key_type": "ML-KEM-768", "validity_days": "30"})
            assert r.status_code == 201, r.data
            assert AuditLog.query.filter_by(action="create_ca", target_id=ca_id).count() == 1
            assert AuditLog.query.filter_by(action="create_certificate", target_id=r.get_json()["id"]).count() == 1
