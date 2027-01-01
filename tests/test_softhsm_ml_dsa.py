"""ML-DSA CA keys in a PKCS#11 token — EXPERIMENTAL BRANCH `experimental/softhsm-ml-dsa`.

This file, like everything marked "experimental branch" in the code, was written
with an AI coding assistant (Claude Code). It is not part of a Chancery release.

No SoftHSM release (2.7.0 is the newest) implements ML-DSA; upstream's unreleased
`main` branch does, and the image of this branch builds the module from a pinned
commit of it. The backend asks the token which of the two it is talking to.

Two groups of tests:

* **Whatever module is installed** — capability detection, the refusals and the
  page texts, with the token's answer replaced by a stub. They need no SoftHSM
  at all, so they also run in a plain virtual environment.
* **A module that has ML-DSA** (the `ml_dsa_token` fixture) — the real thing: keys
  generated in the token, certificates, CRLs and OCSP responses signed there.
  They skip on a SoftHSM release (the CI `test` job, a plain Alpine container)
  and run in the image this branch builds and in its CI job `softhsm-ml-dsa`.

ML-DSA signing is randomised ("hedged") in the token and in pyca alike, so there
is no byte parity to assert, unlike RSA and EdDSA. What can be compared byte for
byte is everything that is signed (the TBS) and the AlgorithmIdentifier; the
signature itself is verified with the public key, as the ECDSA tests do.
"""
import os
import secrets
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

pytest.importorskip("pkcs11")  # the stubs still need python-pkcs11's names

from asn1crypto import crl as asn1_crl, ocsp as asn1_ocsp, x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from app.models import Certificate
from app.services import algorithm_status, ca_service, cert_service, crl_service, ocsp_service, pqc
from app.services.keybackend import get_backend, hsm_holds, pkcs11_session
from app.services.keybackend import softhsm
from app.services.keybackend.base import OcspResponseSpec
from app.services.keybackend.softhsm import Pkcs11Backend

PASSPHRASE = "test-passphrase"
DER = serialization.Encoding.DER

# key type, pyca public class, the certificate's signature OID, signature bytes (FIPS 204)
ML_DSA = [
    ("ML-DSA-44", mldsa.MLDSA44PublicKey, SignatureAlgorithmOID.ML_DSA_44, 2420),
    ("ML-DSA-65", mldsa.MLDSA65PublicKey, SignatureAlgorithmOID.ML_DSA_65, 3309),
    ("ML-DSA-87", mldsa.MLDSA87PublicKey, SignatureAlgorithmOID.ML_DSA_87, 4627),
]
PQ_NAMES = [row[0] for row in ML_DSA]


# ---------------------------------------------------------------------------
# fixtures and helpers

@pytest.fixture
def fake_hsm(app, tmp_path, monkeypatch):
    """The HSM backend "configured" without any PKCS#11 library behind it: a
    module file that exists and a user PIN. A test using it stubs what the token
    would answer (`pkcs11_session.mechanisms`)."""
    module = tmp_path / "libfake-pkcs11.so"
    module.write_bytes(b"")
    monkeypatch.setitem(app.config, "PKCS11_MODULE", str(module))
    monkeypatch.setitem(app.config, "PKCS11_USER_PIN", "0000")
    monkeypatch.setattr(softhsm, "_ml_dsa_seen", {})
    return str(module)


def _token_offers(monkeypatch, ml_dsa):
    """Stub the token's mechanism list: a module with or without ML-DSA."""
    from pkcs11 import Mechanism
    offered = {Mechanism.SHA256_RSA_PKCS, Mechanism.ECDSA, Mechanism.EDDSA}
    if ml_dsa:
        offered |= {Mechanism.ML_DSA_KEY_PAIR_GEN, Mechanism.ML_DSA}
    monkeypatch.setattr(pkcs11_session, "mechanisms", lambda: set(offered))


def _no_token_access(monkeypatch):
    """Any attempt to open a token session fails the test."""
    def refuse(*_a, **_k):
        raise AssertionError("a token session was opened")
    monkeypatch.setattr(pkcs11_session, "session_scope", refuse)


@pytest.fixture
def hsm_config(app, softhsm_token):
    """Point app config at the session SoftHSM token; reset session caches."""
    keys = ("KEY_BACKEND", "PKCS11_MODULE", "PKCS11_TOKEN_LABEL", "PKCS11_USER_PIN")
    prev = {k: app.config.get(k) for k in keys}
    app.config["PKCS11_MODULE"] = softhsm_token["module"]
    app.config["PKCS11_TOKEN_LABEL"] = softhsm_token["label"]
    app.config["PKCS11_USER_PIN"] = softhsm_token["user_pin"]
    pkcs11_session.reset()
    yield softhsm_token
    for k, v in prev.items():
        app.config[k] = v
    pkcs11_session.reset()


@pytest.fixture
def ml_dsa_token(app, hsm_config):
    """The session token, when its module can hold ML-DSA keys. Where the module
    is supposed to (this branch's image and its CI job set
    CHANCERY_REQUIRE_ML_DSA_TOKEN=1), a module without ML-DSA is a failure, not
    a skip — otherwise the whole group could go missing without anyone noticing."""
    with app.app_context():
        if not Pkcs11Backend.ml_dsa_available():
            if os.environ.get("CHANCERY_REQUIRE_ML_DSA_TOKEN"):
                pytest.fail("CHANCERY_REQUIRE_ML_DSA_TOKEN is set, but the SoftHSM module has no ML-DSA mechanism")
            pytest.skip("the installed SoftHSM has no ML-DSA mechanism (a release up to 2.7.0)")
    return hsm_config


def _x(ca):
    return x509.load_pem_x509_certificate(ca.certificate_pem.encode())


def _root(name, key_type, key_size=0, backend="softhsm"):
    return ca_service.create_root_ca(
        name=name, subject_attrs={"CN": name}, key_type=key_type, key_size=key_size,
        validity_days=3650, passphrase=PASSPHRASE, backend=backend)


def _leaf(ca, cn, key_type="EC", key_size=384):
    return cert_service.create_certificate(ca, {"CN": cn}, [], 30, PASSPHRASE,
                                           key_type=key_type, key_size=key_size)


def _label(prefix):
    return f"{prefix}-{secrets.token_hex(4)}"


def _hsm_view(ca, label):
    """A stand-in CA that reads as HSM-backed, its key being the token object `label`."""
    return SimpleNamespace(certificate_pem=ca.certificate_pem, key_label=label, key_backend="softhsm",
                           private_key_enc=b"", has_signing_key=True, key_type=ca.key_type,
                           key_size=ca.key_size)


def _login(client):
    client.post("/auth/login", data={"username": "testadmin", "password": "adminpass"})


# ---------------------------------------------------------------------------
# whatever module is installed: what the backend concludes from the token's answer

class TestCapabilityDetection:
    def test_an_unconfigured_hsm_is_a_no_and_the_library_is_not_loaded(self, app, monkeypatch):
        asked = []
        monkeypatch.setattr(pkcs11_session, "mechanisms", lambda: asked.append(1) or set())
        with app.app_context():
            monkeypatch.setitem(app.config, "PKCS11_USER_PIN", None)
            assert Pkcs11Backend.ml_dsa_available() is False
            assert not hsm_holds("ML-DSA-65") and not hsm_holds("RSA")
            monkeypatch.setitem(app.config, "PKCS11_USER_PIN", "0000")
            monkeypatch.setitem(app.config, "PKCS11_MODULE", "/nonexistent/libsofthsm2.so")
            assert Pkcs11Backend.ml_dsa_available() is False
        assert asked == []
        assert Pkcs11Backend.ml_dsa_available() is False  # no application context at all

    @pytest.mark.parametrize("offered,expected", [
        (("ML_DSA_KEY_PAIR_GEN", "ML_DSA"), True),
        (("ML_DSA",), False),               # could sign, could not make the key
        (("ML_DSA_KEY_PAIR_GEN",), False),
        ((), False),                        # every SoftHSM release
    ])
    def test_the_answer_is_read_from_the_mechanism_list(self, app, fake_hsm, monkeypatch, offered, expected):
        from pkcs11 import Mechanism
        mechanisms = {getattr(Mechanism, name) for name in offered} | {Mechanism.SHA256_RSA_PKCS, Mechanism.EDDSA}
        monkeypatch.setattr(pkcs11_session, "mechanisms", lambda: mechanisms)
        with app.app_context():
            backend = get_backend("softhsm")
            assert Pkcs11Backend.ml_dsa_available() is expected
            for key_type in PQ_NAMES:
                assert backend.supports_key_type(key_type) is expected
                assert hsm_holds(key_type) is expected
                # generating is one thing, taking an existing key another: never
                assert backend.supports_key_import(key_type) is False
            for key_type in ("RSA", "EC", "ED25519", "ED448"):
                assert backend.supports_key_type(key_type) and backend.supports_key_import(key_type)
                assert hsm_holds(key_type)
            for key_type in ("ML-KEM-768", "ML-KEM-1024"):  # cannot sign: never a CA key, in any module
                assert not backend.supports_key_type(key_type) and not hsm_holds(key_type)
            assert get_backend("software").supports_key_import("ML-DSA-65")

    def test_a_module_is_asked_once_and_a_failure_is_not_an_answer(self, app, fake_hsm, monkeypatch):
        from pkcs11 import Mechanism
        calls = []

        def unreachable():
            calls.append("failed")
            raise RuntimeError("no token yet")

        def reachable():
            calls.append("answered")
            return {Mechanism.ML_DSA_KEY_PAIR_GEN, Mechanism.ML_DSA}

        with app.app_context():
            monkeypatch.setattr(pkcs11_session, "mechanisms", unreachable)
            assert Pkcs11Backend.ml_dsa_available() is False
            assert Pkcs11Backend.ml_dsa_available() is False
            assert calls == ["failed", "failed"]            # nothing was stored
            monkeypatch.setattr(pkcs11_session, "mechanisms", reachable)
            assert Pkcs11Backend.ml_dsa_available() is True
            assert Pkcs11Backend.ml_dsa_available() is True
            assert calls.count("answered") == 1             # stored for the process
            # another module is another question
            other = fake_hsm + ".other"
            open(other, "wb").close()
            monkeypatch.setitem(app.config, "PKCS11_MODULE", other)
            monkeypatch.setattr(pkcs11_session, "mechanisms", lambda: set())
            assert Pkcs11Backend.ml_dsa_available() is False


class TestRefusals:
    def test_a_module_without_ml_dsa_refuses_before_any_session(self, app, db, fake_hsm, monkeypatch):
        _token_offers(monkeypatch, ml_dsa=False)
        _no_token_access(monkeypatch)
        with app.app_context():
            for key_type in PQ_NAMES:
                with pytest.raises(ValueError, match=f"{key_type} keys cannot be held in the HSM token") as exc:
                    _root(f"Refused {key_type}", key_type)
                assert "no SoftHSM release up to 2.7.0" in str(exc.value)
                assert "use the software key backend" in str(exc.value)
            assert ca_service.CertificateAuthority.query.count() == 0

    @pytest.mark.parametrize("ml_dsa", [True, False])
    def test_an_existing_key_is_never_imported(self, app, fake_hsm, monkeypatch, ml_dsa):
        _token_offers(monkeypatch, ml_dsa=ml_dsa)
        _no_token_access(monkeypatch)
        with app.app_context():
            backend = get_backend("softhsm")
            expected = "cannot be moved into the HSM token" if ml_dsa else "cannot be held in the HSM token"
            with pytest.raises(ValueError, match=expected) as exc:
                backend.import_ca_key(mldsa.MLDSA65PrivateKey.generate(), label="never")
            if ml_dsa:
                assert "An existing ML-DSA-65 key" in str(exc.value) and "only the seed" in str(exc.value)
            # a key-encapsulation key is refused by every module
            with pytest.raises(ValueError, match="ML-KEM-768 keys cannot be held in the HSM token"):
                backend.import_ca_key(mlkem.MLKEM768PrivateKey.generate(), label="never")

    @pytest.mark.parametrize("ml_dsa", [True, False])
    def test_migration_leaves_a_software_ml_dsa_ca_alone_and_says_why(self, app, db, fake_hsm, monkeypatch, ml_dsa):
        _token_offers(monkeypatch, ml_dsa=ml_dsa)
        _no_token_access(monkeypatch)
        with app.app_context():
            pq = _root("Stays Software", "ML-DSA-65", backend="software")
            pq_id, enc = pq.id, pq.private_key_enc
            runner = app.test_cli_runner()

            named = runner.invoke(args=["keys", "migrate-to-hsm", "--ca-id", str(pq_id), "--yes"])
            assert named.exit_code != 0
            bulk = runner.invoke(args=["keys", "migrate-to-hsm", "--dry-run"])
            assert bulk.exit_code == 0, bulk.output
            if ml_dsa:
                assert "an existing ML-DSA-65 key cannot be moved into the HSM token" in named.output
                assert "A new CA can be created with its key in the token." in named.output
                assert (f"Skipping [{pq_id}] Stays Software: an existing ML-DSA-65 key cannot be moved into "
                        "the HSM token.") in bulk.output
            else:
                assert "has an ML-DSA-65 key, which the HSM token cannot hold" in named.output
                assert "the PKCS#11 module in use has no ML-DSA mechanism" in named.output
                assert f"Skipping [{pq_id}] Stays Software: an ML-DSA-65 key cannot be held in the HSM token." in bulk.output
            assert "No software-keyed CAs to migrate." in bulk.output

            db.session.expire_all()
            pq = db.session.get(ca_service.CertificateAuthority, pq_id)
            assert (pq.key_backend, pq.key_label, pq.private_key_enc) == ("software", None, enc)

    def test_a_token_key_under_a_module_without_ml_dsa_is_refused_with_the_reason(self, app, db, fake_hsm, monkeypatch):
        """What a release image makes of a CA created on this branch: its ML-DSA key
        is in the token, the module cannot use it. No PKCS#11 error, the reason."""
        _token_offers(monkeypatch, ml_dsa=False)
        _no_token_access(monkeypatch)
        with app.app_context():
            ca = _root("Made Elsewhere", "ML-DSA-65", backend="software")
            ca.key_backend, ca.key_label, ca.private_key_enc = "softhsm", "made-elsewhere", b""
            db.session.commit()
            with pytest.raises(ValueError, match="ML-DSA-65 keys cannot be held in the HSM token"):
                _leaf(ca, "refused.example")
            with pytest.raises(ValueError, match="cannot be held in the HSM token"):
                crl_service.generate_crl(ca, PASSPHRASE)
            with pytest.raises(ValueError, match="cannot be held in the HSM token"):
                get_backend("softhsm").verify_signing_key(ca)


class TestPages:
    def test_notice_texts(self):
        for key_type in PQ_NAMES:
            assert algorithm_status.hsm_notice(key_type) == "An ML-DSA key cannot be kept in the HSM"
            assert (algorithm_status.hsm_notice(key_type, hsm_holds=True)
                    == "An existing ML-DSA key cannot be moved into the HSM")
        for key_type in ("RSA", "EC", "ED25519", "ML-KEM-768"):
            assert algorithm_status.hsm_notice(key_type, hsm_holds=True) is None
        assert algorithm_status.HSM_PQ_CAPABLE_TEXT.startswith("Experimental: ")
        assert "cannot be moved into the token later" in algorithm_status.HSM_PQ_CAPABLE_TEXT
        assert "released SoftHSM cannot sign" in algorithm_status.HSM_PQ_CAPABLE_TEXT

    @pytest.mark.parametrize("ml_dsa", [True, False])
    def test_the_ca_form_follows_the_module(self, client, admin_user, app, fake_hsm, monkeypatch, ml_dsa):
        _token_offers(monkeypatch, ml_dsa=ml_dsa)
        _login(client)
        page = client.get("/ca/create").get_data(as_text=True)
        assert f"var hsmHoldsMlDsa = {'true' if ml_dsa else 'false'};" in page
        assert 'value="softhsm"' in page
        if ml_dsa:
            assert 'id="pq_hsm_capable_note"' in page and 'id="pq_hsm_note"' not in page
            assert "Experimental: the HSM module of this server can hold an ML-DSA key" in page
            assert "An ML-DSA key cannot be kept in the HSM." not in page
        else:
            assert 'id="pq_hsm_note"' in page and 'id="pq_hsm_capable_note"' not in page
            assert "An ML-DSA key cannot be kept in the HSM." in page
            assert "The PKCS#11 module in use has no ML-DSA mechanism" in page

    @pytest.mark.parametrize("ml_dsa", [True, False])
    def test_a_software_ml_dsa_ca_says_why_it_is_not_in_the_token(self, client, admin_user, app, db, fake_hsm,
                                                               monkeypatch, ml_dsa):
        _token_offers(monkeypatch, ml_dsa=ml_dsa)
        with app.app_context():
            ca_id = _root("Soft PQ", "ML-DSA-65", backend="software").id
        _login(client)
        page = client.get(f"/ca/{ca_id}").get_data(as_text=True)
        assert 'id="hsm_pq_reason"' in page
        assert ("An existing ML-DSA key cannot be moved into the HSM" in page) is ml_dsa
        assert ("An ML-DSA key cannot be kept in the HSM" in page) is (not ml_dsa)
        assert 'id="hsm_pq_experimental"' not in page and 'id="hsm_pq_unusable"' not in page

    @pytest.mark.parametrize("ml_dsa", [True, False])
    def test_a_token_ml_dsa_ca_says_what_it_depends_on(self, client, admin_user, app, db, fake_hsm, monkeypatch, ml_dsa):
        _token_offers(monkeypatch, ml_dsa=ml_dsa)
        with app.app_context():
            ca = _root("Token PQ", "ML-DSA-65", backend="software")
            ca.key_backend, ca.key_label, ca.private_key_enc = "softhsm", "token-pq", b""
            db.session.commit()
            ca_id = ca.id
            classic = _root("Token Classic", "EC", 384, backend="software")
            classic.key_backend, classic.key_label, classic.private_key_enc = "softhsm", "token-ec", b""
            db.session.commit()
            classic_id = classic.id
        _login(client)
        page = client.get(f"/ca/{ca_id}").get_data(as_text=True)
        assert ('id="hsm_pq_experimental"' in page) is ml_dsa
        assert ('id="hsm_pq_unusable"' in page) is (not ml_dsa)
        if not ml_dsa:
            assert "so this CA cannot sign here" in page
        # a classical key in the token carries neither note
        page = client.get(f"/ca/{classic_id}").get_data(as_text=True)
        assert 'id="hsm_pq_experimental"' not in page and 'id="hsm_pq_unusable"' not in page


# ---------------------------------------------------------------------------
# a module that has ML-DSA: keys made in the token, objects signed there

@pytest.mark.parametrize("key_type,pub_cls,oid,sig_len", ML_DSA)
def test_the_key_pair_is_generated_in_the_token(app, db, ml_dsa_token, key_type, pub_cls, oid, sig_len):
    from pkcs11 import Attribute, KeyType, ObjectClass
    with app.app_context():
        label = _label(f"gen-{key_type.lower()}")
        public_key, ref = get_backend("softhsm").generate_ca_key(key_type, 0, label=label)
        assert ref == label and isinstance(public_key, pub_cls)
        ski = x509.SubjectKeyIdentifier.from_public_key(public_key).digest
        with pkcs11_session.session_scope() as session:
            priv = session.get_key(object_class=ObjectClass.PRIVATE_KEY, label=label)
            pub = session.get_key(object_class=ObjectClass.PUBLIC_KEY, label=label)
            assert priv[Attribute.KEY_TYPE] == KeyType.ML_DSA and pub[Attribute.KEY_TYPE] == KeyType.ML_DSA
            assert priv[Attribute.SENSITIVE] is True and priv[Attribute.EXTRACTABLE] is False
            assert priv[Attribute.SIGN] is True and priv[Attribute.TOKEN] is True
            for secret_attribute in (Attribute.VALUE, Attribute.SEED):  # neither form of the private key
                with pytest.raises(Exception):
                    priv[secret_attribute]
            assert bytes(pub[Attribute.VALUE]) == public_key.public_bytes_raw()
            assert bytes(priv[Attribute.ID]) == ski == bytes(pub[Attribute.ID])  # both halves, G5-2

        message = os.urandom(48)
        signature = Pkcs11Backend._sign_in_token(message, label, key_type, None)
        assert len(signature) == sig_len
        public_key.verify(signature, message)        # pure ML-DSA, empty context: what X.509 uses
        with pytest.raises(InvalidSignature):
            public_key.verify(signature, message + b"!")
        with pytest.raises(InvalidSignature):
            public_key.verify(signature, message, b"some context")


@pytest.mark.parametrize("key_type,pub_cls,oid,sig_len", ML_DSA)
def test_certificate_crl_and_ocsp_match_the_software_backend(app, db, ml_dsa_token, key_type, pub_cls, oid, sig_len):
    """The parity gate for a randomised algorithm: the same builder signed by the
    software backend and by the token gives the same TBS bytes and the same
    AlgorithmIdentifier (the id-ml-dsa OID, no parameters), and the token's
    signature verifies with the token key and with no other."""
    with app.app_context():
        soft = _root(f"Parity {key_type}", key_type, backend="software")
        label = _label("parity")
        token_public, _ = get_backend("softhsm").generate_ca_key(key_type, 0, label=label)
        hsm = _hsm_view(soft, label)
        software, token = get_backend("software"), Pkcs11Backend()
        ca_cert = _x(soft)
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)

        # --- certificate
        leaf_key = ec.generate_private_key(ec.SECP384R1())
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "parity.example")]))
                   .issuer_name(ca_cert.subject).public_key(leaf_key.public_key()).serial_number(0x0BADC0DE)
                   .not_valid_before(now).not_valid_after(now + timedelta(days=90))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True))
        leaf_der = software.sign_certificate(builder, soft, secret=PASSPHRASE)
        hsm_der = token.sign_certificate(builder, hsm)
        a, b = asn1_x509.Certificate.load(leaf_der), asn1_x509.Certificate.load(hsm_der)
        assert a["tbs_certificate"].dump() == b["tbs_certificate"].dump()
        assert a["signature_algorithm"].dump() == b["signature_algorithm"].dump()
        assert b["signature_algorithm"]["algorithm"].dotted == pqc.ML_DSA[key_type]["oid"]
        assert len(b["signature_algorithm"].dump()) == 13          # SEQUENCE { OID }: no parameters (RFC 9881)
        cert = x509.load_der_x509_certificate(hsm_der)
        assert cert.signature_algorithm_oid == oid and len(cert.signature) == sig_len
        token_public.verify(cert.signature, cert.tbs_certificate_bytes)
        with pytest.raises(InvalidSignature):                      # ... and it is the token's signature
            ca_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes)

        # --- CRL
        crl_builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
                       .last_update(now).next_update(now + timedelta(days=7))
                       .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(0x1234)
                                                .revocation_date(now).build())
                       .add_extension(x509.CRLNumber(7), critical=False))
        soft_crl = software.sign_crl(crl_builder, soft, secret=PASSPHRASE)
        hsm_der = token.sign_crl(crl_builder, hsm)
        a, b = asn1_crl.CertificateList.load(soft_crl), asn1_crl.CertificateList.load(hsm_der)
        assert a["tbs_cert_list"].dump() == b["tbs_cert_list"].dump()
        assert a["signature_algorithm"].dump() == b["signature_algorithm"].dump()
        crl = x509.load_der_x509_crl(hsm_der)
        assert crl.signature_algorithm_oid == oid
        token_public.verify(crl.signature, crl.tbs_certlist_bytes)

        # --- OCSP (assembled with asn1crypto on the token path, built by pyca on the software path)
        issuer_der = ca_cert.public_bytes(DER)
        for status, revoked_at, reason in (
                (ocsp.OCSPCertStatus.GOOD, None, None),
                (ocsp.OCSPCertStatus.REVOKED, datetime(2026, 1, 2, tzinfo=timezone.utc),
                 x509.ReasonFlags.key_compromise)):
            spec = OcspResponseSpec(subject_cert_der=leaf_der, issuer_cert_der=issuer_der, cert_status=status,
                                    this_update=now, next_update=now + timedelta(days=1),
                                    revocation_time=revoked_at, revocation_reason=reason,
                                    algorithm=hashes.SHA256())
            rs = ocsp.load_der_ocsp_response(software.sign_ocsp(spec, soft, secret=PASSPHRASE))
            hsm_resp = token.sign_ocsp(spec, hsm)
            rh = ocsp.load_der_ocsp_response(hsm_resp)
            assert rh.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
            assert rh.certificate_status == rs.certificate_status == status
            assert (rh.serial_number, rh.issuer_key_hash, rh.issuer_name_hash, rh.responder_key_hash) == (
                rs.serial_number, rs.issuer_key_hash, rs.issuer_name_hash, rs.responder_key_hash)
            assert rh.hash_algorithm.name == rs.hash_algorithm.name
            assert rh.signature_algorithm_oid == rs.signature_algorithm_oid == oid
            basic = asn1_ocsp.OCSPResponse.load(hsm_resp)["response_bytes"]["response"].parsed
            assert len(basic["signature_algorithm"].dump()) == 13
            token_public.verify(rh.signature, rh.tbs_response_bytes)


@pytest.mark.parametrize("key_type,pub_cls,oid,sig_len", ML_DSA)
def test_a_root_with_its_key_in_the_token_end_to_end(app, db, ml_dsa_token, key_type, pub_cls, oid, sig_len):
    with app.app_context():
        ocsp_service._response_cache.clear()
        ca = _root(f"Token Root {key_type}", key_type)
        assert (ca.key_backend, ca.private_key_enc) == ("softhsm", b"") and ca.key_label
        assert (ca.key_type, ca.key_size) == (key_type, pqc.KEY_SIZES[key_type])
        assert ca.has_signing_key and not ca.is_exportable and not ca.pkcs12_exportable
        ca_cert = _x(ca)
        assert isinstance(ca_cert.public_key(), pub_cls) and ca_cert.signature_algorithm_oid == oid
        ca_cert.verify_directly_issued_by(ca_cert)                 # self-signed in the token
        Pkcs11Backend().verify_signing_key(ca)                     # CORE-3
        with pytest.raises(ValueError, match="held in the HSM token and cannot be exported"):
            ca_service.export_ca_key_pem(ca, PASSPHRASE)

        # the initial CRL was published at creation, signed in the token
        crl = x509.load_pem_x509_crl(ca.crl_pem.encode())
        ca_cert.public_key().verify(crl.signature, crl.tbs_certlist_bytes)

        # the token signs for every kind of subject key
        issued = {}
        for leaf_type, leaf_size in (("RSA", 2048), ("EC", 384), ("ED25519", 0), ("ML-DSA-44", 0), ("ML-KEM-768", 0)):
            cert = _leaf(ca, f"{leaf_type.lower()}.token-pq.example", leaf_type, leaf_size)
            leaf = x509.load_pem_x509_certificate(cert.certificate_pem.encode())
            leaf.verify_directly_issued_by(ca_cert)
            assert leaf.signature_algorithm_oid == oid
            issued[leaf_type] = (cert, leaf)

        # a certificate request, signed by the token
        from app.services import csr_service
        csr_model, _key_pem, _ = csr_service.create_csr({"CN": "csr.token-pq.example"}, ["csr.token-pq.example"],
                                                        "EC", 256, None)
        db.session.commit()
        signed = cert_service.sign_csr(csr_model, ca, 30, PASSPHRASE)
        x509.load_pem_x509_certificate(signed.certificate_pem.encode()).verify_directly_issued_by(ca_cert)

        # OCSP through the public responder path: the CA answers with its token key
        cert, leaf = issued["EC"]

        def status_of():
            request = ocsp.OCSPRequestBuilder().add_certificate(leaf, ca_cert, hashes.SHA256()).build()
            response = ocsp.load_der_ocsp_response(
                ocsp_service.build_ocsp_response(request.public_bytes(DER), ca, PASSPHRASE))
            assert response.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
            assert response.signature_algorithm_oid == oid
            ca_cert.public_key().verify(response.signature, response.tbs_response_bytes)
            return response.certificate_status

        assert status_of() == ocsp.OCSPCertStatus.GOOD
        crl_service.revoke_certificate(cert.id, passphrase=PASSPHRASE)
        crl = x509.load_pem_x509_crl(ca.crl_pem.encode())
        ca_cert.public_key().verify(crl.signature, crl.tbs_certlist_bytes)
        assert crl.get_revoked_certificate_by_serial_number(int(cert.serial_number, 16)) is not None
        assert status_of() == ocsp.OCSPCertStatus.REVOKED

        # renewal of a certificate this CA issued, signed in the token again
        renewed = cert_service.renew_certificate(issued["RSA"][0], PASSPHRASE)
        db.session.commit()
        x509.load_pem_x509_certificate(renewed.certificate_pem.encode()).verify_directly_issued_by(ca_cert)


def test_hierarchies_across_backends_and_algorithms(app, db, ml_dsa_token):
    with app.app_context():
        root = _root("Token PQ Root", "ML-DSA-65")
        root_cert = _x(root)
        children = [
            ("Soft RSA under token PQ", "RSA", 2048, "software"),
            ("Soft PQ under token PQ", "ML-DSA-44", 0, "software"),
            ("Token EC under token PQ", "EC", 384, "softhsm"),
            ("Token PQ under token PQ", "ML-DSA-87", 0, "softhsm"),
        ]
        for name, key_type, key_size, backend in children:
            child = ca_service.create_intermediate_ca(name, root, {"CN": name}, key_type, key_size, 1825,
                                                      PASSPHRASE, backend=backend)
            assert child.key_backend == backend
            child_cert = _x(child)
            child_cert.verify_directly_issued_by(root_cert)
            assert child_cert.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
            leaf = x509.load_pem_x509_certificate(_leaf(child, f"leaf-{child.id}.example").certificate_pem.encode())
            leaf.verify_directly_issued_by(child_cert)
            chain = x509.load_pem_x509_certificates(ca_service.get_ca_chain(child).encode())
            assert chain[0] == child_cert and chain[-1] == root_cert

        # the other way round: a classical software root certifies a key in the token
        classic = _root("Soft EC Root", "EC", 384, backend="software")
        inter = ca_service.create_intermediate_ca("Token PQ under soft EC", classic, {"CN": "Token PQ under soft EC"},
                                                  "ML-DSA-65", 0, 1825, PASSPHRASE, backend="softhsm")
        inter_cert = _x(inter)
        inter_cert.verify_directly_issued_by(_x(classic))
        assert isinstance(inter_cert.public_key(), mldsa.MLDSA65PublicKey) and inter.private_key_enc == b""
        leaf = x509.load_pem_x509_certificate(_leaf(inter, "deep.example", "ML-DSA-44", 0).certificate_pem.encode())
        leaf.verify_directly_issued_by(inter_cert)


def test_the_delegated_ocsp_responder_of_a_token_ca(app, db, ml_dsa_token, monkeypatch):
    with app.app_context():
        monkeypatch.setitem(app.config, "OCSP_DELEGATED_RESPONDER", True)
        ocsp_service._response_cache.clear()
        ca = _root("Token Resp Root", "ML-DSA-65")
        ca_cert = _x(ca)
        # the responder certificate is signed in the token; its own key is a software ML-DSA key
        assert ocsp_service.ensure_responder(ca, PASSPHRASE) is True
        db.session.commit()
        responder = ocsp_service.responder_certificate(ca)
        responder.verify_directly_issued_by(ca_cert)
        assert isinstance(responder.public_key(), mldsa.MLDSA65PublicKey)
        assert ca.ocsp_responder_key_enc and ca.private_key_enc == b""
        leaf = x509.load_pem_x509_certificate(_leaf(ca, "delegated.example").certificate_pem.encode())
        request = ocsp.OCSPRequestBuilder().add_certificate(leaf, ca_cert, hashes.SHA256()).build()
        response = ocsp.load_der_ocsp_response(
            ocsp_service.build_ocsp_response(request.public_bytes(DER), ca, PASSPHRASE))
        assert response.certificate_status == ocsp.OCSPCertStatus.GOOD
        assert response.certificates == [responder]
        responder.public_key().verify(response.signature, response.tbs_response_bytes)


def test_reissue_and_cross_signing_with_a_token_key(app, db, ml_dsa_token):
    with app.app_context():
        pq = _root("Token PQ Cross", "ML-DSA-65")
        classic = _root("Soft RSA Cross", "RSA", 2048, backend="software")
        public_before = _x(pq).public_key().public_bytes_raw()
        old_serial = pq.serial_number

        ca_service.reissue_ca_certificate(pq, PASSPHRASE, validity_days=365)
        db.session.commit()
        assert pq.serial_number != old_serial
        _x(pq).verify_directly_issued_by(_x(pq))
        assert _x(pq).public_key().public_bytes_raw() == public_before     # the same key in the token

        # the token key certifies the RSA CA ...
        alt = ca_service.cross_sign_ca(classic, pq, PASSPHRASE, validity_days=365)
        cross = x509.load_pem_x509_certificate(alt.certificate_pem.encode())
        assert isinstance(cross.public_key(), rsa.RSAPublicKey)
        assert cross.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
        cross.verify_directly_issued_by(_x(pq))
        # ... and the RSA CA certifies the token key
        alt = ca_service.cross_sign_ca(pq, classic, PASSPHRASE, validity_days=365)
        cross = x509.load_pem_x509_certificate(alt.certificate_pem.encode())
        assert cross.public_key().public_bytes_raw() == public_before
        cross.verify_directly_issued_by(_x(classic))


def test_the_form_and_the_api_create_and_use_a_token_ca(client, admin_user, app, db, ml_dsa_token):
    _login(client)
    page = client.get("/ca/create").get_data(as_text=True)
    assert 'id="pq_hsm_capable_note"' in page and 'id="pq_hsm_note"' not in page
    assert "var hsmHoldsMlDsa = true;" in page

    resp = client.post("/ca/create", data={
        "mode": "generate", "name": "UI Token PQ", "cn": "UI Token PQ", "key_type": "ML-DSA-65",
        "validity_days": "3650", "ca_type": "root", "key_backend": "softhsm"}, headers={"Accept": "application/json"})
    assert resp.status_code == 201, resp.data
    body = resp.get_json()
    assert (body["key_backend"], body["key_type"], body["is_exportable"]) == ("softhsm", "ML-DSA-65", False)
    ca_id = body["id"]

    page = client.get(f"/ca/{ca_id}").get_data(as_text=True)
    assert 'id="hsm_pq_experimental"' in page and 'id="hsm_pq_unusable"' not in page
    assert "Held in HSM token (non-exportable)" in page

    resp = client.post("/certificates/create", data={
        "cn": "ui.token-pq.example", "ca_id": str(ca_id), "key_type": "EC", "key_size": "384",
        "validity_days": "30", "san": "DNS:ui.token-pq.example"}, headers={"Accept": "application/json"})
    assert resp.status_code == 201, resp.data
    with app.app_context():
        ca = db.session.get(ca_service.CertificateAuthority, ca_id)
        cert = db.session.get(Certificate, resp.get_json()["id"])
        x509.load_pem_x509_certificate(cert.certificate_pem.encode()).verify_directly_issued_by(_x(ca))

    # the key cannot leave the token: the export is refused with the reason (flash + back to the CA)
    resp = client.post(f"/ca/{ca_id}/download?format=key")
    assert resp.status_code == 302 and resp.headers["Location"].endswith(f"/ca/{ca_id}")
    assert b"PRIVATE KEY" not in resp.data
    page = client.get(f"/ca/{ca_id}").get_data(as_text=True)
    assert "held in the HSM token and cannot be exported" in page


def test_migration_with_a_real_token_moves_the_classical_keys_only(app, db, ml_dsa_token):
    from pkcs11 import Attribute, ObjectClass

    def private_objects():
        with pkcs11_session.session_scope() as session:
            return len(list(session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY})))

    with app.app_context():
        pq = _root("Stay Software PQ", "ML-DSA-65", backend="software")
        classic = _root("Go To Token EC", "EC", 384, backend="software")
        pq_id, classic_id, enc = pq.id, classic.id, pq.private_key_enc
        before = private_objects()
        result = app.test_cli_runner().invoke(args=["keys", "migrate-to-hsm"], input="y\n")
        assert result.exit_code == 0, result.output
        assert (f"Skipping [{pq_id}] Stay Software PQ: an existing ML-DSA-65 key cannot be moved into the "
                "HSM token.") in result.output
        db.session.expire_all()
        pq = db.session.get(ca_service.CertificateAuthority, pq_id)
        assert (pq.key_backend, pq.private_key_enc) == ("software", enc)
        assert db.session.get(ca_service.CertificateAuthority, classic_id).key_backend == "softhsm"
        assert private_objects() == before + 1                    # the EC key, and nothing for the ML-DSA CA
        x509.load_pem_x509_certificate(_leaf(pq, "still-software.example").certificate_pem.encode()) \
            .verify_directly_issued_by(_x(pq))


def test_a_missing_token_key_fails_verification(app, db, ml_dsa_token):
    with app.app_context():
        ca = _root("Token PQ Lost", "ML-DSA-44")
        Pkcs11Backend().verify_signing_key(ca)
        with pytest.raises(Exception):
            Pkcs11Backend().verify_signing_key(_hsm_view(ca, "no-such-label"))
        # a key that is in the token but is not this CA's does not pass either
        other = _label("other")
        get_backend("softhsm").generate_ca_key("ML-DSA-44", 0, label=other)
        with pytest.raises(InvalidSignature):
            Pkcs11Backend().verify_signing_key(_hsm_view(ca, other))


def test_the_rest_of_the_token_is_unaffected_when_the_module_loses_ml_dsa(app, db, ml_dsa_token, monkeypatch):
    """A release image on the same data: the classical keys in the token keep
    working, the ML-DSA CA is refused with the reason (see TestRefusals)."""
    with app.app_context():
        pq = _root("Token PQ Rollback", "ML-DSA-65")
        classic = _root("Token EC Rollback", "EC", 384)
        with monkeypatch.context() as released:
            released.setattr(Pkcs11Backend, "ml_dsa_available", staticmethod(lambda: False))
            with pytest.raises(ValueError, match="ML-DSA-65 keys cannot be held in the HSM token"):
                _leaf(pq, "refused.example")
            leaf = x509.load_pem_x509_certificate(_leaf(classic, "fine.example").certificate_pem.encode())
            leaf.verify_directly_issued_by(_x(classic))
        x509.load_pem_x509_certificate(_leaf(pq, "back.example").certificate_pem.encode()) \
            .verify_directly_issued_by(_x(pq))


# --- release 3.11.3 on this branch: a key generated for a CA that was then not created

@pytest.mark.parametrize("key_type", PQ_NAMES)
def test_no_ml_dsa_key_pair_stays_in_the_token_for_a_ca_that_was_not_created(app, db, ml_dsa_token, key_type):
    """Release 3.11.3 removes the key pair of a CA that was then not created
    (tests/test_softhsm.py has the classical key types). An ML-DSA pair is removed
    the same way: both of its objects carry the label the clean-up searches for."""
    def objects_in_token():
        with pkcs11_session.session_scope() as session:
            return len(list(session.get_objects({})))

    with app.app_context():
        parent = ca_service.create_root_ca(
            name=f"PQ No Sub-CAs {key_type}", subject_attrs={"CN": "PQ No Sub-CAs"}, key_type=key_type,
            key_size=0, validity_days=3650, passphrase=PASSPHRASE, backend="softhsm", path_length=0)
        before = objects_in_token()
        # the parent's path length is checked after the child's key pair exists
        with pytest.raises(ValueError, match="path length is 0"):
            ca_service.create_intermediate_ca(
                f"PQ Refused {key_type}", parent, {"CN": "PQ Refused"}, key_type, 0, 365, PASSPHRASE,
                backend="softhsm")
        assert objects_in_token() == before
        assert ca_service.CertificateAuthority.query.filter_by(name=f"PQ Refused {key_type}").count() == 0
        # the parent's own key pair is untouched: it still signs
        crl_service.generate_crl(parent, PASSPHRASE)
