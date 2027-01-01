"""SoftHSM backend tests (finding A1, Phase 2).

The correctness anchor: sign the *same* pinned certificate two ways —
SoftwareBackend with an RSA key, and Pkcs11Backend with the same key imported
into a SoftHSM token — and assert the DER is byte-identical. RSA PKCS#1 v1.5 is
deterministic, so any divergence in the TBS bytes, algorithm identifiers, or
signature encoding fails the test. EC is randomized, so there we assert the TBS
is identical and the certificate verifies.

Skips entirely where python-pkcs11 / SoftHSM are not installed; CI installs
softhsm2 so this runs in the pipeline and gates the published image.
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

pytest.importorskip("pkcs11")  # skip whole module if the library is absent

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, mldsa, mlkem, padding
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from app.services import ca_service, cert_service, crl_service, ocsp_service
from app.services.crypto_utils import decrypt_private_key
from app.services.keybackend import get_backend, pkcs11_session, hsm_available
from app.services.keybackend.softhsm import Pkcs11Backend
from app.services.keybackend.base import OcspResponseSpec


PASSPHRASE = "test-passphrase"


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


def _leaf_builder(ca):
    ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.example")]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(0x0BADC0DE)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )


def _hsm_ca(ca, label):
    """A stand-in CA object that reads as HSM-backed for the backend."""
    return SimpleNamespace(
        certificate_pem=ca.certificate_pem,
        key_label=label,
        key_backend="softhsm",
        private_key_enc=b"",
        has_signing_key=True,
        key_type=ca.key_type,
        key_size=ca.key_size,
    )


# --- the differential parity gate -------------------------------------------

def test_rsa_leaf_der_is_byte_identical(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="Diff Root RSA", subject_attrs={"CN": "Diff Root RSA"},
            key_type="RSA", key_size=2048, validity_days=3650, passphrase=PASSPHRASE,
        )
        ca_key = decrypt_private_key(ca.private_key_enc, PASSPHRASE)
        Pkcs11Backend().import_ca_key(ca_key, label="diff-rsa")

        builder = _leaf_builder(ca)
        soft_der = get_backend("software").sign_certificate(builder, ca, secret=PASSPHRASE)
        hsm_der = Pkcs11Backend().sign_certificate(builder, _hsm_ca(ca, "diff-rsa"))

        assert hsm_der == soft_der  # RSA is deterministic -> exact byte parity
        leaf = x509.load_der_x509_certificate(hsm_der)
        leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(ca.certificate_pem.encode()))


def test_ec_leaf_tbs_identical_and_verifies(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="Diff Root EC", subject_attrs={"CN": "Diff Root EC"},
            key_type="EC", key_size=256, validity_days=3650, passphrase=PASSPHRASE,
        )
        ca_key = decrypt_private_key(ca.private_key_enc, PASSPHRASE)
        Pkcs11Backend().import_ca_key(ca_key, label="diff-ec")

        builder = _leaf_builder(ca)
        soft_der = get_backend("software").sign_certificate(builder, ca, secret=PASSPHRASE)
        hsm_der = Pkcs11Backend().sign_certificate(builder, _hsm_ca(ca, "diff-ec"))

        # ECDSA is randomized: the signature differs, but the TBS must match...
        soft = x509.load_der_x509_certificate(soft_der)
        hsm = x509.load_der_x509_certificate(hsm_der)
        assert hsm.tbs_certificate_bytes == soft.tbs_certificate_bytes
        # ...and the token's signature must verify against the CA public key.
        hsm.verify_directly_issued_by(x509.load_pem_x509_certificate(ca.certificate_pem.encode()))


# --- key generation ---------------------------------------------------------

def test_generate_rsa_key_in_token(app, db, hsm_config):
    with app.app_context():
        pub, label = Pkcs11Backend().generate_ca_key("RSA", 2048, label="gen-rsa")
        assert isinstance(pub, rsa.RSAPublicKey)
        assert pub.key_size == 2048
        # The token holds a matching, usable private key (never left the token).
        from pkcs11 import ObjectClass, Mechanism
        data = b"to-be-signed"
        with pkcs11_session.session_scope() as s:
            priv = s.get_key(object_class=ObjectClass.PRIVATE_KEY, label=label)
            sig = priv.sign(data, mechanism=Mechanism.SHA256_RSA_PKCS)
        pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())


def test_generate_ec_key_in_token(app, db, hsm_config):
    with app.app_context():
        pub, label = Pkcs11Backend().generate_ca_key("EC", 256, label="gen-ec")
        assert isinstance(pub, ec.EllipticCurvePublicKey)
        assert pub.curve.name == "secp256r1"
        import hashlib
        from pkcs11 import ObjectClass, Mechanism
        from pkcs11.util.ec import encode_ecdsa_signature
        data = b"to-be-signed"
        with pkcs11_session.session_scope() as s:
            priv = s.get_key(object_class=ObjectClass.PRIVATE_KEY, label=label)
            raw = priv.sign(hashlib.sha256(data).digest(), mechanism=Mechanism.ECDSA)
        pub.verify(encode_ecdsa_signature(raw), data, ec.ECDSA(hashes.SHA256()))


def test_can_export_false(app, db, hsm_config):
    with app.app_context():
        assert Pkcs11Backend().can_export() is False


# --- Phase 3: CRL (byte-identical) ------------------------------------------

def test_rsa_crl_der_is_byte_identical(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="CRL Root RSA", subject_attrs={"CN": "CRL Root RSA"},
            key_type="RSA", key_size=2048, validity_days=3650, passphrase=PASSPHRASE,
        )
        ca_key = decrypt_private_key(ca.private_key_enc, PASSPHRASE)
        Pkcs11Backend().import_ca_key(ca_key, label="crl-rsa")

        ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(ca_cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=7))
            .add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(0x1234)
                .revocation_date(now)
                .build()
            )
        )
        soft = get_backend("software").sign_crl(builder, ca, secret=PASSPHRASE)
        hsm = Pkcs11Backend().sign_crl(builder, _hsm_ca(ca, "crl-rsa"))
        assert soft == hsm  # RSA deterministic -> exact byte parity
        crl = x509.load_der_x509_crl(hsm)
        assert crl.is_signature_valid(ca_cert.public_key())


# --- Phase 3: OCSP (semantic parity + verifies) -----------------------------

def _ocsp_spec(ca, leaf_der, status, algorithm, revocation_time=None, reason=None):
    ca_cert_der = x509.load_pem_x509_certificate(
        ca.certificate_pem.encode()).public_bytes(serialization.Encoding.DER)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return OcspResponseSpec(
        subject_cert_der=leaf_der, issuer_cert_der=ca_cert_der,
        cert_status=status, this_update=now, next_update=now + timedelta(days=1),
        revocation_time=revocation_time, revocation_reason=reason, algorithm=algorithm,
    )


def test_ocsp_hsm_matches_software(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="OCSP Root RSA", subject_attrs={"CN": "OCSP Root RSA"},
            key_type="RSA", key_size=2048, validity_days=3650, passphrase=PASSPHRASE,
        )
        ca_key = decrypt_private_key(ca.private_key_enc, PASSPHRASE)
        Pkcs11Backend().import_ca_key(ca_key, label="ocsp-rsa")
        ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
        leaf_der = get_backend("software").sign_certificate(
            _leaf_builder(ca), ca, secret=PASSPHRASE)

        for status, rtime, reason in [
            (ocsp.OCSPCertStatus.GOOD, None, None),
            (ocsp.OCSPCertStatus.REVOKED,
             datetime(2026, 1, 2, tzinfo=timezone.utc), x509.ReasonFlags.key_compromise),
        ]:
            spec = _ocsp_spec(ca, leaf_der, status, hashes.SHA1(), rtime, reason)
            soft = get_backend("software").sign_ocsp(spec, ca, secret=PASSPHRASE)
            hsm = Pkcs11Backend().sign_ocsp(spec, _hsm_ca(ca, "ocsp-rsa"))
            rs = ocsp.load_der_ocsp_response(soft)
            rh = ocsp.load_der_ocsp_response(hsm)
            assert rh.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
            assert rh.certificate_status == rs.certificate_status
            assert rh.serial_number == rs.serial_number
            assert rh.issuer_key_hash == rs.issuer_key_hash
            assert rh.issuer_name_hash == rs.issuer_name_hash
            assert rh.responder_key_hash == rs.responder_key_hash
            assert rh.hash_algorithm.name == rs.hash_algorithm.name
            # the token's signature verifies against the CA public key
            ca_cert.public_key().verify(
                rh.signature, rh.tbs_response_bytes,
                padding.PKCS1v15(), rh.signature_hash_algorithm)


# --- Phase 3: full HSM CA lifecycle via the services ------------------------

def test_hsm_ca_end_to_end(app, db, hsm_config):
    with app.app_context():
        app.config["KEY_BACKEND"] = "softhsm"
        ca = ca_service.create_root_ca(
            name="E2E HSM Root", subject_attrs={"CN": "E2E HSM Root"},
            key_type="RSA", key_size=2048, validity_days=3650, passphrase=PASSPHRASE,
        )
        # keyless in the DB; key lives in the token
        assert ca.key_backend == "softhsm"
        assert ca.private_key_enc == b"" and ca.key_label
        assert ca.has_signing_key and not ca.is_exportable
        # initial CRL was published at creation
        assert ca.crl_pem
        ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
        x509.load_pem_x509_crl(ca.crl_pem.encode()).is_signature_valid(ca_cert.public_key())

        # issue a leaf certificate (signed by the token)
        cert = cert_service.create_certificate(
            ca, {"CN": "leaf.example"}, [], 90, PASSPHRASE,
            key_type="RSA", key_size=2048)
        leaf = x509.load_pem_x509_certificate(cert.certificate_pem.encode())
        leaf.verify_directly_issued_by(ca_cert)

        # OCSP GOOD for that leaf, through the public responder path
        req = ocsp.OCSPRequestBuilder().add_certificate(
            leaf, ca_cert, hashes.SHA1()).build()
        resp = ocsp.load_der_ocsp_response(
            ocsp_service.build_ocsp_response(
                req.public_bytes(serialization.Encoding.DER), ca, PASSPHRASE))
        assert resp.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
        assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD

        # revoke and confirm the refreshed CRL lists it (token-signed)
        crl_service.revoke_certificate(cert.id, passphrase=PASSPHRASE)
        crl = x509.load_pem_x509_crl(ca.crl_pem.encode())
        assert crl.is_signature_valid(ca_cert.public_key())
        assert crl.get_revoked_certificate_by_serial_number(
            int(cert.serial_number, 16)) is not None


# --- Phase 3: cross-backend intermediates -----------------------------------

def test_software_root_signs_hsm_intermediate(app, db, hsm_config):
    with app.app_context():
        root = ca_service.create_root_ca(
            name="XB SW Root", subject_attrs={"CN": "XB SW Root"},
            key_type="RSA", key_size=2048, validity_days=3650,
            passphrase=PASSPHRASE, backend="software")
        inter = ca_service.create_intermediate_ca(
            "XB HSM Inter", root, {"CN": "XB HSM Inter"},
            "RSA", 2048, 1825, PASSPHRASE, backend="softhsm")
        assert inter.key_backend == "softhsm" and inter.private_key_enc == b""
        root_cert = x509.load_pem_x509_certificate(root.certificate_pem.encode())
        inter_cert = x509.load_pem_x509_certificate(inter.certificate_pem.encode())
        inter_cert.verify_directly_issued_by(root_cert)
        # the HSM intermediate can itself issue a leaf
        cert = cert_service.create_certificate(
            inter, {"CN": "leaf2"}, [], 90, PASSPHRASE, key_type="RSA", key_size=2048)
        x509.load_pem_x509_certificate(cert.certificate_pem.encode()).verify_directly_issued_by(inter_cert)


def test_hsm_root_signs_software_intermediate(app, db, hsm_config):
    with app.app_context():
        root = ca_service.create_root_ca(
            name="XB HSM Root", subject_attrs={"CN": "XB HSM Root"},
            key_type="RSA", key_size=2048, validity_days=3650,
            passphrase=PASSPHRASE, backend="softhsm")
        inter = ca_service.create_intermediate_ca(
            "XB SW Inter", root, {"CN": "XB SW Inter"},
            "RSA", 2048, 1825, PASSPHRASE, backend="software")
        assert inter.key_backend == "software" and inter.private_key_enc != b""
        root_cert = x509.load_pem_x509_certificate(root.certificate_pem.encode())
        inter_cert = x509.load_pem_x509_certificate(inter.certificate_pem.encode())
        inter_cert.verify_directly_issued_by(root_cert)


# --- Phase 4: availability, export refusal, migration CLI, route ------------

def test_hsm_available(app, db, hsm_config):
    with app.app_context():
        assert hsm_available() is True


def test_export_refused_for_hsm_ca(app, db, hsm_config):
    with app.app_context():
        app.config["KEY_BACKEND"] = "softhsm"
        ca = ca_service.create_root_ca(
            name="NoExport HSM", subject_attrs={"CN": "NoExport HSM"},
            key_type="RSA", key_size=2048, validity_days=3650, passphrase=PASSPHRASE)
        assert ca.is_exportable is False
        with pytest.raises(ValueError, match="held in the HSM"):
            ca_service.export_ca_key_pem(ca, PASSPHRASE)
        with pytest.raises(ValueError, match="held in the HSM"):
            ca_service.export_ca_pkcs12(ca, PASSPHRASE, "p12pass")


def test_migrate_to_hsm_cli(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="Migrate Me", subject_attrs={"CN": "Migrate Me"},
            key_type="RSA", key_size=2048, validity_days=3650,
            passphrase=PASSPHRASE, backend="software")
        assert ca.key_backend == "software" and ca.private_key_enc != b""
        ca_id = ca.id

        # G13-1: --yes only together with --ca-id (bulk migrations stay interactive).
        result = app.test_cli_runner().invoke(
            args=["keys", "migrate-to-hsm", "--ca-id", str(ca_id), "--yes"])
        assert result.exit_code == 0, result.output

        migrated = db.session.get(ca_service.CertificateAuthority, ca_id)
        assert migrated.key_backend == "softhsm"
        assert migrated.private_key_enc == b"" and migrated.key_label
        # still fully functional after migration: issues a verifiable leaf
        cert = cert_service.create_certificate(
            migrated, {"CN": "post-migrate"}, [], 90, PASSPHRASE,
            key_type="RSA", key_size=2048)
        ca_cert = x509.load_pem_x509_certificate(migrated.certificate_pem.encode())
        x509.load_pem_x509_certificate(cert.certificate_pem.encode()).verify_directly_issued_by(ca_cert)
        # and export is now refused
        assert migrated.is_exportable is False


def test_migrate_to_hsm_failed_verification_cleans_up(app, db, hsm_config, monkeypatch):
    """G13-1: when the post-import verification fails, the CA is left untouched
    (software-backed, key intact), the imported token object is destroyed
    instead of orphaned, and the failure is audited."""
    import app.cli as cli_module
    from app.models.audit_log import AuditLog
    from app.services.keybackend import pkcs11_session
    from pkcs11 import Attribute

    with app.app_context():
        ca = ca_service.create_root_ca(
            name="Fail Verify", subject_attrs={"CN": "Fail Verify"},
            key_type="RSA", key_size=2048, validity_days=3650,
            passphrase=PASSPHRASE, backend="software")
        ca_id, enc_before = ca.id, ca.private_key_enc
        label = "orphan-test-" + ca.serial_number[:8]

        monkeypatch.setattr(cli_module, "_key_label", lambda: label)

        def refuse(self, _ca):
            raise RuntimeError("token refused the test signature")

        monkeypatch.setattr(Pkcs11Backend, "verify_signing_key", refuse)
        result = app.test_cli_runner().invoke(
            args=["keys", "migrate-to-hsm", "--ca-id", str(ca_id), "--yes"])
        assert result.exit_code != 0
        assert "Verification failed" in result.output

        db.session.expire_all()
        again = db.session.get(ca_service.CertificateAuthority, ca_id)
        assert again.key_backend == "software"
        assert again.private_key_enc == enc_before
        assert again.key_label is None

        with pkcs11_session.session_scope() as session:
            assert list(session.get_objects({Attribute.LABEL: label})) == []

        assert AuditLog.query.filter_by(action="migrate_to_hsm_failed", target_id=ca_id).count() == 1
        # the CA still works with its software key
        cert = cert_service.create_certificate(
            again, {"CN": "still-software"}, [], 30, PASSPHRASE, key_type="RSA", key_size=2048)
        assert cert.id


def test_create_ca_route_selects_hsm_backend(client, admin_user, app, db, hsm_config):
    client.post("/auth/login", data={"username": "testadmin", "password": "adminpass"})
    resp = client.post("/ca/create", data={
        "mode": "generate", "name": "UI HSM Root", "cn": "UI HSM Root",
        "key_type": "RSA", "key_size": "2048", "validity_days": "3650",
        "ca_type": "root", "key_backend": "softhsm",
    }, follow_redirects=False)
    assert resp.status_code in (302, 303)
    with app.app_context():
        ca = ca_service.CertificateAuthority.query.filter_by(name="UI HSM Root").first()
        assert ca is not None and ca.key_backend == "softhsm"
        assert ca.private_key_enc == b"" and ca.has_signing_key


# --- HSM-3 / CORE-3 robustness ----------------------------------------------

def test_core3_verify_signing_key_rsa_ok(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="Verify RSA", subject_attrs={"CN": "Verify RSA"},
            key_type="RSA", key_size=2048, validity_days=3650, passphrase=PASSPHRASE)
        Pkcs11Backend().import_ca_key(
            decrypt_private_key(ca.private_key_enc, PASSPHRASE), label="verify-rsa")
        # CORE-3: a correctly-imported key signs-and-verifies (no exception).
        Pkcs11Backend().verify_signing_key(_hsm_ca(ca, "verify-rsa"))


def test_core3_verify_signing_key_ec_ok(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="Verify EC", subject_attrs={"CN": "Verify EC"},
            key_type="EC", key_size=256, validity_days=3650, passphrase=PASSPHRASE)
        Pkcs11Backend().import_ca_key(
            decrypt_private_key(ca.private_key_enc, PASSPHRASE), label="verify-ec")
        Pkcs11Backend().verify_signing_key(_hsm_ca(ca, "verify-ec"))


def test_core3_verify_signing_key_raises_when_token_key_missing(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="Verify Missing", subject_attrs={"CN": "Verify Missing"},
            key_type="RSA", key_size=2048, validity_days=3650, passphrase=PASSPHRASE)
        # No key imported under this label -> verification must fail (so
        # migrate-to-hsm would NOT scrub the software copy).
        with pytest.raises(Exception):
            Pkcs11Backend().verify_signing_key(_hsm_ca(ca, "no-such-label"))


def test_hsm3_session_cleared_on_error_and_reopens(app, db, hsm_config):
    with app.app_context():
        # Force an error inside session_scope: the dead handle must be dropped.
        with pytest.raises(RuntimeError):
            with pkcs11_session.session_scope() as s:
                assert s is not None and pkcs11_session._session is not None
                raise RuntimeError("boom")
        assert pkcs11_session._session is None          # HSM-3: cleared
        # A subsequent scope re-opens cleanly instead of failing forever.
        with pkcs11_session.session_scope() as s2:
            assert s2 is not None
        assert pkcs11_session._session is not None


# --- several processes on one token (the gunicorn workers) -------------------
# SoftHSM re-reads the token only when a search finds its generation counter
# changed, and a process's own object creation stores the counter it has just
# written as "seen". A process that creates right after another process did,
# with no search in between, never loads the other's objects — until 3.9.0 two
# HSM-backed CAs created one after the other by different workers left one
# worker answering "no such key" for the other's CA until the next restart.

_OTHER_PROCESS = r"""
import sys
import pkcs11
from pkcs11 import Attribute, KeyType
from pkcs11.util.ec import encode_ec_public_key, encode_named_curve_parameters

module, token_label, pin, key_label = sys.argv[1:5]
with pkcs11.lib(module).get_token(token_label=token_label).open(rw=True, user_pin=pin) as session:
    pub, _priv = session.generate_keypair(
        KeyType.EC, 256, store=True, label=key_label, id=key_label.encode(),
        private_template={Attribute.TOKEN: True, Attribute.PRIVATE: True, Attribute.SIGN: True},
        public_template={Attribute.TOKEN: True, Attribute.VERIFY: True,
                         Attribute.EC_PARAMS: encode_named_curve_parameters("secp256r1")})
    sys.stdout.write(encode_ec_public_key(pub).hex())
"""


def _create_key_in_another_process(token, key_label):
    """What the other worker does when it creates an HSM-backed CA: a P-256 key
    pair in the same token, from a different process. Returns the public key."""
    import subprocess
    import sys
    done = subprocess.run(
        [sys.executable, "-c", _OTHER_PROCESS,
         token["module"], token["label"], token["user_pin"], key_label],
        check=True, capture_output=True, text=True, timeout=120)
    return serialization.load_der_public_key(bytes.fromhex(done.stdout.strip()))


def test_key_created_by_another_process_stays_visible(app, db, hsm_config):
    from pkcs11 import ObjectClass

    with app.app_context():
        backend = Pkcs11Backend()
        backend.generate_ca_key("EC", 256, label="mp-mine-1")   # this process has read the token
        _create_key_in_another_process(hsm_config, "mp-theirs-1")
        # Straight after the other process, with nothing in between: without
        # the search in generate_ca_key this is what hid "mp-theirs-1".
        backend.generate_ca_key("EC", 256, label="mp-mine-2")
        with pkcs11_session.session_scope() as session:
            session.get_key(object_class=ObjectClass.PRIVATE_KEY, label="mp-theirs-1")

        # The same for an imported key (CA import, `flask keys migrate-to-hsm`).
        _create_key_in_another_process(hsm_config, "mp-theirs-2")
        backend.import_ca_key(ec.generate_private_key(ec.SECP256R1()), label="mp-mine-3")
        with pkcs11_session.session_scope() as session:
            session.get_key(object_class=ObjectClass.PRIVATE_KEY, label="mp-theirs-2")


def test_a_label_is_used_once(app, db, hsm_config):
    with app.app_context():
        backend = Pkcs11Backend()
        backend.generate_ca_key("EC", 256, label="mp-once")
        with pytest.raises(ValueError, match="already holds an object labelled 'mp-once'"):
            backend.generate_ca_key("EC", 256, label="mp-once")
        with pytest.raises(ValueError, match="already holds an object labelled 'mp-once'"):
            backend.import_ca_key(ec.generate_private_key(ec.SECP256R1()), label="mp-once")
        # The refusals left the token with the one pair and a working session.
        assert backend.destroy_key("mp-once") == 2


def test_signing_reads_the_token_again_when_the_key_is_not_in_view(app, db, hsm_config, monkeypatch):
    from pkcs11 import Attribute, KeyType, ObjectClass
    from pkcs11.exceptions import NoSuchKey
    from pkcs11.util.ec import encode_named_curve_parameters

    with app.app_context():
        backend = Pkcs11Backend()
        with pkcs11_session.session_scope() as session:
            list(session.get_objects({Attribute.LABEL: "mp-nothing"}))   # read the token
        theirs = _create_key_in_another_process(hsm_config, "mp-theirs-3")
        # Lose sight of it the way SoftHSM does: create an object in this
        # process without searching first (the backend no longer does that).
        with pkcs11_session.session_scope() as session:
            session.generate_keypair(
                KeyType.EC, 256, store=True, label="mp-direct", id=b"mp-direct",
                private_template={Attribute.TOKEN: True, Attribute.PRIVATE: True, Attribute.SIGN: True},
                public_template={Attribute.TOKEN: True, Attribute.VERIFY: True,
                                 Attribute.EC_PARAMS: encode_named_curve_parameters("secp256r1")})
            try:
                session.get_key(object_class=ObjectClass.PRIVATE_KEY, label="mp-theirs-3")
                out_of_view = False
            except NoSuchKey:
                out_of_view = True
        if not out_of_view:
            pytest.skip("this SoftHSM shows another process's objects without a search")

        resyncs = []
        real_resync = pkcs11_session.resync
        monkeypatch.setattr(pkcs11_session, "resync", lambda: (resyncs.append(1), real_resync())[1])

        ca = SimpleNamespace(key_type="EC", key_size=256, key_label="mp-theirs-3",
                             key_backend="softhsm", has_signing_key=True)
        signature = backend._hsm_sign(b"to be signed", ca)
        theirs.verify(signature, b"to be signed", ec.ECDSA(hashes.SHA256()))
        assert resyncs == [1]
        # In view from now on: the next signature needs no second look.
        theirs.verify(backend._hsm_sign(b"again", ca), b"again", ec.ECDSA(hashes.SHA256()))
        assert resyncs == [1]

        # A key that exists nowhere is still an error, after one look.
        missing = SimpleNamespace(key_type="EC", key_size=256, key_label="mp-nowhere",
                                  key_backend="softhsm", has_signing_key=True)
        with pytest.raises(NoSuchKey):
            backend._hsm_sign(b"x", missing)
        assert resyncs == [1, 1]
        # ...and the session works afterwards.
        theirs.verify(backend._hsm_sign(b"after", ca), b"after", ec.ECDSA(hashes.SHA256()))


# --- F5: Ed25519 / Ed448 (EdDSA is deterministic -> byte parity like RSA) ----

@pytest.mark.parametrize("key_type,pub_cls", [("ED25519", ed25519.Ed25519PublicKey), ("ED448", ed448.Ed448PublicKey)])
def test_ed_leaf_and_crl_der_are_byte_identical(app, db, hsm_config, key_type, pub_cls):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name=f"Diff Root {key_type}", subject_attrs={"CN": f"Diff Root {key_type}"},
            key_type=key_type, key_size=0, validity_days=3650, passphrase=PASSPHRASE,
        )
        ca_key = decrypt_private_key(ca.private_key_enc, PASSPHRASE)
        label = f"diff-{key_type.lower()}"
        Pkcs11Backend().import_ca_key(ca_key, label=label)
        ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
        assert isinstance(ca_cert.public_key(), pub_cls)

        builder = _leaf_builder(ca)
        soft_der = get_backend("software").sign_certificate(builder, ca, secret=PASSPHRASE)
        hsm_der = Pkcs11Backend().sign_certificate(builder, _hsm_ca(ca, label))
        assert hsm_der == soft_der
        leaf = x509.load_der_x509_certificate(hsm_der)
        assert leaf.signature_hash_algorithm is None
        leaf.verify_directly_issued_by(ca_cert)

        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        crl_builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
                       .last_update(now).next_update(now + timedelta(days=7))
                       .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(0x1234)
                                                .revocation_date(now).build()))
        soft_crl = get_backend("software").sign_crl(crl_builder, ca, secret=PASSPHRASE)
        hsm_crl = Pkcs11Backend().sign_crl(crl_builder, _hsm_ca(ca, label))
        assert soft_crl == hsm_crl
        assert x509.load_der_x509_crl(hsm_crl).is_signature_valid(ca_cert.public_key())

        # OCSP: assembled by asn1crypto, signed raw in the token, verifies
        spec = _ocsp_spec(ca, hsm_der, ocsp.OCSPCertStatus.GOOD, hashes.SHA1())
        rh = ocsp.load_der_ocsp_response(Pkcs11Backend().sign_ocsp(spec, _hsm_ca(ca, label)))
        assert rh.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
        assert rh.certificate_status == ocsp.OCSPCertStatus.GOOD
        assert rh.signature_hash_algorithm is None
        ca_cert.public_key().verify(rh.signature, rh.tbs_response_bytes)
        # CORE-3 check works for EdDSA too
        Pkcs11Backend().verify_signing_key(_hsm_ca(ca, label))


@pytest.mark.parametrize("key_type,pub_cls", [("ED25519", ed25519.Ed25519PublicKey), ("ED448", ed448.Ed448PublicKey)])
def test_generate_ed_key_in_token(app, db, hsm_config, key_type, pub_cls):
    with app.app_context():
        pub, label = Pkcs11Backend().generate_ca_key(key_type, 0, label=f"gen-{key_type.lower()}")
        assert isinstance(pub, pub_cls)
        from pkcs11 import ObjectClass, Mechanism, Attribute
        with pkcs11_session.session_scope() as s:
            priv = s.get_key(object_class=ObjectClass.PRIVATE_KEY, label=label)
            pubobj = s.get_key(object_class=ObjectClass.PUBLIC_KEY, label=label)
            sig = priv.sign(b"to-be-signed", mechanism=Mechanism.EDDSA)
            # G5-2: both halves carry the same CKA_ID (the SKI)
            assert priv[Attribute.ID] == pubobj[Attribute.ID] == x509.SubjectKeyIdentifier.from_public_key(pub).digest
        pub.verify(sig, b"to-be-signed")


def test_ed25519_hsm_ca_end_to_end(app, db, hsm_config):
    with app.app_context():
        ca = ca_service.create_root_ca(
            name="E2E HSM Ed", subject_attrs={"CN": "E2E HSM Ed"},
            key_type="ED25519", key_size=0, validity_days=3650, passphrase=PASSPHRASE, backend="softhsm")
        assert ca.key_backend == "softhsm" and ca.private_key_enc == b"" and (ca.key_type, ca.key_size) == ("ED25519", 256)
        ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
        ca_cert.verify_directly_issued_by(ca_cert)
        assert x509.load_pem_x509_crl(ca.crl_pem.encode()).is_signature_valid(ca_cert.public_key())
        cert = cert_service.create_certificate(ca, {"CN": "leaf.example"}, [], 90, PASSPHRASE, key_type="ED25519")
        leaf = x509.load_pem_x509_certificate(cert.certificate_pem.encode())
        leaf.verify_directly_issued_by(ca_cert)
        req = ocsp.OCSPRequestBuilder().add_certificate(leaf, ca_cert, hashes.SHA256()).build()
        resp = ocsp.load_der_ocsp_response(ocsp_service.build_ocsp_response(
            req.public_bytes(serialization.Encoding.DER), ca, PASSPHRASE))
        assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD
        ca_cert.public_key().verify(resp.signature, resp.tbs_response_bytes)
        crl_service.revoke_certificate(cert.id, passphrase=PASSPHRASE)
        crl = x509.load_pem_x509_crl(ca.crl_pem.encode())
        assert crl.is_signature_valid(ca_cert.public_key())
        assert crl.get_revoked_certificate_by_serial_number(int(cert.serial_number, 16)) is not None
        # the throwaway key is cached per algorithm (G5-2)
        from app.services.keybackend import softhsm as mod
        assert ("ED25519", None) in mod._throwaway_cache


# --- F6: digest matched to the key under SIGNATURE_HASH_POLICY=match-curve ----

@pytest.mark.parametrize("key_type,key_size,hash_name", [
    ("EC", 256, "sha256"), ("EC", 384, "sha384"), ("EC", 521, "sha512"), ("RSA", 2048, "sha512")])
def test_match_curve_parity_per_key(app, db, hsm_config, monkeypatch, key_type, key_size, hash_name):
    with app.app_context():
        monkeypatch.setitem(app.config, "SIGNATURE_HASH_POLICY", "match-curve")
        monkeypatch.setitem(app.config, "RSA_SIGNATURE_HASH", "sha512")
        ca = ca_service.create_root_ca(
            name=f"MC {key_type} {key_size}", subject_attrs={"CN": f"MC {key_type} {key_size}"},
            key_type=key_type, key_size=key_size, validity_days=3650, passphrase=PASSPHRASE)
        label = f"mc-{key_type.lower()}-{key_size}"
        Pkcs11Backend().import_ca_key(decrypt_private_key(ca.private_key_enc, PASSPHRASE), label=label)
        ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
        builder = _leaf_builder(ca)
        soft = x509.load_der_x509_certificate(get_backend("software").sign_certificate(builder, ca, secret=PASSPHRASE))
        hsm_der = Pkcs11Backend().sign_certificate(builder, _hsm_ca(ca, label))
        hsm = x509.load_der_x509_certificate(hsm_der)
        assert hsm.signature_hash_algorithm.name == hash_name == soft.signature_hash_algorithm.name
        assert hsm.tbs_certificate_bytes == soft.tbs_certificate_bytes
        if key_type == "RSA":
            assert hsm_der == soft.public_bytes(serialization.Encoding.DER)  # deterministic -> byte parity
        hsm.verify_directly_issued_by(ca_cert)
        # CRL and OCSP follow the same digest and verify
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        crl_builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
                       .last_update(now).next_update(now + timedelta(days=7)))
        crl = x509.load_der_x509_crl(Pkcs11Backend().sign_crl(crl_builder, _hsm_ca(ca, label)))
        assert crl.signature_hash_algorithm.name == hash_name and crl.is_signature_valid(ca_cert.public_key())
        spec = _ocsp_spec(ca, hsm_der, ocsp.OCSPCertStatus.GOOD, hashes.SHA1())
        rh = ocsp.load_der_ocsp_response(Pkcs11Backend().sign_ocsp(spec, _hsm_ca(ca, label)))
        assert rh.signature_hash_algorithm.name == hash_name
        if key_type == "RSA":
            ca_cert.public_key().verify(rh.signature, rh.tbs_response_bytes, padding.PKCS1v15(), rh.signature_hash_algorithm)
        else:
            ca_cert.public_key().verify(rh.signature, rh.tbs_response_bytes, ec.ECDSA(rh.signature_hash_algorithm))
        Pkcs11Backend().verify_signing_key(_hsm_ca(ca, label))  # CORE-3 under the new digest


# --- F7: delegated OCSP responder issued through the token --------------------

def test_delegated_responder_from_an_hsm_ca(app, db, hsm_config, monkeypatch):
    from app.services import ocsp_service as osvc
    with app.app_context():
        monkeypatch.setitem(app.config, "OCSP_DELEGATED_RESPONDER", True)
        osvc._response_cache.clear()
        ca = ca_service.create_root_ca(
            name="HSM Resp Root", subject_attrs={"CN": "HSM Resp Root"},
            key_type="EC", key_size=256, validity_days=3650, passphrase=PASSPHRASE, backend="softhsm")
        ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
        # the responder certificate is signed inside the token; its key is software
        assert osvc.ensure_responder(ca, PASSPHRASE) is True
        db.session.commit()
        responder = osvc.responder_certificate(ca)
        responder.verify_directly_issued_by(ca_cert)
        assert ca.ocsp_responder_key_enc and ca.private_key_enc == b""
        leaf = cert_service.create_certificate(ca, {"CN": "hsm-leaf.example"}, [], 30, PASSPHRASE, key_type="EC", key_size=256)
        req = ocsp.OCSPRequestBuilder().add_certificate(
            x509.load_pem_x509_certificate(leaf.certificate_pem.encode()), ca_cert, hashes.SHA256()).build()
        resp = ocsp.load_der_ocsp_response(osvc.build_ocsp_response(
            req.public_bytes(serialization.Encoding.DER), ca, PASSPHRASE))
        assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD
        assert resp.certificates == [responder]
        assert resp.responder_key_hash == x509.SubjectKeyIdentifier.from_public_key(responder.public_key()).digest
        responder.public_key().verify(resp.signature, resp.tbs_response_bytes, ec.ECDSA(resp.signature_hash_algorithm))


# --- F23: post-quantum keys and the token -----------------------------------

_SPKI = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.mark.parametrize("ca_key_type,ca_key_size", [("RSA", 2048), ("EC", 384), ("ED25519", 0)])
def test_hsm_ca_issues_for_post_quantum_subject_keys(app, db, hsm_config, ca_key_type, ca_key_size):
    """The token signs, the subject key is whatever the software side made. The
    certificate is built with a throwaway key and re-assembled around the
    token's signature, so an ML-DSA / ML-KEM SubjectPublicKeyInfo has to come
    through that round trip untouched."""
    with app.app_context():
        root = ca_service.create_root_ca(
            name=f"PQ Subjects {ca_key_type}", subject_attrs={"CN": f"PQ Subjects {ca_key_type}"},
            key_type=ca_key_type, key_size=ca_key_size, validity_days=3650,
            passphrase=PASSPHRASE, backend="softhsm")
        assert root.key_backend == "softhsm" and root.private_key_enc == b""
        ca_cert = x509.load_pem_x509_certificate(root.certificate_pem.encode())
        issued = {}
        for key_type, public_cls, usage in (
                ("ML-DSA-44", mldsa.MLDSA44PublicKey, "digital_signature"),
                ("ML-DSA-87", mldsa.MLDSA87PublicKey, "digital_signature"),
                ("ML-KEM-768", mlkem.MLKEM768PublicKey, "key_encipherment"),
                ("ML-KEM-1024", mlkem.MLKEM1024PublicKey, "key_encipherment")):
            cert = cert_service.create_certificate(
                root, {"CN": f"{key_type.lower()}.example"}, [f"{key_type.lower()}.example"], 90, PASSPHRASE,
                key_type=key_type, key_size=0)
            leaf = x509.load_pem_x509_certificate(cert.certificate_pem.encode())
            leaf.verify_directly_issued_by(ca_cert)
            assert isinstance(leaf.public_key(), public_cls) and cert.key_type == key_type
            key = decrypt_private_key(cert.private_key_enc, PASSPHRASE)
            assert key.public_key().public_bytes(*_SPKI) == leaf.public_key().public_bytes(*_SPKI)
            ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
            assert getattr(ku, usage) and ku.digital_signature == (usage == "digital_signature")
            issued[key_type] = cert

        # a request signed with an ML-DSA key, signed by the token
        from app.services import csr_service
        csr_model, _key_pem, _ = csr_service.create_csr({"CN": "pq-csr.example"}, ["pq-csr.example"],
                                                        "ML-DSA-65", 0, None)
        db.session.commit()
        signed = cert_service.sign_csr(csr_model, root, 30, PASSPHRASE)
        x509.load_pem_x509_certificate(signed.certificate_pem.encode()).verify_directly_issued_by(ca_cert)
        assert signed.key_type == "ML-DSA-65"

        # a software ML-DSA intermediate under the HSM root: the parent's backend signs the child
        inter = ca_service.create_intermediate_ca(
            f"PQ Under HSM {ca_key_type}", root, {"CN": f"PQ Under HSM {ca_key_type}"},
            "ML-DSA-65", 0, 1825, PASSPHRASE, backend="software")
        inter_cert = x509.load_pem_x509_certificate(inter.certificate_pem.encode())
        inter_cert.verify_directly_issued_by(ca_cert)
        assert inter.key_backend == "software" and inter.is_exportable and not inter.pkcs12_exportable
        leaf = cert_service.create_certificate(inter, {"CN": "under-pq.example"}, [], 30, PASSPHRASE,
                                               key_type="EC", key_size=256)
        leaf_cert = x509.load_pem_x509_certificate(leaf.certificate_pem.encode())
        leaf_cert.verify_directly_issued_by(inter_cert)
        assert leaf_cert.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65

        # revocation of a post-quantum leaf lands in the token-signed CRL, and OCSP says so
        crl_service.revoke_certificate(issued["ML-DSA-44"].id, passphrase=PASSPHRASE)
        crl = x509.load_pem_x509_crl(root.crl_pem.encode())
        assert crl.is_signature_valid(ca_cert.public_key())
        assert crl.get_revoked_certificate_by_serial_number(int(issued["ML-DSA-44"].serial_number, 16)) is not None
        req = ocsp.OCSPRequestBuilder().add_certificate(
            x509.load_pem_x509_certificate(issued["ML-KEM-768"].certificate_pem.encode()), ca_cert, hashes.SHA256()).build()
        resp = ocsp.load_der_ocsp_response(ocsp_service.build_ocsp_response(
            req.public_bytes(serialization.Encoding.DER), root, PASSPHRASE))
        assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_post_quantum_root_signs_hsm_intermediate(app, db, hsm_config):
    with app.app_context():
        root = ca_service.create_root_ca(
            name="PQ Root Over HSM", subject_attrs={"CN": "PQ Root Over HSM"},
            key_type="ML-DSA-65", key_size=0, validity_days=3650, passphrase=PASSPHRASE, backend="software")
        root_cert = x509.load_pem_x509_certificate(root.certificate_pem.encode())
        child = ca_service.create_intermediate_ca(
            "HSM Under PQ", root, {"CN": "HSM Under PQ"}, "EC", 256, 1825, PASSPHRASE, backend="softhsm")
        child_cert = x509.load_pem_x509_certificate(child.certificate_pem.encode())
        assert child.key_backend == "softhsm" and child.private_key_enc == b""
        assert child_cert.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
        child_cert.verify_directly_issued_by(root_cert)
        leaf = cert_service.create_certificate(child, {"CN": "hsm-under-pq.example"}, [], 30, PASSPHRASE,
                                               key_type="ML-DSA-44", key_size=0)
        x509.load_pem_x509_certificate(leaf.certificate_pem.encode()).verify_directly_issued_by(child_cert)


@pytest.fixture
def released_softhsm(monkeypatch):
    """Experimental branch (ML-DSA in the token): the answer of every SoftHSM
    release — no ML-DSA — whatever module is installed, so the two tests below
    hold on this branch's own module too. What a module WITH ML-DSA does is in
    tests/test_softhsm_ml_dsa.py."""
    monkeypatch.setattr(Pkcs11Backend, "ml_dsa_available", staticmethod(lambda: False))


def test_token_refuses_post_quantum_ca_keys(client, admin_user, app, db, hsm_config, released_softhsm):
    """A SoftHSM release has no ML-DSA mechanism: generation, import and migration
    are refused with the reason, and nothing is left behind in the token."""
    from pkcs11 import Attribute, ObjectClass

    def private_objects():
        with pkcs11_session.session_scope() as session:
            return len(list(session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY})))

    with app.app_context():
        before = private_objects()
        for key_type in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            with pytest.raises(ValueError, match=f"{key_type} keys cannot be held in the HSM token"):
                ca_service.create_root_ca(
                    name=f"HSM {key_type}", subject_attrs={"CN": f"HSM {key_type}"}, key_type=key_type,
                    key_size=0, validity_days=3650, passphrase=PASSPHRASE, backend="softhsm")
        with pytest.raises(ValueError, match="cannot be held in the HSM token"):
            get_backend("softhsm").import_ca_key(mldsa.MLDSA65PrivateKey.generate(), label="pq-refused")

        # the form / API: an explicit HSM choice is a 400 with the reason ...
        client.post("/auth/login", data={"username": "testadmin", "password": "adminpass"})
        data = {"mode": "generate", "name": "UI HSM PQ", "cn": "UI HSM PQ", "key_type": "ML-DSA-65",
                "validity_days": "3650", "ca_type": "root"}
        resp = client.post("/ca/create", data=dict(data, key_backend="softhsm"),
                           headers={"Accept": "application/json"})
        assert resp.status_code == 400 and "cannot be held in the HSM token" in resp.get_json()["error"]
        # ... and so is the deployment default where it applies (a caller that names no
        # backend): never a silent fall back to a software key
        app.config["KEY_BACKEND"] = "softhsm"
        with pytest.raises(ValueError, match="use the software key backend"):
            ca_service.create_root_ca(
                name="Default HSM PQ", subject_attrs={"CN": "Default HSM PQ"}, key_type="ML-DSA-65",
                key_size=0, validity_days=3650, passphrase=PASSPHRASE)
        # the route's own default is the software backend, whatever KEY_BACKEND says
        resp = client.post("/ca/create", data=data, headers={"Accept": "application/json"})
        assert resp.status_code == 201, resp.data
        assert resp.get_json()["key_backend"] == "software"
        app.config["KEY_BACKEND"] = "software"

        assert private_objects() == before
        assert ca_service.CertificateAuthority.query.filter_by(key_backend="softhsm").count() == 0
        page = client.get(f"/ca/{resp.get_json()['id']}").get_data(as_text=True)
        assert 'id="pkcs12_unavailable"' in page


def test_migrate_to_hsm_leaves_post_quantum_cas_alone(app, db, hsm_config, released_softhsm):
    with app.app_context():
        pq = ca_service.create_root_ca(
            name="Stay Software", subject_attrs={"CN": "Stay Software"}, key_type="ML-DSA-65", key_size=0,
            validity_days=3650, passphrase=PASSPHRASE, backend="software")
        rsa_ca = ca_service.create_root_ca(
            name="Go To Token", subject_attrs={"CN": "Go To Token"}, key_type="RSA", key_size=2048,
            validity_days=3650, passphrase=PASSPHRASE, backend="software")
        pq_id, rsa_id, enc_before = pq.id, rsa_ca.id, pq.private_key_enc
        runner = app.test_cli_runner()

        # naming it is an error that says why
        result = runner.invoke(args=["keys", "migrate-to-hsm", "--ca-id", str(pq_id), "--yes"])
        assert result.exit_code != 0
        assert "has an ML-DSA-65 key, which the HSM token cannot hold" in result.output

        # a bulk run skips it, says so, and migrates the rest
        result = runner.invoke(args=["keys", "migrate-to-hsm", "--dry-run"])
        assert result.exit_code == 0, result.output
        assert f"Skipping [{pq_id}] Stay Software: an ML-DSA-65 key cannot be held in the HSM token." in result.output
        assert f"[{rsa_id}] Go To Token (RSA 2048)" in result.output
        assert f"[{pq_id}] Stay Software (" not in result.output
        result = runner.invoke(args=["keys", "migrate-to-hsm"], input="y\n")
        assert result.exit_code == 0, result.output

        db.session.expire_all()
        pq = db.session.get(ca_service.CertificateAuthority, pq_id)
        assert pq.key_backend == "software" and pq.private_key_enc == enc_before and pq.key_label is None
        assert db.session.get(ca_service.CertificateAuthority, rsa_id).key_backend == "softhsm"
        # and it still signs with its software key
        cert = cert_service.create_certificate(pq, {"CN": "still-software.example"}, [], 30, PASSPHRASE,
                                               key_type="ML-DSA-44", key_size=0)
        x509.load_pem_x509_certificate(cert.certificate_pem.encode()).verify_directly_issued_by(
            x509.load_pem_x509_certificate(pq.certificate_pem.encode()))

        # with nothing else to migrate, the bulk run ends cleanly
        result = runner.invoke(args=["keys", "migrate-to-hsm"])
        assert result.exit_code == 0 and "No software-keyed CAs to migrate." in result.output


# --- 3.11.3: a key generated for a CA that was then not created ----------------
# (tests/test_signing_failure_leftovers.py has these against a stand-in token,
# with every way the creation can fail; here the token is a real one.)

def _objects_in_token():
    with pkcs11_session.session_scope() as session:
        return len(list(session.get_objects({})))


def _left_behind(ca):
    """Put a software CA's key under another passphrase than the running one."""
    from app.services import crypto_utils
    ca.private_key_enc = crypto_utils.rewrap(bytes(ca.private_key_enc), PASSPHRASE, "the-passphrase-of-an-earlier-day")
    ca_service.db.session.commit()
    return ca


def test_no_key_pair_stays_in_the_token_when_the_parent_cannot_sign(app, db, hsm_config, caplog):
    """What was seen on a deployment: an intermediate with its key in the HSM
    under a parent whose key the running passphrase does not open left two
    objects in the token — a key pair that no CA refers to."""
    import logging

    from app.services.crypto_utils import CaKeyNotDecrypted

    with app.app_context():
        parent = _left_behind(ca_service.create_root_ca(
            name="Cannot Sign", subject_attrs={"CN": "Cannot Sign"}, key_type="EC", key_size=256,
            validity_days=3650, passphrase=PASSPHRASE, backend="software"))
        before = _objects_in_token()
        caplog.set_level(logging.WARNING)
        with pytest.raises(CaKeyNotDecrypted):
            ca_service.create_intermediate_ca(
                "Never Created", parent, {"CN": "Never Created"}, "EC", 256, 365, PASSPHRASE, backend="softhsm")
        assert _objects_in_token() == before
        assert ca_service.CertificateAuthority.query.filter_by(name="Never Created").count() == 0
        removed = [r.getMessage() for r in caplog.records if r.name == "app.services.ca_service"]
        assert len(removed) == 1 and "from the HSM token (2 object(s))" in removed[0]


@pytest.mark.parametrize("key_type,key_size", [("RSA", 2048), ("EC", 384), ("ED25519", 256)])
def test_no_key_pair_stays_in_the_token_when_the_request_is_refused_late(app, db, hsm_config, key_type, key_size):
    """The parent's path length is checked after the child's key exists."""
    with app.app_context():
        parent = ca_service.create_root_ca(
            name=f"No Sub-CAs {key_type}", subject_attrs={"CN": "No Sub-CAs"}, key_type="EC", key_size=256,
            validity_days=3650, passphrase=PASSPHRASE, backend="softhsm", path_length=0)
        before = _objects_in_token()
        with pytest.raises(ValueError, match="path length is 0"):
            ca_service.create_intermediate_ca(
                f"Refused {key_type}", parent, {"CN": "Refused"}, key_type, key_size, 365, PASSPHRASE,
                backend="softhsm")
        assert _objects_in_token() == before
        # the parent's own key is untouched: it still signs
        crl_service.generate_crl(parent, PASSPHRASE)


def test_a_created_hsm_ca_keeps_its_key_pair(app, db, hsm_config):
    with app.app_context():
        before = _objects_in_token()
        root = ca_service.create_root_ca(
            name="Kept Root", subject_attrs={"CN": "Kept Root"}, key_type="EC", key_size=256,
            validity_days=3650, passphrase=PASSPHRASE, backend="softhsm")
        child = ca_service.create_intermediate_ca(
            "Kept Child", root, {"CN": "Kept Child"}, "EC", 256, 365, PASSPHRASE, backend="softhsm")
        assert _objects_in_token() == before + 4
        leaf = cert_service.create_certificate(child, {"CN": "kept.example"}, [], 30, PASSPHRASE,
                                               key_type="EC", key_size=256)
        x509.load_pem_x509_certificate(leaf.certificate_pem.encode()).verify_directly_issued_by(
            x509.load_pem_x509_certificate(child.certificate_pem.encode()))


def test_create_route_leaves_no_key_pair_behind(client, admin_user, app, db, hsm_config):
    with app.app_context():
        parent = _left_behind(ca_service.create_root_ca(
            name="Route Cannot Sign", subject_attrs={"CN": "Route Cannot Sign"}, key_type="EC", key_size=256,
            validity_days=3650, passphrase=PASSPHRASE, backend="software"))
        parent_id = parent.id
        before = _objects_in_token()
    client.post("/auth/login", data={"username": "testadmin", "password": "adminpass"})
    resp = client.post("/ca/create", headers={"Accept": "application/json"}, data={
        "mode": "generate", "name": "Route Never Created", "cn": "Route Never Created", "key_type": "EC",
        "key_size": "256", "validity_days": "365", "ca_type": "intermediate", "parent_id": str(parent_id),
        "key_backend": "softhsm"})
    assert resp.status_code == 500
    assert resp.get_json()["error"].startswith(f"The CA was not created: the private key of CA {parent_id} could not")
    with app.app_context():
        assert _objects_in_token() == before
        assert ca_service.CertificateAuthority.query.filter_by(name="Route Never Created").count() == 0


def test_migrate_to_hsm_names_a_key_that_does_not_decrypt(app, db, hsm_config):
    """Until 3.11.3 this was pyca's InvalidToken and a traceback."""
    with app.app_context():
        ca = _left_behind(ca_service.create_root_ca(
            name="Migrate Left Behind", subject_attrs={"CN": "Migrate Left Behind"}, key_type="EC", key_size=256,
            validity_days=3650, passphrase=PASSPHRASE, backend="software"))
        ca_id, ciphertext = ca.id, bytes(ca.private_key_enc)
        before = _objects_in_token()
        result = app.test_cli_runner().invoke(args=["keys", "migrate-to-hsm", "--ca-id", str(ca_id), "--yes"])
        assert result.exit_code == 1 and "Traceback" not in result.output
        assert (f"[{ca_id}] Migrate Left Behind was not migrated: the private key of CA {ca_id} could not be "
                "decrypted with the running MASTER_PASSPHRASE") in result.output
        assert "Its key stays where it is (0 CA key(s) migrated before the failure)." in result.output
        db.session.expire_all()
        stored = db.session.get(ca_service.CertificateAuthority, ca_id)
        assert stored.key_backend == "software" and bytes(stored.private_key_enc) == ciphertext
        assert _objects_in_token() == before
