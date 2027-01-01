"""3.11.3 — what 3.11.1 and 3.11.2 left as it was.

Two things, both around a key the running MASTER_PASSPHRASE does not open.

A key pair left in the HSM token. A new CA's key is generated before its
certificate is signed, and a key generated in the token is in the token from
that moment: when the parent could not sign after all (or the request was
refused late, or the name was taken meanwhile) the pair stayed there with no
CA that refers to it.

And the last places that answered with nothing: an ACME order ended as
`serverInternal` with a traceback and stayed `processing` until it expired; an
ACME revocation dropped a failed CRL refresh without a word; the approval of a
pending CA logged *Initial CRL generation failed* without the reason; and the
exports of a private key — a CA's, a certificate's — and `flask keys
migrate-to-hsm` decrypted on their own and failed with pyca's bare
InvalidToken.

The token here is a stand-in that keeps its keys in a dict, so these run where
no SoftHSM is installed; tests/test_softhsm.py repeats the token cases against
a real one.
"""
import json
import logging

import pytest
from cryptography import x509
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from sqlalchemy.exc import IntegrityError

from app.extensions import db as _db
from app.models.acme import AcmeOrder
from app.models.audit_log import AuditLog
from app.models.ca import CertificateAuthority
from app.models.certificate import Certificate
from app.services import ca_service, cert_service, crl_service, crypto_utils, keybackend
from app.services.acme import service as acme_service
from app.services.keybackend.base import KeyBackend
# The ACME client of tests/test_acme.py, with its http-01 responder and the
# configuration fixture that points the validation at it (autouse there, and
# therefore here: ACME is switched on for every test of this module).
from tests.test_acme import Client, _acme_cfg, _problem, responder  # noqa: F401

PASSPHRASE = "test-passphrase"
EARLIER = "the-passphrase-of-an-earlier-day"
JSON = {"Accept": "application/json"}
CA_LOG = "app.services.ca_service"
ACME_LOG = "app.services.acme.service"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _ca(name, **kw):
    return ca_service.create_root_ca(
        name=name, subject_attrs={"CN": name}, key_type="EC", key_size=256,
        validity_days=3650, passphrase=PASSPHRASE, **kw)


def _intermediate(name, parent, **kw):
    return ca_service.create_intermediate_ca(
        name, parent, {"CN": name}, "EC", 256, 1825, PASSPHRASE, **kw)


def _leaf(ca, cn="leaf.example.com"):
    return cert_service.create_certificate(
        ca=ca, subject_attrs={"CN": cn}, san_list=[cn], validity_days=365, passphrase=PASSPHRASE)


def _leave_behind(row):
    """Put the row's key — a CA's or a certificate's — under another passphrase than the running one."""
    row.private_key_enc = crypto_utils.rewrap(bytes(row.private_key_enc), PASSPHRASE, EARLIER)
    _db.session.commit()


def _repair(row):
    row.private_key_enc = crypto_utils.rewrap(bytes(row.private_key_enc), EARLIER, PASSPHRASE)
    _db.session.commit()


def _reason(ca_id):
    return (f"the private key of CA {ca_id} could not be decrypted with the running MASTER_PASSPHRASE "
            "(`flask keys check-passphrase --all` lists every stored key it does not open)")


def _cert_reason(cert_id):
    return (f"the private key of certificate {cert_id} could not be decrypted with the running MASTER_PASSPHRASE "
            "(`flask keys check-passphrase --all` lists every stored key it does not open)")


def _logged(caplog, name=None):
    """(message, has a traceback) of every WARNING-or-worse record, or of one logger's."""
    return [(r.getMessage(), bool(r.exc_info)) for r in caplog.records
            if r.levelno >= logging.WARNING and (name is None or r.name == name)]


def _audited(action):
    _db.session.expire_all()
    return [json.loads(row.details) if row.details else None
            for row in AuditLog.query.filter_by(action=action).order_by(AuditLog.id).all()]


def _raiser(exc):
    def raise_it(*_args, **_kwargs):
        raise exc
    return raise_it


class _Token(KeyBackend):
    """A key backend that keeps its keys outside the CA's row, as the PKCS#11
    one does — here in a dict, under the label the CA stores."""
    name = "softhsm"
    keeps_keys_outside_the_row = True

    def __init__(self):
        self.keys = {}          # label -> private key: what is "in the token"
        self.destroyed = []     # every label destroy_key was asked for
        self.fail_signing = None
        self.fail_destroying = None

    def generate_ca_key(self, key_type, key_size, *, label, secret=None):
        key = crypto_utils.generate_key(key_type, key_size)
        self.keys[label] = key
        return key.public_key(), label

    def import_ca_key(self, private_key, *, label, secret=None):
        self.keys[label] = private_key
        return label

    def destroy_key(self, label):
        self.destroyed.append(label)
        if self.fail_destroying is not None:
            raise self.fail_destroying
        return 2 if self.keys.pop(label, None) is not None else 0     # a pair: two objects

    def load_public_key(self, ca):
        return x509.load_pem_x509_certificate(ca.certificate_pem.encode()).public_key()

    def verify_signing_key(self, ca):
        assert ca.key_label in self.keys

    def _sign(self, builder, ca):
        if self.fail_signing is not None:
            raise self.fail_signing
        key = self.keys[ca.key_label]
        return builder.sign(key, crypto_utils.hash_for_key(key)).public_bytes(serialization.Encoding.DER)

    def sign_certificate(self, builder, ca, *, secret=None):
        return self._sign(builder, ca)

    def sign_crl(self, builder, ca, *, secret=None):
        return self._sign(builder, ca)

    def sign_ocsp(self, spec, ca, *, secret=None):        # pragma: no cover - not asked for here
        raise NotImplementedError

    def can_export(self):
        return False


@pytest.fixture
def token(monkeypatch):
    """The stand-in, registered as the `softhsm` backend for the test."""
    fake = _Token()
    monkeypatch.setitem(keybackend._registry(), "softhsm", fake)
    return fake


REMOVED = "Removed the key labelled {label} from the HSM token (2 object(s)): the CA it was generated for was not created"


# ---------------------------------------------------------------------------
# the texts
# ---------------------------------------------------------------------------

class TestTheReasons:
    def test_a_certificate_key_that_does_not_decrypt_names_the_certificate(self):
        exc = crypto_utils.CertificateKeyNotDecrypted(12)
        assert str(exc) == _cert_reason(12)
        assert exc.certificate_id == 12 and exc.ca_id is None
        assert str(crypto_utils.CertificateKeyNotDecrypted()).startswith("the private key of this certificate could not")
        # the same kind of thing as the other two, and what pyca raises for whoever catches that
        assert issubclass(crypto_utils.CertificateKeyNotDecrypted, crypto_utils.StoredKeyNotDecrypted)
        assert issubclass(crypto_utils.CertificateKeyNotDecrypted, InvalidToken)
        assert not issubclass(crypto_utils.CertificateKeyNotDecrypted, crypto_utils.CaKeyNotDecrypted)
        assert crypto_utils.failure_reason(exc) == _cert_reason(12)

    def test_the_two_readers_of_a_stored_key(self, app, db):
        with app.app_context():
            ca = _ca("Reader Root")
            cert = _leaf(ca)
            public = x509.load_pem_x509_certificate(ca.certificate_pem.encode()).public_key()
            assert crypto_utils.decrypt_ca_key(ca, PASSPHRASE).public_key() == public
            assert crypto_utils.decrypt_certificate_key(cert, PASSPHRASE).public_key() == \
                x509.load_pem_x509_certificate(cert.certificate_pem.encode()).public_key()
            with pytest.raises(crypto_utils.CaKeyNotDecrypted) as caught:
                crypto_utils.decrypt_ca_key(ca, EARLIER)
            assert str(caught.value) == _reason(ca.id) and caught.value.__suppress_context__
            with pytest.raises(crypto_utils.CertificateKeyNotDecrypted) as caught:
                crypto_utils.decrypt_certificate_key(cert, EARLIER)
            assert str(caught.value) == _cert_reason(cert.id) and caught.value.__suppress_context__


# ---------------------------------------------------------------------------
# a key generated in the token for a CA that was then not created
# ---------------------------------------------------------------------------

class TestAKeyWithoutItsCaDoesNotStayInTheToken:
    def test_the_parent_could_not_sign(self, app, db, token, caplog):
        """The case that was seen: an intermediate with its key in the HSM,
        under a parent whose key the running passphrase does not open."""
        with app.app_context():
            parent = _ca("Guard Parent")
            _leave_behind(parent)
            caplog.set_level(logging.WARNING)
            with pytest.raises(crypto_utils.CaKeyNotDecrypted) as caught:
                _intermediate("Guard Child", parent, backend="softhsm")
            assert str(caught.value) == _reason(parent.id)
            label, = token.destroyed
            assert token.keys == {}
            assert CertificateAuthority.query.filter_by(name="Guard Child").count() == 0
            assert _logged(caplog, CA_LOG) == [(REMOVED.format(label=label), False)]

    def test_the_request_was_refused_after_the_key_was_generated(self, app, db, token):
        with app.app_context():
            parent = _ca("No Sub-CAs", path_length=0)
            with pytest.raises(ValueError, match="path length is 0"):
                _intermediate("Refused Child", parent, backend="softhsm")
            assert token.keys == {} and len(token.destroyed) == 1

    def test_the_name_was_taken_in_the_meantime(self, app, db, token, monkeypatch):
        """The check of the name comes before the key; another request can
        still store the name between that check and the commit."""
        with app.app_context():
            _ca("Taken")
            monkeypatch.setattr(ca_service, "ensure_name_available", lambda name: None)
            with pytest.raises(IntegrityError):
                _ca("Taken", backend="softhsm")
            assert token.keys == {} and len(token.destroyed) == 1
            # and the session is usable for whatever the caller does next
            assert CertificateAuthority.query.filter_by(name="Taken").count() == 1

    def test_the_root_could_not_sign_its_own_certificate(self, app, db, token):
        with app.app_context():
            token.fail_signing = RuntimeError("token unreachable")
            with pytest.raises(RuntimeError, match="token unreachable"):
                _ca("Unsigned Root", backend="softhsm")
            assert token.keys == {} and len(token.destroyed) == 1
            assert CertificateAuthority.query.count() == 0

    def test_the_worker_was_stopped(self, app, db, token):
        """gunicorn stops a worker that exceeds its timeout by raising
        SystemExit inside the request: not an Exception, and still no reason
        to leave the key behind."""
        with app.app_context():
            token.fail_signing = SystemExit(1)
            with pytest.raises(SystemExit):
                _ca("Stopped Root", backend="softhsm")
            assert token.keys == {} and len(token.destroyed) == 1

    def test_a_ca_that_is_created_keeps_its_key(self, app, db, token):
        with app.app_context():
            root = _ca("Token Root", backend="softhsm")
            child = _intermediate("Token Child", root, backend="softhsm")
            assert token.destroyed == []
            assert set(token.keys) == {root.key_label, child.key_label}
            assert root.key_backend == child.key_backend == "softhsm"
            # both can sign with what is in the token
            leaf = _leaf(child, "kept.example.com")
            x509.load_pem_x509_certificate(leaf.certificate_pem.encode()).verify_directly_issued_by(
                x509.load_pem_x509_certificate(child.certificate_pem.encode()))

    def test_a_failure_after_the_ca_is_stored_does_not_touch_the_key(self, app, db, token, monkeypatch, caplog):
        """The first CRL is generated after the commit. Its failure is reported
        and the CA — and its key — stay."""
        with app.app_context():
            monkeypatch.setattr(crl_service, "generate_crl", _raiser(RuntimeError("token unreachable")))
            caplog.set_level(logging.WARNING)
            ca = _ca("CRL Later", backend="softhsm")
            assert ca.id and set(token.keys) == {ca.key_label} and token.destroyed == []
            assert _logged(caplog, CA_LOG) == [
                (f"Initial CRL generation failed for CA {ca.id}: RuntimeError: token unreachable", True)]

    def test_the_database_has_the_last_word(self, app, db, token):
        """Whatever was raised, and whenever: a key that a stored CA refers to
        is not removed. Here the commit goes through and the worker is stopped
        before the guarded block is left."""
        with app.app_context():
            label = "ca-stored-after-all"
            token.keys[label] = object()
            with pytest.raises(SystemExit):
                with ca_service._kept_only_with_its_ca(token, label):
                    ca = _ca("Stored After All")
                    ca.key_backend, ca.key_label = "softhsm", label
                    _db.session.commit()
                    raise SystemExit(1)
            assert label in token.keys and token.destroyed == []

    def test_a_key_is_not_removed_when_the_database_cannot_be_asked(self, app, db, token, monkeypatch, caplog):
        with app.app_context():
            token.keys["ca-unknown"] = object()
            monkeypatch.setattr(_db.session, "rollback", _raiser(RuntimeError("database is gone")))
            caplog.set_level(logging.WARNING)
            with pytest.raises(ValueError, match="the original error"):
                with ca_service._kept_only_with_its_ca(token, "ca-unknown"):
                    raise ValueError("the original error")
            monkeypatch.undo()
            assert "ca-unknown" in token.keys and token.destroyed == []
            (message, traceback), = _logged(caplog, CA_LOG)
            assert traceback and message == ("The key generated for a CA that was then not created could not be "
                                             "removed from the HSM token: its objects are labelled ca-unknown")

    def test_a_removal_that_fails_is_reported_and_the_error_stays_the_original_one(self, app, db, token, caplog):
        with app.app_context():
            parent = _ca("Guard Parent 2")
            _leave_behind(parent)
            token.fail_destroying = RuntimeError("token unreachable")
            caplog.set_level(logging.WARNING)
            with pytest.raises(crypto_utils.CaKeyNotDecrypted):
                _intermediate("Guard Child 2", parent, backend="softhsm")
            label, = token.destroyed
            (message, traceback), = _logged(caplog, CA_LOG)
            assert traceback and message.endswith(f"its objects are labelled {label}")

    def test_a_software_key_needs_none_of_this(self, app, db, monkeypatch):
        """The encrypted key is a column of the row that was not stored: the
        failure paths of a software CA are what they were, to the letter."""
        with app.app_context():
            monkeypatch.setattr(ca_service, "_remove_key_without_ca", _raiser(AssertionError("not for a software key")))
            parent = _ca("Software No Sub-CAs", path_length=0)
            with pytest.raises(ValueError, match="path length is 0"):
                _intermediate("Software Child", parent)
            broken = _ca("Software Broken Parent")
            _leave_behind(broken)
            with pytest.raises(crypto_utils.CaKeyNotDecrypted):
                _intermediate("Software Child 2", broken)
            assert keybackend.get_backend("software").keeps_keys_outside_the_row is False

    def test_a_key_that_was_never_generated_is_not_looked_for(self, app, db, token, monkeypatch):
        """A refusal by the backend itself — a key type the token cannot hold,
        a token that does not answer — comes before there is anything to
        remove: the token is not asked a second time."""
        with app.app_context():
            monkeypatch.setattr(token, "generate_ca_key", _raiser(ValueError("The HSM token cannot hold that key.")))
            with pytest.raises(ValueError, match="cannot hold that key"):
                _ca("Never Generated", backend="softhsm")
            assert token.destroyed == []


class TestTheCreateRouteLeavesNoKeyBehind:
    def test_an_hsm_intermediate_under_a_parent_that_cannot_sign(self, app, auth_admin, db, token, monkeypatch, caplog):
        from app.routes import ca as ca_routes
        with app.app_context():
            monkeypatch.setattr(ca_routes, "hsm_available", lambda: True)
            parent = _ca("Route Parent")
            _leave_behind(parent)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post("/ca/create", headers=JSON, data={
                "name": "Route Child", "cn": "Route Child", "ca_type": "intermediate", "parent_id": str(parent.id),
                "key_type": "EC", "key_size": "256", "validity_days": "365", "key_backend": "softhsm"})
            assert r.status_code == 500
            assert r.get_json() == {"error": f"The CA was not created: {_reason(parent.id)}."}
            label, = token.destroyed
            assert token.keys == {}
            assert _logged(caplog) == [(REMOVED.format(label=label), False),
                                       (f"CA not created: {_reason(parent.id)}", False)]
            # the same request once the parent's key is back: one CA, one key
            _repair(parent)
            r = auth_admin.post("/ca/create", headers=JSON, data={
                "name": "Route Child", "cn": "Route Child", "ca_type": "intermediate", "parent_id": str(parent.id),
                "key_type": "EC", "key_size": "256", "validity_days": "365", "key_backend": "softhsm"})
            assert r.status_code == 201, r.get_data(as_text=True)
            child = CertificateAuthority.query.filter_by(name="Route Child").one()
            assert child.key_backend == "softhsm" and list(token.keys) == [child.key_label]
            assert len(token.destroyed) == 1        # still only the first attempt's


# ---------------------------------------------------------------------------
# the approval of a pending CA
# ---------------------------------------------------------------------------

class TestApprovingACaWhoseKeyDoesNotOpen:
    def _pending(self, admin_user, name="Pending Root"):
        ca = _ca(name, created_by=admin_user.id, approval_status="pending")
        assert ca.crl_pem is None      # deferred to the approval
        return ca

    def test_the_approval_stands_and_says_why_there_is_no_crl(self, app, auth_admin, admin_user, db, caplog):
        with app.app_context():
            ca = self._pending(admin_user)
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{ca.id}/approve", headers=JSON)
            assert r.status_code == 200, r.get_data(as_text=True)
            body = r.get_json()
            assert body["approval_status"] == "approved"
            assert body["warning"] == (f"The CA was approved but its first CRL could not be generated: "
                                       f"{_reason(ca.id)}. Run Generate CRL.")
            # one line, with the reason, where there was "Initial CRL generation failed for CA N" and no more
            assert _logged(caplog) == [(f"Initial CRL generation failed for CA {ca.id}: {_reason(ca.id)}", False)]
            assert [rec.levelno for rec in caplog.records if rec.name == CA_LOG] == [logging.ERROR]
            _db.session.expire_all()
            stored = _db.session.get(CertificateAuthority, ca.id)
            assert stored.approval_status == "approved" and stored.crl_pem is None
            assert len(_audited("approve_ca")) == 1

    def test_the_page_shows_it(self, app, auth_admin, admin_user, db):
        with app.app_context():
            ca = self._pending(admin_user)
            _leave_behind(ca)
            page = auth_admin.post(f"/ca/{ca.id}/approve", follow_redirects=True).get_data(as_text=True)
            assert "approved." in page and "It can now issue certificates" not in page
            assert f"its first CRL could not be generated: the private key of CA {ca.id} could not be decrypted" in page

    def test_an_approval_that_goes_well_is_what_it_was(self, app, auth_admin, admin_user, db, caplog):
        with app.app_context():
            ca = self._pending(admin_user)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{ca.id}/approve", headers=JSON)
            assert r.status_code == 200 and "warning" not in r.get_json()
            assert _logged(caplog) == []
            assert _db.session.get(CertificateAuthority, ca.id).crl_pem
            other = self._pending(admin_user, "Pending Root 2")
            page = auth_admin.post(f"/ca/{other.id}/approve", follow_redirects=True).get_data(as_text=True)
            assert "approved. It can now issue certificates." in page

    def test_anything_else_is_reported_with_its_traceback(self, app, auth_admin, admin_user, db, caplog, monkeypatch):
        with app.app_context():
            ca = self._pending(admin_user)
            monkeypatch.setattr(crl_service, "generate_crl", _raiser(RuntimeError("token unreachable")))
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{ca.id}/approve", headers=JSON)
            assert r.status_code == 200
            assert r.get_json()["warning"] == ("The CA was approved but its first CRL could not be generated: "
                                               "RuntimeError: token unreachable. Run Generate CRL.")
            assert _logged(caplog) == [
                (f"Initial CRL generation failed for CA {ca.id}: RuntimeError: token unreachable", True)]

    def test_what_the_service_returns(self, app, db, admin_user, monkeypatch):
        with app.app_context():
            ca = _ca("Returns")
            assert ca_service.publish_initial_crl(ca, PASSPHRASE) is None              # published
            assert ca_service.publish_initial_crl(None, PASSPHRASE) is None            # nothing to do
            pending = self._pending(admin_user, "Returns Pending")
            assert ca_service.publish_initial_crl(pending, PASSPHRASE) is None         # not yet
            _leave_behind(ca)
            assert ca_service.publish_initial_crl(ca, PASSPHRASE) == _reason(ca.id)


# ---------------------------------------------------------------------------
# the exports of a private key
# ---------------------------------------------------------------------------

class TestExportingACaKeyThatDoesNotOpen:
    EXPORTS = (({"format": "key"}, "The private key was not exported", "download_ca_private_key"),
               ({"format": "pkcs12", "password": "export-password"}, "The PKCS#12 bundle was not exported",
                "export_ca_pkcs12"))

    @pytest.mark.parametrize("data,outcome,action", EXPORTS)
    def test_the_answer_names_the_cause_and_the_log_gets_one_line(self, app, auth_admin, db, caplog,
                                                                  data, outcome, action):
        with app.app_context():
            ca = _ca("Export Root")
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{ca.id}/download", data=data, headers=JSON)
            assert r.status_code == 500, r.get_data(as_text=True)
            assert r.get_json() == {"error": f"{outcome}: {_reason(ca.id)}."}
            assert _logged(caplog) == [(f"{outcome}: {_reason(ca.id)}", False)]
            assert [rec.name for rec in caplog.records if rec.levelno >= logging.WARNING] == ["app.routes.ca"]
            assert _audited(action) == []          # nothing was exported

    @pytest.mark.parametrize("data,outcome,action", EXPORTS)
    def test_the_page_shows_it(self, app, auth_admin, db, data, outcome, action):
        with app.app_context():
            ca = _ca("Export Root")
            _leave_behind(ca)
            r = auth_admin.post(f"/ca/{ca.id}/download", data=data)
            assert r.status_code == 302 and r.headers["Location"].endswith(f"/ca/{ca.id}")
            page = auth_admin.get(f"/ca/{ca.id}").get_data(as_text=True)
            assert f"{outcome}: the private key of CA {ca.id} could not be decrypted" in page
            assert "flask keys check-passphrase --all" in page

    @pytest.mark.parametrize("data,outcome,action", EXPORTS)
    def test_it_works_again_once_the_key_is_back(self, app, auth_admin, db, data, outcome, action):
        with app.app_context():
            ca = _ca("Export Root")
            public = x509.load_pem_x509_certificate(ca.certificate_pem.encode()).public_key()
            _leave_behind(ca)
            assert auth_admin.post(f"/ca/{ca.id}/download", data=data, headers=JSON).status_code == 500
            _repair(ca)
            r = auth_admin.post(f"/ca/{ca.id}/download", data=data, headers=JSON)
            assert r.status_code == 200
            if data["format"] == "key":
                key = serialization.load_pem_private_key(r.data, password=None)
            else:
                key, _cert, _chain = pkcs12.load_key_and_certificates(r.data, b"export-password")
            assert key.public_key() == public
            assert len(_audited(action)) == 1

    def test_pycas_own_exception_is_not_taken_for_the_known_state(self, app, auth_admin, db, monkeypatch):
        """A bare InvalidToken from somewhere else says nothing about this key:
        it goes where it went, to the general handler (which the test client
        shows as the exception itself)."""
        with app.app_context():
            ca = _ca("Export Root")
            monkeypatch.setattr(ca_service, "export_ca_key_pem", _raiser(InvalidToken()))
            with pytest.raises(InvalidToken) as caught:
                auth_admin.post(f"/ca/{ca.id}/download", data={"format": "key"}, headers=JSON)
            assert not isinstance(caught.value, crypto_utils.StoredKeyNotDecrypted)


class TestExportingACertificateKeyThatDoesNotOpen:
    def _escrowed(self, owner=None):
        ca = _ca("Escrow Root")
        cert = _leaf(ca, "escrow.example.com")
        if owner is not None:
            cert.requested_by = owner.id
        _leave_behind(cert)
        return cert

    def test_the_key_download(self, app, auth_admin, db, caplog):
        with app.app_context():
            cert = self._escrowed()
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/certificates/{cert.id}/download-key", headers=JSON)
            assert r.status_code == 500, r.get_data(as_text=True)
            assert r.get_json() == {"error": f"The private key was not downloaded: {_cert_reason(cert.id)}."}
            assert _logged(caplog) == [(f"The private key was not downloaded: {_cert_reason(cert.id)}", False)]
            # the entry is written before the key is read, as before: it records the attempt
            assert len(_audited("download_private_key")) == 1

    def test_the_pkcs12_export(self, app, auth_admin, db, caplog):
        with app.app_context():
            cert = self._escrowed()
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/certificates/{cert.id}/download", headers=JSON,
                                data={"format": "pkcs12", "password": "export-password"})
            assert r.status_code == 500, r.get_data(as_text=True)
            assert r.get_json() == {"error": f"The PKCS#12 bundle was not exported: {_cert_reason(cert.id)}."}
            assert _logged(caplog) == [(f"The PKCS#12 bundle was not exported: {_cert_reason(cert.id)}", False)]
            assert [rec.name for rec in caplog.records if rec.levelno >= logging.WARNING] == ["app.routes.certificates"]

    def test_the_pages_show_it(self, app, auth_admin, db):
        with app.app_context():
            cert = self._escrowed()
            for path, data, outcome in (
                    (f"/certificates/{cert.id}/download-key", {}, "The private key was not downloaded"),
                    (f"/certificates/{cert.id}/download", {"format": "pkcs12", "password": "export-password"},
                     "The PKCS#12 bundle was not exported")):
                r = auth_admin.post(path, data=data)
                assert r.status_code == 302 and r.headers["Location"].endswith(f"/certificates/{cert.id}")
                page = auth_admin.get(f"/certificates/{cert.id}").get_data(as_text=True)
                assert f"{outcome}: the private key of certificate {cert.id} could not be decrypted" in page

    def test_an_owner_who_is_not_an_administrator_is_told_whom_to_ask(self, app, auth_csr_requester, csr_requester,
                                                                       db, caplog):
        """The reason names the passphrase and a command of the server: that
        is for the people who run it. It still goes to the log."""
        with app.app_context():
            cert = self._escrowed(owner=csr_requester)
            caplog.set_level(logging.WARNING)
            r = auth_csr_requester.post(f"/certificates/{cert.id}/download", headers=JSON,
                                        data={"format": "pkcs12", "password": "export-password"})
            assert r.status_code == 500
            assert r.get_json() == {"error": "The PKCS#12 bundle was not exported: the server cannot read the "
                                             "private key of this certificate. Ask an administrator."}
            assert "MASTER_PASSPHRASE" not in r.get_data(as_text=True)
            assert _logged(caplog) == [(f"The PKCS#12 bundle was not exported: {_cert_reason(cert.id)}", False)]
            # and on the page
            auth_csr_requester.post(f"/certificates/{cert.id}/download",
                                    data={"format": "pkcs12", "password": "export-password"})
            page = auth_csr_requester.get(f"/certificates/{cert.id}").get_data(as_text=True)
            assert "Ask an administrator." in page and "MASTER_PASSPHRASE" not in page

    def test_they_work_again_once_the_key_is_back(self, app, auth_admin, db):
        with app.app_context():
            cert = self._escrowed()
            public = x509.load_pem_x509_certificate(cert.certificate_pem.encode()).public_key()
            _repair(cert)
            r = auth_admin.post(f"/certificates/{cert.id}/download-key", headers=JSON)
            assert r.status_code == 200
            assert serialization.load_pem_private_key(r.data, password=None).public_key() == public
            r = auth_admin.post(f"/certificates/{cert.id}/download", headers=JSON,
                                data={"format": "pkcs12", "password": "export-password"})
            assert r.status_code == 200
            assert pkcs12.load_key_and_certificates(r.data, b"export-password")[0].public_key() == public

    def test_the_service_raises_the_named_exception(self, app, db):
        with app.app_context():
            cert = self._escrowed()
            with pytest.raises(crypto_utils.CertificateKeyNotDecrypted) as caught:
                cert_service.export_pkcs12(cert, PASSPHRASE, "export-password")
            assert str(caught.value) == _cert_reason(cert.id)
            ca = cert.ca
            _leave_behind(ca)
            for export in (lambda: ca_service.export_ca_key_pem(ca, PASSPHRASE),
                           lambda: ca_service.export_ca_pkcs12(ca, PASSPHRASE, "export-password")):
                with pytest.raises(crypto_utils.CaKeyNotDecrypted) as caught:
                    export()
                assert str(caught.value) == _reason(ca.id)


# ---------------------------------------------------------------------------
# flask keys migrate-to-hsm
# ---------------------------------------------------------------------------

class TestMigratingAKeyThatDoesNotOpen:
    @pytest.fixture(autouse=True)
    def _hsm(self, token, monkeypatch):
        import app.cli as cli_module
        monkeypatch.setattr(cli_module, "hsm_available", lambda: True)
        self.token = token

    def test_the_command_says_why_and_changes_nothing(self, app, db):
        with app.app_context():
            ca = _ca("Migrate Broken")
            _leave_behind(ca)
            ciphertext = bytes(ca.private_key_enc)
            result = app.test_cli_runner().invoke(args=["keys", "migrate-to-hsm", "--ca-id", str(ca.id), "--yes"])
            assert result.exit_code == 1
            assert result.output.splitlines()[-1] == (
                f"Error: [{ca.id}] Migrate Broken was not migrated: {_reason(ca.id)}. "
                "Its key stays where it is (0 CA key(s) migrated before the failure).")
            assert "Traceback" not in result.output and isinstance(result.exception, SystemExit)
            _db.session.expire_all()
            stored = _db.session.get(CertificateAuthority, ca.id)
            assert stored.key_backend == "software" and bytes(stored.private_key_enc) == ciphertext
            assert stored.key_label is None and self.token.keys == {}
            assert _audited("migrate_to_hsm") == [] and _audited("migrate_to_hsm_failed") == []

    def test_a_run_over_every_ca_ends_there(self, app, db):
        """As after a failed verification: the move cannot be undone, so the
        run does not go on past something it did not expect."""
        with app.app_context():
            first = _ca("Migrate First")
            broken = _ca("Migrate Second, Broken")
            last = _ca("Migrate Third")
            _leave_behind(broken)
            result = app.test_cli_runner().invoke(args=["keys", "migrate-to-hsm"], input="y\n")
            assert result.exit_code == 1
            assert f"Migrated [{first.id}] Migrate First" in result.output
            assert result.output.splitlines()[-1].endswith("(1 CA key(s) migrated before the failure).")
            _db.session.expire_all()
            backends = {ca.name: ca.key_backend for ca in CertificateAuthority.query.all()}
            assert backends == {"Migrate First": "softhsm", "Migrate Second, Broken": "software",
                                "Migrate Third": "software"}
            assert last.key_label is None and len(self.token.keys) == 1

    def test_it_migrates_once_the_key_is_back(self, app, db):
        with app.app_context():
            ca = _ca("Migrate Repaired")
            _leave_behind(ca)
            assert app.test_cli_runner().invoke(
                args=["keys", "migrate-to-hsm", "--ca-id", str(ca.id), "--yes"]).exit_code == 1
            _repair(ca)
            result = app.test_cli_runner().invoke(args=["keys", "migrate-to-hsm", "--ca-id", str(ca.id), "--yes"])
            assert result.exit_code == 0, result.output
            _db.session.expire_all()
            stored = _db.session.get(CertificateAuthority, ca.id)
            assert stored.key_backend == "softhsm" and list(self.token.keys) == [stored.key_label]


# ---------------------------------------------------------------------------
# ACME
# ---------------------------------------------------------------------------

def _acme_ca(name):
    ca = _ca(name)
    ca.acme_enabled, ca.acme_require_eab = True, False
    _db.session.commit()
    return ca


def _ready_order(acme, name):
    """An order whose authorizations are all valid: (order dict, order URL)."""
    order = acme.order(name).get_json()
    order_url = acme.last.headers["Location"]
    for authz_url in order["authorizations"]:
        assert acme.post(acme.serve(authz_url), {}).get_json()["status"] == "valid"
    return order, order_url


class TestAnAcmeOrderForACaThatCannotSign:
    def test_the_order_ends_invalid_and_the_reason_is_for_the_operator(self, app, client, db, caplog):
        with app.app_context():
            ca = _acme_ca("ACME Broken")
            acme = Client(client, ca.id)
            acme.register()
            order, order_url = _ready_order(acme, "stuck.example.lan")
            _leave_behind(ca)
            csr, _key = acme.csr("stuck.example.lan")
            caplog.set_level(logging.WARNING)
            r = acme.post(order["finalize"], {"csr": csr})
            kind, body = _problem(r)
            # still the server's failure, and said so — without the server's internals
            assert (r.status_code, kind) == (500, "serverInternal")
            assert body["detail"] == acme_service.ISSUANCE_FAILED
            assert "MASTER_PASSPHRASE" not in r.get_data(as_text=True) and "flask" not in r.get_data(as_text=True)
            row = AcmeOrder.query.one()
            # one line where every attempt logged a traceback
            assert _logged(caplog) == [(f"ACME order {row.id} of CA {ca.id} was not fulfilled: {_reason(ca.id)}", False)]
            assert [rec.name for rec in caplog.records if rec.levelno >= logging.WARNING] == [ACME_LOG]
            # the order is settled, where it stayed `processing` until it expired
            _db.session.expire_all()
            assert row.status == "invalid" and row.certificate_id is None
            polled = acme.get(order_url)
            assert polled.status_code == 200 and "Retry-After" not in polled.headers
            assert polled.get_json()["status"] == "invalid"
            assert polled.get_json()["error"] == {"type": "urn:ietf:params:acme:error:serverInternal",
                                                  "detail": acme_service.ISSUANCE_FAILED}
            assert "certificate" not in polled.get_json()
            # the administrator finds the reason in the audit log
            assert _audited("acme_issuance_failed") == [
                {"ca_id": ca.id, "account_id": row.account_id, "error": _reason(ca.id)}]
            assert _audited("acme_certificate_issued") == [] and Certificate.query.count() == 0
            # and the order cannot be finalized again
            again = acme.post(order["finalize"], {"csr": csr})
            assert _problem(again)[0] == "orderNotReady"

    def test_a_new_order_works_once_the_key_is_back(self, app, client, db):
        with app.app_context():
            ca = _acme_ca("ACME Repaired")
            acme = Client(client, ca.id)
            acme.register()
            order, _url = _ready_order(acme, "later.example.lan")
            _leave_behind(ca)
            csr, _key = acme.csr("later.example.lan")
            assert acme.post(order["finalize"], {"csr": csr}).status_code == 500
            _repair(ca)
            issued, pem, _key = acme.issue("later.example.lan")
            assert issued["status"] == "valid" and "BEGIN CERTIFICATE" in pem

    def test_anything_else_also_settles_the_order_and_keeps_its_traceback(self, app, client, db, caplog, monkeypatch):
        """Not only a key: whatever stops the signature after the order went
        to `processing` used to leave it there."""
        with app.app_context():
            ca = _acme_ca("ACME Token Down")
            acme = Client(client, ca.id)
            acme.register()
            order, order_url = _ready_order(acme, "down.example.lan")
            monkeypatch.setattr(cert_service, "sign_csr", _raiser(RuntimeError("token unreachable")))
            csr, _key = acme.csr("down.example.lan")
            caplog.set_level(logging.WARNING)
            r = acme.post(order["finalize"], {"csr": csr})
            kind, body = _problem(r)
            assert (r.status_code, kind, body["detail"]) == (500, "serverInternal", acme_service.ISSUANCE_FAILED)
            assert "token unreachable" not in r.get_data(as_text=True)
            row = AcmeOrder.query.one()
            assert _logged(caplog) == [
                (f"ACME order {row.id} of CA {ca.id} was not fulfilled: RuntimeError: token unreachable", True)]
            assert acme.get(order_url).get_json()["status"] == "invalid"
            assert _audited("acme_issuance_failed")[0]["error"] == "RuntimeError: token unreachable"

    def test_a_csr_the_ca_refuses_is_still_the_clients_problem(self, app, client, db, monkeypatch):
        """The branch next to the new one: a refusal by policy is `badCSR`
        with its text, as before."""
        with app.app_context():
            ca = _acme_ca("ACME Refusing")
            acme = Client(client, ca.id)
            acme.register()
            order, order_url = _ready_order(acme, "refused.example.lan")
            monkeypatch.setattr(cert_service, "sign_csr", _raiser(ValueError("This profile does not allow that key.")))
            csr, _key = acme.csr("refused.example.lan")
            r = acme.post(order["finalize"], {"csr": csr})
            kind, body = _problem(r)
            assert (r.status_code, kind, body["detail"]) == (400, "badCSR", "This profile does not allow that key.")
            assert acme.get(order_url).get_json()["status"] == "invalid"


class TestAnAcmeRevocationWhenTheCrlCannotBeSigned:
    def _issued(self, client, name):
        ca = _acme_ca(name)
        acme = Client(client, ca.id)
        acme.register()
        _order, pem, _key = acme.issue("revoke.example.lan")
        leaf = x509.load_pem_x509_certificate(pem.encode())
        der = acme_service.jws.b64url_encode(leaf.public_bytes(serialization.Encoding.DER))
        return ca, acme, Certificate.query.one(), der

    def test_the_revocation_stands_and_the_log_says_the_crl_is_behind(self, app, client, db, caplog):
        with app.app_context():
            ca, acme, cert, der = self._issued(client, "ACME Revoke Broken")
            crl_number = ca.crl_number
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = acme.post(acme.dir["revokeCert"], {"certificate": der, "reason": 1})
            assert r.status_code == 200
            _db.session.expire_all()
            assert cert.is_revoked and cert.revocation_reason == "key_compromise"
            assert len(_audited("acme_certificate_revoked")) == 1
            assert _db.session.get(CertificateAuthority, ca.id).crl_number == crl_number
            # one line where there was none at all
            assert _logged(caplog) == [(
                f"CRL refresh after the ACME revocation of certificate {cert.id} failed for CA {ca.id} "
                f"(the certificate is revoked; the published CRL does not list it yet): {_reason(ca.id)}", False)]
            assert [rec.name for rec in caplog.records if rec.levelno >= logging.WARNING] == [ACME_LOG]

    def test_anything_else_is_logged_with_its_traceback(self, app, client, db, caplog, monkeypatch):
        with app.app_context():
            ca, acme, cert, der = self._issued(client, "ACME Revoke Token Down")
            monkeypatch.setattr(crl_service, "refresh_crl", _raiser(RuntimeError("token unreachable")))
            caplog.set_level(logging.WARNING)
            assert acme.post(acme.dir["revokeCert"], {"certificate": der}).status_code == 200
            (message, traceback), = _logged(caplog)
            assert traceback and message.endswith("does not list it yet): RuntimeError: token unreachable")
            _db.session.expire_all()
            assert cert.is_revoked

    def test_a_revocation_that_goes_well_logs_nothing(self, app, client, db, caplog):
        with app.app_context():
            ca, acme, cert, der = self._issued(client, "ACME Revoke Fine")
            crl_number = ca.crl_number
            caplog.set_level(logging.WARNING)
            assert acme.post(acme.dir["revokeCert"], {"certificate": der}).status_code == 200
            assert _logged(caplog) == []
            _db.session.expire_all()
            assert _db.session.get(CertificateAuthority, ca.id).crl_number == crl_number + 1


# ---------------------------------------------------------------------------
# the API reference
# ---------------------------------------------------------------------------

class TestTheApiReferenceSaysSo:
    EXPORTS = {("/ca/{ca_id}/download", "post"), ("/certificates/{cert_id}/download", "post"),
               ("/certificates/{cert_id}/download-key", "post")}

    def test_the_exports_describe_this_answer(self, auth_admin):
        spec = auth_admin.get("/api/openapi.json").get_json()
        described = {(path, method) for path, item in spec["paths"].items() for method, operation in item.items()
                     if operation["responses"].get("500") == {"$ref": "#/components/responses/KeyNotDecrypted"}}
        assert described == self.EXPORTS
        response = spec["components"]["responses"]["KeyNotDecrypted"]
        assert "cannot be decrypted with the running master passphrase" in " ".join(response["description"].split())
        assert response["content"]["application/json"]["schema"] == {"$ref": "#/components/schemas/Error"}

    def test_the_approval_may_carry_a_warning(self, auth_admin):
        spec = auth_admin.get("/api/openapi.json").get_json()
        approve = spec["paths"]["/ca/{ca_id}/approve"]["post"]
        assert approve["responses"]["200"]["content"]["application/json"]["schema"] == {
            "$ref": "#/components/schemas/CertificateAuthorityResult"}
        assert "warning" in spec["components"]["schemas"]["CertificateAuthorityResult"]["properties"]

    def test_a_requester_sees_the_one_export_that_is_theirs(self, auth_csr_requester):
        spec = auth_csr_requester.get("/api/openapi.json").get_json()
        described = {(path, method) for path, item in spec["paths"].items() for method, operation in item.items()
                     if operation["responses"].get("500") == {"$ref": "#/components/responses/KeyNotDecrypted"}}
        assert described == {("/certificates/{cert_id}/download", "post")}
