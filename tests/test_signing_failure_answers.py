"""3.11.2 — the same CA, in the places 3.11.1 left as they were.

A CA whose stored key does not open under the running MASTER_PASSPHRASE has
been reported with its reason by the scheduler, by *Generate CRL* and by the
warning after a revocation since 3.11.1. Three things were still as before:

- the other requests that need such a CA's signature — issue a certificate,
  sign a CSR, renew, create an intermediate, re-issue, cross-sign, rotate the
  OCSP responder — answered *An unexpected error occurred* and logged a
  traceback;
- the public OCSP responder and the download of an expired CRL logged a
  traceback for every request about such a CA;
- `flask ocsp rotate-responders` printed FAILED for it, wrote no audit row and
  ended with exit code 0.
"""
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp

from app.extensions import db as _db
from app.models.audit_log import AuditLog
from app.models.ca import CertificateAuthority
from app.models.ca_certificate import CaCertificate
from app.models.certificate import Certificate
from app.models.csr import CertificateSigningRequest
from app.services import (ca_service, cert_service, crl_service, crypto_utils, csr_service, ocsp_service,
                          scheduler_service)

PASSPHRASE = "test-passphrase"
EARLIER = "the-passphrase-of-an-earlier-day"
JSON = {"Accept": "application/json"}
OCSP_LOG = "app.services.ocsp_service"


@pytest.fixture(autouse=True)
def _fresh_caches():
    ocsp_service._response_cache.clear()
    with ocsp_service._responder_key_lock:
        ocsp_service._responder_key_cache.clear()
    yield
    ocsp_service._response_cache.clear()


@pytest.fixture
def delegated(app, monkeypatch):
    monkeypatch.setitem(app.config, "OCSP_DELEGATED_RESPONDER", True)
    return app


def _ca(name):
    return ca_service.create_root_ca(
        name=name, subject_attrs={"CN": name}, key_type="EC", key_size=256,
        validity_days=3650, passphrase=PASSPHRASE)


def _intermediate(name, parent):
    return ca_service.create_intermediate_ca(
        name, parent, {"CN": name}, "EC", 256, 1825, PASSPHRASE)


def _leaf(ca, cn="leaf.example.com"):
    return cert_service.create_certificate(
        ca=ca, subject_attrs={"CN": cn}, san_list=[cn], validity_days=365, passphrase=PASSPHRASE)


def _leave_behind(ca):
    """Put the CA's key under another passphrase than the running one."""
    ca.private_key_enc = crypto_utils.rewrap(bytes(ca.private_key_enc), PASSPHRASE, EARLIER)
    _db.session.commit()


def _repair(ca):
    ca.private_key_enc = crypto_utils.rewrap(bytes(ca.private_key_enc), EARLIER, PASSPHRASE)
    _db.session.commit()


def _reason(ca_id):
    return (f"the private key of CA {ca_id} could not be decrypted with the running MASTER_PASSPHRASE "
            "(`flask keys check-passphrase --all` lists every stored key it does not open)")


def _responder_reason(ca_id):
    return (f"the OCSP responder key of CA {ca_id} could not be decrypted with the running MASTER_PASSPHRASE "
            f"(`flask ocsp rotate-responders --ca-id {ca_id} --force` issues a new responder)")


def _has_traceback(record):
    return bool(record.exc_info)


def _logged(caplog, name=None):
    """(message, has a traceback) of every WARNING-or-worse record, or of one logger's."""
    return [(r.getMessage(), _has_traceback(r)) for r in caplog.records
            if r.levelno >= logging.WARNING and (name is None or r.name == name)]


def _stored():
    """Everything a signing request could have left behind."""
    _db.session.expire_all()
    return {
        "certificates": Certificate.query.count(),
        "revoked": Certificate.query.filter_by(is_revoked=True).count(),
        "cas": CertificateAuthority.query.count(),
        "alternates": CaCertificate.query.count(),
        "responders": CertificateAuthority.query.filter(CertificateAuthority.ocsp_responder_cert_pem.isnot(None)).count(),
        "serials": sorted(c.serial_number for c in CertificateAuthority.query.all()),
        "csrs": sorted((c.id, c.status, c.signed_by) for c in CertificateSigningRequest.query.all()),
        "audit": AuditLog.query.count(),
    }


# ---------------------------------------------------------------------------
# the texts
# ---------------------------------------------------------------------------

class TestTheReasons:
    def test_a_responder_key_that_does_not_decrypt_names_the_ca_and_the_way_out(self):
        exc = crypto_utils.ResponderKeyNotDecrypted(6)
        assert str(exc) == _responder_reason(6) and exc.ca_id == 6
        assert str(crypto_utils.ResponderKeyNotDecrypted()) == (
            "the OCSP responder key of this CA could not be decrypted with the running MASTER_PASSPHRASE "
            "(`flask ocsp rotate-responders --force` issues a new responder)")
        # both are what pyca raises, for whoever catches that, and one kind of thing
        for cls in (crypto_utils.CaKeyNotDecrypted, crypto_utils.ResponderKeyNotDecrypted):
            assert issubclass(cls, crypto_utils.StoredKeyNotDecrypted) and issubclass(cls, InvalidToken)
        assert not issubclass(crypto_utils.ResponderKeyNotDecrypted, crypto_utils.CaKeyNotDecrypted)

    def test_failure_reason_quotes_both_as_they_are(self):
        assert crypto_utils.failure_reason(crypto_utils.ResponderKeyNotDecrypted(6)) == _responder_reason(6)
        assert crypto_utils.failure_reason(crypto_utils.CaKeyNotDecrypted(6)) == _reason(6)
        assert crypto_utils.failure_reason(InvalidToken()) == "InvalidToken"

    def test_log_failure_is_one_line_for_a_key_and_a_traceback_for_the_rest(self, caplog):
        logger = logging.getLogger("tests.log_failure")
        caplog.set_level(logging.WARNING)
        for exc in (crypto_utils.CaKeyNotDecrypted(3), crypto_utils.ResponderKeyNotDecrypted(3),
                    RuntimeError("token unreachable"), InvalidToken()):
            crypto_utils.log_failure(logger, "Thing %s of %s failed", "a", "b", exc=exc)
        assert _logged(caplog, "tests.log_failure") == [
            (f"Thing a of b failed: {_reason(3)}", False),
            (f"Thing a of b failed: {_responder_reason(3)}", False),
            ("Thing a of b failed: RuntimeError: token unreachable", True),
            # pyca's own exception is not the known state: it says nothing
            ("Thing a of b failed: InvalidToken", True),
        ]
        assert {r.levelno for r in caplog.records if r.name == "tests.log_failure"} == {logging.ERROR}


# ---------------------------------------------------------------------------
# the requests that need the CA's signature
# ---------------------------------------------------------------------------

ROUTES = ("issue", "sign", "renew", "intermediate", "rotate", "reissue", "cross-sign")


class _Scenario:
    """One signing request that meets a CA whose key does not open.

    `broken` is the CA whose key is left behind — the one that has to sign:
    the issuer, the parent of the new intermediate, the root that re-issues
    its own certificate, the CA that cross-signs."""

    def __init__(self, route):
        self.route = route
        broken = self.broken = _ca(f"Broken {route}")
        self.data = {}
        self.success = 201
        if route == "issue":
            self.path = "/certificates/create"
            self.data = {"cn": "new.example.com", "ca_id": str(broken.id), "key_type": "EC", "key_size": "256",
                         "validity_days": "30"}
            self.outcome, self.logger = "The certificate was not issued", "app.routes.certificates"
            self.line = "Certificate not issued"
            self.generic = "An unexpected error occurred while creating the certificate."
            self.patch = (cert_service, "create_certificate")
        elif route == "sign":
            csr, _key, _pem = csr_service.create_csr({"CN": "request.example.com"}, san_list=[],
                                                     key_type="EC", key_size=256)
            self.csr_id = csr.id
            self.path = f"/csr/{csr.id}/sign"
            self.data = {"ca_id": str(broken.id), "validity_days": "30"}
            self.outcome, self.logger = "The CSR was not signed", "app.routes.csr"
            self.line = f"CSR {csr.id} not signed"
            self.generic = "An unexpected error occurred while signing the CSR."
            self.patch = (cert_service, "sign_csr")
        elif route == "renew":
            old = _leaf(broken, "old.example.com")
            self.path = f"/certificates/{old.id}/renew"
            self.data = {"revoke_old": "on"}
            self.outcome, self.logger = "The certificate was not renewed", "app.routes.certificates"
            self.line = f"Certificate {old.id} not renewed"
            self.generic = "An unexpected error occurred while renewing the certificate."
            self.patch = (cert_service, "renew_certificate")
        elif route == "intermediate":
            self.path = "/ca/create"
            self.data = {"name": "New Issuing CA", "cn": "New Issuing CA", "ca_type": "intermediate",
                         "parent_id": str(broken.id), "key_type": "EC", "key_size": "256", "validity_days": "365"}
            self.outcome, self.logger = "The CA was not created", "app.routes.ca"
            self.line = "CA not created"
            self.generic = "An unexpected error occurred while creating the CA."
            self.patch = (ca_service, "create_intermediate_ca")
        elif route == "rotate":
            self.path = f"/ca/{broken.id}/ocsp-responder/rotate"
            self.success = 200
            self.outcome, self.logger = "The OCSP responder was not rotated", "app.routes.ca"
            self.line = f"OCSP responder for CA {broken.id} not rotated"
            self.generic = "An unexpected error occurred while rotating the OCSP responder."
            self.patch = (ocsp_service, "ensure_responder")
        elif route == "reissue":
            self.path = f"/ca/{broken.id}/reissue"
            self.outcome, self.logger = "The CA certificate was not re-issued", "app.routes.ca"
            self.line = f"Certificate of CA {broken.id} not re-issued"
            self.generic = "An unexpected error occurred while re-issuing the CA certificate."
            self.patch = (ca_service, "reissue_ca_certificate")
        elif route == "cross-sign":
            other = _ca("Cross-signed By It")
            self.path = f"/ca/{other.id}/cross-sign"
            self.data = {"issuer_ca_id": str(broken.id)}
            self.outcome, self.logger = "The CA was not cross-signed", "app.routes.ca"
            self.line = f"CA {other.id} not cross-signed"
            self.generic = "An unexpected error occurred while cross-signing the CA."
            self.patch = (ca_service, "cross_sign_ca")
        else:                                                    # pragma: no cover
            raise AssertionError(route)
        _db.session.commit()
        self.broken_id = broken.id

    def post(self, client, **kwargs):
        return client.post(self.path, data=self.data, **kwargs)


class TestTheSigningRequestsSayWhy:
    @pytest.mark.parametrize("route", ROUTES)
    def test_the_answer_names_the_cause_and_the_log_gets_one_line(self, app, auth_admin, db, caplog, route):
        with app.app_context():
            s = _Scenario(route)
            _leave_behind(s.broken)
            before = _stored()
            caplog.set_level(logging.WARNING)
            r = s.post(auth_admin, headers=JSON)
            # still a server error — the request is fine, the server cannot do
            # it — but no longer "An unexpected error occurred while …"
            assert r.status_code == 500, r.get_data(as_text=True)
            assert r.get_json() == {"error": f"{s.outcome}: {_reason(s.broken_id)}."}
            assert _logged(caplog) == [(f"{s.line}: {_reason(s.broken_id)}", False)]
            assert [rec.name for rec in caplog.records if rec.levelno >= logging.WARNING] == [s.logger]
            # and nothing is left of the attempt: no certificate, no CA, no
            # alternate, no responder, the CSR pending again, the old
            # certificate of the renewal not revoked, no audit row
            assert _stored() == before

    @pytest.mark.parametrize("route", ROUTES)
    def test_the_page_shows_it(self, app, auth_admin, db, route):
        with app.app_context():
            s = _Scenario(route)
            _leave_behind(s.broken)
            r = s.post(auth_admin, follow_redirects=True)
            page = r.get_data(as_text=True)
            # a form is shown again, the other requests send the browser back
            # to the page it came from: a page either way, as for every refusal
            assert r.status_code == 200
            assert f"{s.outcome}: the private key of CA {s.broken_id} could not be decrypted" in page
            assert "flask keys check-passphrase --all" in page
            assert "An unexpected error occurred" not in page

    @pytest.mark.parametrize("route", ROUTES)
    def test_it_works_again_once_the_key_is_back(self, app, auth_admin, db, route):
        """The same request, twice: nothing of the failed attempt is in the way
        of the second one (the CSR's claim, the CA's name, the session)."""
        with app.app_context():
            s = _Scenario(route)
            _leave_behind(s.broken)
            assert s.post(auth_admin, headers=JSON).status_code == 500
            _repair(s.broken)
            r = s.post(auth_admin, headers=JSON)
            assert r.status_code == s.success, r.get_data(as_text=True)

    @pytest.mark.parametrize("route", ROUTES)
    def test_anything_else_is_still_the_unexpected_error_with_its_traceback(self, app, auth_admin, db, caplog,
                                                                           monkeypatch, route):
        with app.app_context():
            s = _Scenario(route)
            module, name = s.patch
            monkeypatch.setattr(module, name, lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("token unreachable")))
            caplog.set_level(logging.WARNING)
            r = s.post(auth_admin, headers=JSON)
            assert r.status_code == 500
            assert r.get_json() == {"error": s.generic}
            (message, traceback), = _logged(caplog, s.logger)
            assert traceback and "token unreachable" not in r.get_data(as_text=True)
            assert "could not be decrypted" not in message

    def test_pycas_own_exception_is_not_taken_for_the_known_state(self, app, auth_admin, db, caplog, monkeypatch):
        """A bare InvalidToken from somewhere else says nothing about a CA key:
        it stays the unexpected error, with its traceback."""
        with app.app_context():
            s = _Scenario("issue")
            monkeypatch.setattr(cert_service, "create_certificate",
                                lambda *_a, **_k: (_ for _ in ()).throw(InvalidToken()))
            caplog.set_level(logging.WARNING)
            r = s.post(auth_admin, headers=JSON)
            assert r.get_json() == {"error": s.generic}
            assert _logged(caplog, s.logger) == [("Error creating certificate", True)]

    def test_the_csr_is_pending_again_and_signed_by_nobody(self, app, auth_admin, db):
        with app.app_context():
            s = _Scenario("sign")
            _leave_behind(s.broken)
            assert s.post(auth_admin, headers=JSON).status_code == 500
            _db.session.expire_all()
            csr = _db.session.get(CertificateSigningRequest, s.csr_id)
            assert (csr.status, csr.signed_by, csr.ca_id) == ("pending", None, None)
            assert Certificate.query.count() == 0

    def test_a_new_intermediate_names_the_parent_whose_key_it_is(self, app, auth_admin, db):
        with app.app_context():
            s = _Scenario("intermediate")
            _leave_behind(s.broken)
            r = s.post(auth_admin, headers=JSON)
            assert r.get_json()["error"].startswith(f"The CA was not created: the private key of CA {s.broken_id} ")
            assert CertificateAuthority.query.filter_by(name="New Issuing CA").count() == 0

    def test_a_root_is_created_whatever_the_other_keys_are(self, app, auth_admin, db):
        """A new CA's own key is stored under the running passphrase a moment
        before it signs, so only a parent can be in this state."""
        with app.app_context():
            other = _ca("Somebody Else")
            _leave_behind(other)
            r = auth_admin.post("/ca/create", headers=JSON, data={
                "name": "Fresh Root", "cn": "Fresh Root", "ca_type": "root", "key_type": "EC", "key_size": "256",
                "validity_days": "365"})
            assert r.status_code == 201, r.get_data(as_text=True)

    def test_the_old_certificate_of_a_renewal_is_not_revoked(self, app, auth_admin, db):
        with app.app_context():
            s = _Scenario("renew")
            _leave_behind(s.broken)
            assert s.post(auth_admin, headers=JSON).status_code == 500
            _db.session.expire_all()
            old, = Certificate.query.all()
            assert old.is_revoked is False and old.renewals == []


class TestTheApiReferenceSaysSo:
    SIGNING = {
        ("/certificates/create", "post"), ("/csr/{csr_id}/sign", "post"), ("/certificates/{cert_id}/renew", "post"),
        ("/ca/create", "post"), ("/ca/{ca_id}/ocsp-responder/rotate", "post"), ("/ca/{ca_id}/reissue", "post"),
        ("/ca/{ca_id}/cross-sign", "post"), ("/ca/{ca_id}/crl", "post"),
    }

    def test_the_operations_that_sign_describe_this_answer(self, auth_admin):
        spec = auth_admin.get("/api/openapi.json").get_json()
        described = {(path, method) for path, item in spec["paths"].items() for method, operation in item.items()
                     if operation["responses"].get("500") == {"$ref": "#/components/responses/SigningFailure"}}
        assert described == self.SIGNING
        response = spec["components"]["responses"]["SigningFailure"]
        assert "cannot be decrypted with the running master passphrase" in " ".join(response["description"].split())
        assert response["content"]["application/json"]["schema"] == {"$ref": "#/components/schemas/Error"}
        # the other 500s are what they were: nothing in the answer
        assert spec["components"]["responses"]["ServerError"]["description"] == (
            "Unexpected failure; the detail is in the server log only.")


class TestReissueOfAnIntermediate:
    def test_it_names_the_parent_when_the_parent_cannot_sign(self, app, auth_admin, db, caplog):
        with app.app_context():
            root = _ca("Reissue Parent")
            inter = _intermediate("Reissue Child", root)
            serial = inter.serial_number
            _leave_behind(root)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{inter.id}/reissue", headers=JSON)
            assert r.status_code == 500
            assert r.get_json() == {"error": f"The CA certificate was not re-issued: {_reason(root.id)}."}
            assert _logged(caplog) == [(f"Certificate of CA {inter.id} not re-issued: {_reason(root.id)}", False)]
            _db.session.expire_all()
            assert _db.session.get(CertificateAuthority, inter.id).serial_number == serial
            assert CaCertificate.query.count() == 0

    def test_its_own_key_signs_only_the_crl_and_the_warning_says_why(self, app, auth_admin, db, caplog):
        """The parent signs the new certificate, so the re-issue goes through;
        the CA's own key is needed for the CRL that follows."""
        with app.app_context():
            root = _ca("Reissue Good Parent")
            inter = _intermediate("Reissue Broken Child", root)
            serial, number = inter.serial_number, inter.crl_number
            _leave_behind(inter)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{inter.id}/reissue", headers=JSON)
            assert r.status_code == 201, r.get_data(as_text=True)
            body = r.get_json()
            # until 3.11.1: "… could not be regenerated; run Generate CRL."
            assert body["warning"] == ("The CA certificate was re-issued but the CRL could not be regenerated: "
                                       f"{_reason(inter.id)}. Run Generate CRL.")
            assert body["serial_number"] != serial
            assert _logged(caplog) == [(f"CRL refresh after re-issue failed: {_reason(inter.id)}", False)]
            _db.session.expire_all()
            assert _db.session.get(CertificateAuthority, inter.id).crl_number == number
            assert AuditLog.query.filter_by(action="reissue_ca_certificate").count() == 1

    def test_the_page_shows_the_warning(self, app, auth_admin, db):
        with app.app_context():
            root = _ca("Reissue Page Parent")
            inter = _intermediate("Reissue Page Child", root)
            _leave_behind(inter)
            r = auth_admin.post(f"/ca/{inter.id}/reissue", follow_redirects=True)
            page = r.get_data(as_text=True)
            assert "re-issued (new serial" in page
            assert f"the CRL could not be regenerated: the private key of CA {inter.id} could not be decrypted" in page

    def test_another_failure_of_that_crl_is_named_and_keeps_its_traceback(self, app, auth_admin, db, caplog,
                                                                          monkeypatch):
        class NoSuchKey(Exception):
            """python-pkcs11 raises its errors without a text."""

        with app.app_context():
            root = _ca("Reissue Token Parent")
            inter = _intermediate("Reissue Token Child", root)
            monkeypatch.setattr(crl_service, "refresh_crl", lambda *_a, **_k: (_ for _ in ()).throw(NoSuchKey()))
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{inter.id}/reissue", headers=JSON)
            assert r.status_code == 201
            assert r.get_json()["warning"] == ("The CA certificate was re-issued but the CRL could not be "
                                               "regenerated: NoSuchKey. Run Generate CRL.")
            assert _logged(caplog) == [("CRL refresh after re-issue failed: NoSuchKey", True)]


# ---------------------------------------------------------------------------
# the public endpoints: one line a request, not a traceback
# ---------------------------------------------------------------------------

def _x(model):
    return x509.load_pem_x509_certificate(model.certificate_pem.encode())


def _ocsp_request(ca, cert):
    return ocsp.OCSPRequestBuilder().add_certificate(_x(cert), _x(ca), hashes.SHA256()).build().public_bytes(
        serialization.Encoding.DER)


def _ask(client, ca, cert):
    return client.post(f"/public/ocsp/{ca.id}", data=_ocsp_request(ca, cert),
                       headers={"Content-Type": "application/ocsp-request"})


def _make_expired_crl(ca):
    """Replace the CA's cached CRL with one whose nextUpdate has passed."""
    key = crypto_utils.decrypt_private_key(ca.private_key_enc, PASSPHRASE)
    now = datetime.now(timezone.utc)
    crl = (x509.CertificateRevocationListBuilder()
           .issuer_name(_x(ca).subject)
           .last_update(now - timedelta(days=9))
           .next_update(now - timedelta(days=2))
           .add_extension(x509.CRLNumber(ca.crl_number), critical=False)
           .sign(key, hashes.SHA256()))
    ca.crl_pem = crl.public_bytes(serialization.Encoding.PEM).decode()
    _db.session.commit()


def _leave_responder_behind(ca):
    ca.ocsp_responder_key_enc = crypto_utils.rewrap(bytes(ca.ocsp_responder_key_enc), PASSPHRASE, EARLIER)
    _db.session.commit()
    with ocsp_service._responder_key_lock:
        ocsp_service._responder_key_cache.clear()


class TestOcspLogsOneLine:
    def test_the_ca_key_signs_and_does_not_open(self, app, client, db, caplog):
        with app.app_context():
            ca = _ca("Ocsp Broken")
            leaf = _leaf(ca)
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            for _ in range(3):
                r = _ask(client, ca, leaf)
                # the answer is what it was: nothing about the CA for an anonymous client
                assert r.status_code == 500 and r.get_data(as_text=True) == "Internal server error"
            # until 3.11.1: "OCSP responder error" and a traceback, three times
            assert _logged(caplog) == [(f"OCSP responder error for CA {ca.id}: {_reason(ca.id)}", False)] * 3

    def test_the_get_form_too(self, app, client, db, caplog):
        import base64
        from urllib.parse import quote
        with app.app_context():
            ca = _ca("Ocsp Broken Get")
            leaf = _leaf(ca)
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            encoded = quote(base64.b64encode(_ocsp_request(ca, leaf)).decode(), safe="")
            r = client.get(f"/public/ocsp/{ca.id}/{encoded}")
            assert r.status_code == 500
            assert _logged(caplog) == [(f"OCSP responder error for CA {ca.id}: {_reason(ca.id)}", False)]

    def test_a_responder_that_is_due_cannot_be_issued_either(self, delegated, client, db, caplog):
        with delegated.app_context():
            ca = _ca("Ocsp Broken Delegated")
            leaf = _leaf(ca)
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = _ask(client, ca, leaf)
            assert r.status_code == 500
            # two lines for the two things that were tried, and no traceback
            # (until 3.11.1: two tracebacks a request)
            assert _logged(caplog) == [
                (f"Delegated OCSP responder unavailable for CA {ca.id}; answering with the CA key: {_reason(ca.id)}",
                 False),
                (f"OCSP responder error for CA {ca.id}: {_reason(ca.id)}", False),
            ]
            assert [rec.name for rec in caplog.records if rec.levelno >= logging.WARNING] == [OCSP_LOG, "app"]
            _db.session.expire_all()
            assert _db.session.get(CertificateAuthority, ca.id).ocsp_responder_cert_pem is None

    def test_a_responder_that_still_lasts_answers_for_such_a_ca(self, delegated, client, db, caplog):
        """The CA key is not needed while the responder is fresh: OCSP keeps
        working for such a CA, and nothing is logged."""
        with delegated.app_context():
            ca = _ca("Ocsp Responder Lasts")
            leaf = _leaf(ca)
            assert ocsp_service.ensure_responder(ca, PASSPHRASE) is True
            _db.session.commit()
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = _ask(client, ca, leaf)
            assert r.status_code == 200
            response = ocsp.load_der_ocsp_response(r.data)
            assert response.certificate_status == ocsp.OCSPCertStatus.GOOD and len(response.certificates) == 1
            assert _logged(caplog) == []

    def test_a_responder_key_that_does_not_open_is_one_line_and_the_ca_key_answers(self, delegated, client, db,
                                                                                   caplog):
        with delegated.app_context():
            ca = _ca("Ocsp Responder Key")
            leaf = _leaf(ca)
            ocsp_service.ensure_responder(ca, PASSPHRASE)
            _db.session.commit()
            responder = ca.ocsp_responder_cert_pem
            _leave_responder_behind(ca)
            caplog.set_level(logging.WARNING)
            for _ in range(2):
                r = _ask(client, ca, leaf)
                assert r.status_code == 200
                response = ocsp.load_der_ocsp_response(r.data)
                # signed by the CA itself: no responder certificate comes with it
                assert response.certificate_status == ocsp.OCSPCertStatus.GOOD and response.certificates == []
            # until 3.11.1 a traceback that ended with pyca's InvalidToken, which says nothing
            line = (f"Delegated OCSP responder unavailable for CA {ca.id}; answering with the CA key: "
                    f"{_responder_reason(ca.id)}")
            assert _logged(caplog) == [(line, False)] * 2
            # the responder is not replaced by itself (it is not due) …
            _db.session.expire_all()
            assert _db.session.get(CertificateAuthority, ca.id).ocsp_responder_cert_pem == responder
            ca_id = ca.id
        # … the command the line names does that
        result = delegated.test_cli_runner().invoke(args=["ocsp", "rotate-responders", "--ca-id", str(ca_id), "--force"])
        assert result.exit_code == 0, result.output
        with delegated.app_context():
            ca = _db.session.get(CertificateAuthority, ca_id)
            leaf = Certificate.query.one()
            assert ca.ocsp_responder_cert_pem != responder
            caplog.clear()
            r = _ask(client, ca, leaf)
            assert r.status_code == 200 and len(ocsp.load_der_ocsp_response(r.data).certificates) == 1
            assert _logged(caplog) == []

    def test_the_responder_key_has_no_text_of_its_own_anywhere_else(self, delegated, db):
        """The loader of the responder key is the one place that reads it."""
        with delegated.app_context():
            ca = _ca("Ocsp Responder Loader")
            ocsp_service.ensure_responder(ca, PASSPHRASE)
            _db.session.commit()
            _leave_responder_behind(ca)
            with pytest.raises(crypto_utils.ResponderKeyNotDecrypted) as caught:
                ocsp_service._responder_key(ca, PASSPHRASE)
            exc = caught.value
            assert str(exc) == _responder_reason(ca.id) and exc.ca_id == ca.id
            assert exc.__cause__ is None and exc.__suppress_context__ is True

    def test_anything_else_keeps_its_traceback(self, delegated, client, db, caplog, monkeypatch):
        with delegated.app_context():
            ca = _ca("Ocsp Token Gone")
            leaf = _leaf(ca)
            monkeypatch.setattr(ocsp_service, "ensure_responder",
                                lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("token unreachable")))
            caplog.set_level(logging.WARNING)
            r = _ask(client, ca, leaf)
            # the CA key answers, as before
            assert r.status_code == 200
            assert _logged(caplog) == [
                (f"Delegated OCSP responder unavailable for CA {ca.id}; answering with the CA key: "
                 "RuntimeError: token unreachable", True)]
            caplog.clear()
            ocsp_service._response_cache.clear()
            monkeypatch.setattr(ocsp_service, "build_ocsp_response",
                                lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("token unreachable")))
            r = _ask(client, ca, leaf)
            assert r.status_code == 500 and r.get_data(as_text=True) == "Internal server error"
            assert _logged(caplog) == [(f"OCSP responder error for CA {ca.id}: RuntimeError: token unreachable", True)]

    def test_a_malformed_request_is_still_answered_as_one(self, app, client, db, caplog):
        with app.app_context():
            ca = _ca("Ocsp Malformed")
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = client.post(f"/public/ocsp/{ca.id}", data=b"not an ocsp request")
            assert r.status_code == 200
            assert ocsp.load_der_ocsp_response(r.data).response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST
            assert _logged(caplog) == []


class TestCrlDownloadLogsOneLine:
    @pytest.mark.parametrize("extension", ("crl", "pem"))
    def test_an_expired_crl_of_such_a_ca_is_served_stale(self, app, client, db, caplog, extension):
        with app.app_context():
            ca = _ca(f"Lazy Broken {extension}")
            _make_expired_crl(ca)
            number = ca.crl_number
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            for _ in range(2):
                r = client.get(f"/public/crl/{ca.id}.{extension}")
                assert r.status_code == 200
                served = x509.load_der_x509_crl(r.data) if extension == "crl" else x509.load_pem_x509_crl(r.data)
                assert served.next_update_utc < datetime.now(timezone.utc)
            # until 3.11.1 a traceback for every download
            line = f"Lazy CRL refresh failed for CA {ca.id}; serving the stale CRL: {_reason(ca.id)}"
            assert _logged(caplog) == [(line, False)] * 2
            assert [rec.name for rec in caplog.records if rec.levelno >= logging.WARNING] == ["app", "app"]
            _db.session.expire_all()
            assert _db.session.get(CertificateAuthority, ca.id).crl_number == number
            assert AuditLog.query.filter_by(action="crl_refreshed").count() == 0

    def test_a_crl_that_is_still_valid_needs_no_key(self, app, client, db, caplog):
        with app.app_context():
            ca = _ca("Lazy Still Valid")
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            assert client.get(f"/public/crl/{ca.id}.crl").status_code == 200
            assert _logged(caplog) == []

    def test_it_is_regenerated_on_the_next_download_once_the_key_is_back(self, app, client, db):
        with app.app_context():
            ca = _ca("Lazy Repaired")
            _make_expired_crl(ca)
            _leave_behind(ca)
            assert client.get(f"/public/crl/{ca.id}.crl").status_code == 200
            _repair(ca)
            r = client.get(f"/public/crl/{ca.id}.crl")
            assert x509.load_der_x509_crl(r.data).next_update_utc > datetime.now(timezone.utc)

    def test_anything_else_keeps_its_traceback(self, app, client, db, caplog, monkeypatch):
        with app.app_context():
            ca = _ca("Lazy Token Gone")
            _make_expired_crl(ca)
            monkeypatch.setattr(crl_service, "generate_crl",
                                lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("no token")))
            caplog.set_level(logging.WARNING)
            assert client.get(f"/public/crl/{ca.id}.crl").status_code == 200
            assert _logged(caplog) == [
                (f"Lazy CRL refresh failed for CA {ca.id}; serving the stale CRL: RuntimeError: no token", True)]


# ---------------------------------------------------------------------------
# flask ocsp rotate-responders
# ---------------------------------------------------------------------------

class TestRotateRespondersReportsAFailure:
    def _two(self, app):
        with app.app_context():
            broken, good = _ca("Rotate Broken"), _ca("Rotate Good")
            _leave_behind(broken)
            return broken.id, good.id

    def test_it_audits_the_failure_goes_on_and_ends_with_exit_code_1(self, app, db):
        broken, good = self._two(app)
        result = app.test_cli_runner().invoke(args=["ocsp", "rotate-responders", "--force"])
        assert f"CA {broken} (Rotate Broken): FAILED — {_reason(broken)}" in result.output
        # the CA after the failing one still gets its responder
        assert f"CA {good} (Rotate Good): new responder, valid until " in result.output
        assert "Rotated 1 responder(s)." in result.output
        assert "Error: 1 responder(s) could not be issued; they are listed above as FAILED." in result.output
        assert "Traceback" not in result.output
        # until 3.11.1: 0, so a cron job could not tell
        assert result.exit_code == 1
        with app.app_context():
            row, = AuditLog.query.filter_by(action="ocsp_responder_failed").all()
            assert (row.username, row.user_id, row.target_type, row.target_id) == ("cli", None, "ca", broken)
            assert json.loads(row.details) == {"trigger": "cli", "force": True, "error": _reason(broken)}
            rotated, = AuditLog.query.filter_by(action="ocsp_responder_rotated").all()
            assert (rotated.username, rotated.target_id) == ("cli", good)
            cas = {ca.id: ca for ca in CertificateAuthority.query.all()}
            assert cas[broken].ocsp_responder_cert_pem is None and cas[good].ocsp_responder_cert_pem

    def test_one_ca_by_its_id(self, app, db):
        broken, _good = self._two(app)
        result = app.test_cli_runner().invoke(args=["ocsp", "rotate-responders", "--ca-id", str(broken)])
        assert result.exit_code == 1
        assert f"CA {broken} (Rotate Broken): FAILED — {_reason(broken)}" in result.output
        assert "Rotated 0 responder(s)." in result.output
        # The command ran in the application context the `db` fixture keeps
        # open, so a row it had only added to that session would still be found
        # below. The end of the real process discards what was not committed:
        # so does this.
        _db.session.rollback()
        with app.app_context():
            row, = AuditLog.query.filter_by(action="ocsp_responder_failed").all()
            assert json.loads(row.details) == {"trigger": "cli", "force": False, "error": _reason(broken)}
            assert AuditLog.query.filter_by(action="ocsp_responder_rotated").count() == 0

    def test_a_run_without_a_failure_ends_with_0_and_audits_none(self, app, db):
        with app.app_context():
            ids = [_ca("Rotate Fine A").id, _ca("Rotate Fine B").id]
        result = app.test_cli_runner().invoke(args=["ocsp", "rotate-responders"])
        assert result.exit_code == 0, result.output
        assert "Rotated 2 responder(s)." in result.output and "FAILED" not in result.output
        with app.app_context():
            assert AuditLog.query.filter_by(action="ocsp_responder_failed").count() == 0
            assert [r.target_id for r in AuditLog.query.filter_by(action="ocsp_responder_rotated")] == ids

    def test_a_responder_that_is_not_due_needs_no_key(self, app, db):
        """Nothing is asked of the CA key, so nothing fails: the command does
        not go looking for keys that do not open (`flask keys check-passphrase
        --all` does)."""
        with app.app_context():
            ca = _ca("Rotate Not Due")
            ocsp_service.ensure_responder(ca, PASSPHRASE)
            _db.session.commit()
            _leave_behind(ca)
            ca_id = ca.id
        result = app.test_cli_runner().invoke(args=["ocsp", "rotate-responders"])
        assert result.exit_code == 0, result.output
        assert f"CA {ca_id} (Rotate Not Due): responder still fresh" in result.output
        with app.app_context():
            assert AuditLog.query.filter_by(action="ocsp_responder_failed").count() == 0

    def test_a_failure_without_a_text_is_named_by_its_class(self, app, db, monkeypatch):
        class NoSuchKey(Exception):
            """python-pkcs11 raises its errors without a text."""

        with app.app_context():
            ca_id = _ca("Rotate Token Gone").id
        monkeypatch.setattr(ocsp_service, "ensure_responder", lambda *_a, **_k: (_ for _ in ()).throw(NoSuchKey()))
        result = app.test_cli_runner().invoke(args=["ocsp", "rotate-responders"])
        assert result.exit_code == 1
        assert f"CA {ca_id} (Rotate Token Gone): FAILED — NoSuchKey" in result.output
        with app.app_context():
            row, = AuditLog.query.filter_by(action="ocsp_responder_failed").all()
            assert json.loads(row.details)["error"] == "NoSuchKey"

    def test_the_command_and_the_scheduler_write_the_same_reason(self, delegated, db):
        with delegated.app_context():
            ca = _ca("Rotate Same Sentence")
            _leave_behind(ca)
            ca_id = ca.id
            assert scheduler_service.job_ocsp_responders(datetime.now(timezone.utc))["failed"] == [ca_id]
        result = delegated.test_cli_runner().invoke(args=["ocsp", "rotate-responders"])
        assert result.exit_code == 1
        with delegated.app_context():
            by_scheduler, by_cli = AuditLog.query.filter_by(action="ocsp_responder_failed").order_by(AuditLog.id).all()
            assert (by_scheduler.username, by_cli.username) == ("scheduler", "cli")
            assert json.loads(by_scheduler.details)["error"] == json.loads(by_cli.details)["error"] == _reason(ca_id)

    def test_the_failure_is_an_event_a_webhook_can_carry(self):
        from app.services import webhook_service
        labels = {action: label for group in webhook_service.EVENT_CATALOG.values() for action, label in group}
        # the command writes it too now, like the CRL one
        assert labels["ocsp_responder_failed"] == "OCSP responder rotation failed (scheduler or CLI)"
        assert labels["crl_refresh_failed"] == "CRL refresh failed (scheduler or CLI)"
