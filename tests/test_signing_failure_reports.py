"""3.11.1 — a CA that cannot sign: what is reported, where, and how often.

A CA key that does not open under the running MASTER_PASSPHRASE (what a
rotation by 3.9.1 or older left of a key stored while it ran) used to be
reported badly in three ways:

- pyca's InvalidToken has no text, so the scheduler's `crl_refresh_failed` and
  `ocsp_responder_failed` rows said `"error": ""`, the warning after a
  revocation read *the CRL refresh failed: .* and `flask ocsp rotate-responders`
  printed nothing after its dash;
- the scheduler wrote that audit row, and a traceback, at every tick for as
  long as the CA stayed broken;
- *Generate CRL* answered *An unexpected error occurred*.
"""
import json
import logging

import pytest
from cryptography.fernet import InvalidToken

from app.extensions import db as _db
from app.models.audit_log import AuditLog
from app.models.ca import CertificateAuthority
from app.services import (audit_service, ca_service, cert_service, crl_service, crypto_utils, ocsp_service,
                          scheduler_service, webhook_service)

PASSPHRASE = "test-passphrase"
EARLIER = "the-passphrase-of-an-earlier-day"
JSON = {"Accept": "application/json"}
SCHEDULER_LOG = "app.services.scheduler_service"


def _ca(name):
    return ca_service.create_root_ca(
        name=name, subject_attrs={"CN": name}, key_type="EC", key_size=256,
        validity_days=3650, passphrase=PASSPHRASE)


def _leaf(ca, cn="leaf.example.com"):
    return cert_service.create_certificate(
        ca=ca, subject_attrs={"CN": cn}, san_list=[cn], validity_days=365, passphrase=PASSPHRASE)


def _due(ca):
    """A CRL that the scheduler takes for due: it expires within CRL_REFRESH_BEFORE_DAYS."""
    crl_service.generate_crl(ca, PASSPHRASE, validity_days=1)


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


def _rows(action, ca_id=None):
    query = AuditLog.query.filter_by(action=action)
    if ca_id is not None:
        query = query.filter_by(target_id=ca_id)
    return query.order_by(AuditLog.id).all()


def _scheduler_records(caplog):
    return [r for r in caplog.records if r.name == SCHEDULER_LOG]


def _has_traceback(record):
    return bool(record.exc_info)


# ---------------------------------------------------------------------------
# the exception says why
# ---------------------------------------------------------------------------

class TestTheExceptionSaysWhy:
    def test_a_ca_key_that_does_not_decrypt_names_the_ca_and_the_command(self, app, db):
        with app.app_context():
            ca = _ca("Left Behind")
            _leave_behind(ca)
            with pytest.raises(crypto_utils.CaKeyNotDecrypted) as caught:
                crl_service.generate_crl(ca, PASSPHRASE)
            exc = caught.value
            assert str(exc) == _reason(ca.id) and exc.ca_id == ca.id
            # still what it was for whoever catches pyca's exception
            assert isinstance(exc, InvalidToken)
            # one traceback, not two: pyca's own says nothing
            assert exc.__cause__ is None and exc.__suppress_context__ is True

    def test_every_signature_of_the_software_backend_raises_it(self, app, db):
        """Certificates and responder certificates go through the same key
        loader, so their logged tracebacks end with the reason too."""
        with app.app_context():
            ca = _ca("Left Behind Issuer")
            _leave_behind(ca)
            with pytest.raises(crypto_utils.CaKeyNotDecrypted, match=f"private key of CA {ca.id} "):
                _leaf(ca)
            _db.session.rollback()
            with pytest.raises(crypto_utils.CaKeyNotDecrypted, match=f"private key of CA {ca.id} "):
                ocsp_service.ensure_responder(ca, PASSPHRASE, force=True)

    def test_a_key_that_decrypts_is_untouched(self, app, db):
        with app.app_context():
            ca = _ca("Fine")
            number = ca.crl_number
            crl_service.generate_crl(ca, PASSPHRASE)
            assert ca.crl_number == number + 1

    def test_failure_reason_is_one_line_and_never_empty(self):
        class NoSuchKey(Exception):
            """python-pkcs11 raises its errors without a text."""

        reason = crypto_utils.failure_reason
        assert reason(crypto_utils.CaKeyNotDecrypted(7)) == _reason(7)
        assert reason(crypto_utils.CaKeyNotDecrypted()).startswith("the private key of this CA could not be")
        assert reason(InvalidToken()) == "InvalidToken"
        assert reason(NoSuchKey()) == "NoSuchKey"
        assert reason(RuntimeError("token unreachable")) == "RuntimeError: token unreachable"
        assert reason(KeyError("label")) == "KeyError: 'label'"
        assert reason(ValueError("first line\n  [SQL: second line]\n")) == "ValueError: first line [SQL: second line]"


# ---------------------------------------------------------------------------
# the scheduler: the reason, once
# ---------------------------------------------------------------------------

class TestSchedulerReportsAFailureOnce:
    def test_crl_refresh_says_why_and_audits_it_once(self, app, db, caplog, monkeypatch):
        with app.app_context():
            broken, good = _ca("Sched Broken"), _ca("Sched Good")
            for ca in (broken, good):
                _due(ca)
            published = broken.crl_number
            _leave_behind(broken)
            notified = []
            monkeypatch.setattr(webhook_service, "notify", lambda action, **kw: notified.append(action))
            caplog.set_level(logging.WARNING, logger=SCHEDULER_LOG)

            job = scheduler_service.tick(force=True)["jobs"]["crl_refresh"]
            assert job["failed"] == [broken.id] and job["refreshed"] == [good.id]
            row, = _rows("crl_refresh_failed")
            assert (row.username, row.user_id, row.target_id, row.ip_address) == ("scheduler", None, broken.id, "local")
            # until 3.11.0: {"trigger": "scheduler", "error": ""}
            assert json.loads(row.details) == {"trigger": "scheduler", "error": _reason(broken.id)}
            first, = _scheduler_records(caplog)
            assert first.levelno == logging.ERROR
            assert first.getMessage() == f"Scheduled CRL refresh failed for CA {broken.id}: {_reason(broken.id)}"
            assert not _has_traceback(first)   # the exception says everything itself

            # It stays broken: tried again at every pass, one line each, nothing else.
            caplog.clear()
            for _ in range(3):
                job = scheduler_service.tick(force=True)["jobs"]["crl_refresh"]
                assert job["failed"] == [broken.id] and job["refreshed"] == []
            assert len(_rows("crl_refresh_failed")) == 1
            assert notified.count("crl_refresh_failed") == 1
            later = _scheduler_records(caplog)
            assert [r.levelno for r in later] == [logging.WARNING] * 3
            assert {r.getMessage() for r in later} == {
                f"Scheduled CRL refresh still fails for CA {broken.id}: {_reason(broken.id)}"}
            assert not any(_has_traceback(r) for r in later)
            db.session.expire_all()
            assert db.session.get(CertificateAuthority, broken.id).crl_number == published

    def test_it_recovers_by_itself_and_a_later_failure_is_a_new_one(self, app, db):
        with app.app_context():
            ca = _ca("Sched Repaired")
            _due(ca)
            _leave_behind(ca)
            for _ in range(2):
                assert scheduler_service.tick(force=True)["jobs"]["crl_refresh"]["failed"] == [ca.id]
            assert len(_rows("crl_refresh_failed")) == 1

            _repair(ca)
            job = scheduler_service.tick(force=True)["jobs"]["crl_refresh"]
            assert job["refreshed"] == [ca.id] and job["failed"] == []
            assert len(_rows("crl_refreshed", ca.id)) == 1
            assert app.extensions[scheduler_service.REPORTED]["crl_refresh"] == {}

            _due(ca)
            _leave_behind(ca)
            for _ in range(2):
                assert scheduler_service.tick(force=True)["jobs"]["crl_refresh"]["failed"] == [ca.id]
            assert len(_rows("crl_refresh_failed")) == 2

    def test_a_crl_regenerated_by_hand_ends_the_failure_for_the_scheduler(self, app, db):
        with app.app_context():
            ca = _ca("Sched By Hand")
            _due(ca)
            _leave_behind(ca)
            scheduler_service.tick(force=True)
            assert list(app.extensions[scheduler_service.REPORTED]["crl_refresh"]) == [ca.id]
            _repair(ca)
            crl_service.generate_crl(ca, PASSPHRASE)     # Generate CRL, or `flask crl refresh`
            job = scheduler_service.tick(force=True)["jobs"]["crl_refresh"]
            assert job == {"refreshed": [], "failed": [], "fresh": 1}
            assert app.extensions[scheduler_service.REPORTED]["crl_refresh"] == {}

    def test_repaired_by_another_process_and_broken_again_is_reported_again(self, app, db):
        """The scheduler of this process did not see the repair — the other
        worker held the lease, or somebody ran the command line. The CRL
        number that was published when it failed is what tells the two
        failures apart."""
        with app.app_context():
            ca = _ca("Sched Marker")
            _due(ca)
            _leave_behind(ca)
            scheduler_service.tick(force=True)
            remembered = dict(app.extensions[scheduler_service.REPORTED]["crl_refresh"])
            assert remembered == {ca.id: (ca.crl_number, _reason(ca.id))}

            _repair(ca)
            _due(ca)              # a CRL published without this scheduler
            _leave_behind(ca)
            assert app.extensions[scheduler_service.REPORTED]["crl_refresh"] == remembered
            scheduler_service.tick(force=True)
            assert len(_rows("crl_refresh_failed")) == 2
            scheduler_service.tick(force=True)
            assert len(_rows("crl_refresh_failed")) == 2

    def test_a_different_reason_is_reported_and_an_unexpected_one_with_its_traceback(self, app, db, caplog,
                                                                                    monkeypatch):
        with app.app_context():
            ca = _ca("Sched Token")
            _due(ca)
            reasons = iter(["token unreachable", "token unreachable", "the PIN is locked", "the PIN is locked"])
            monkeypatch.setattr(crl_service, "generate_crl",
                                lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError(next(reasons))))
            caplog.set_level(logging.WARNING, logger=SCHEDULER_LOG)
            for _ in range(4):
                assert scheduler_service.tick(force=True)["jobs"]["crl_refresh"]["failed"] == [ca.id]
            errors = [json.loads(r.details)["error"] for r in _rows("crl_refresh_failed")]
            assert errors == ["RuntimeError: token unreachable", "RuntimeError: the PIN is locked"]
            records = _scheduler_records(caplog)
            assert [r.levelno for r in records] == [logging.ERROR, logging.WARNING, logging.ERROR, logging.WARNING]
            # an exception nobody planned for: its traceback, the first time
            assert [_has_traceback(r) for r in records] == [True, False, True, False]

    def test_an_exception_without_a_text_is_named_by_its_class(self, app, db, monkeypatch):
        class NoSuchKey(Exception):
            pass

        with app.app_context():
            ca = _ca("Sched HSM")
            _due(ca)
            monkeypatch.setattr(crl_service, "generate_crl", lambda *_a, **_k: (_ for _ in ()).throw(NoSuchKey()))
            scheduler_service.tick(force=True)
            row, = _rows("crl_refresh_failed")
            assert json.loads(row.details)["error"] == "NoSuchKey"

    def test_a_restart_reports_a_ca_that_still_fails_once_more(self, app, db):
        """The memory is the process's: a new one knows nothing about the
        reports of the one before."""
        with app.app_context():
            ca = _ca("Sched Restart")
            _due(ca)
            _leave_behind(ca)
            for _ in range(2):
                scheduler_service.tick(force=True)
            assert len(_rows("crl_refresh_failed")) == 1
            app.extensions.pop(scheduler_service.REPORTED)   # what a new process starts with
            for _ in range(2):
                scheduler_service.tick(force=True)
            assert len(_rows("crl_refresh_failed")) == 2

    def test_nothing_is_remembered_when_the_audit_row_could_not_be_written(self, app, db, monkeypatch):
        with app.app_context():
            ca = _ca("Sched Audit Down")
            _due(ca)
            _leave_behind(ca)
            real, down = audit_service.log_action, [True]

            def log_action(action, **kwargs):
                if down[0] and action == "crl_refresh_failed":
                    raise RuntimeError("the audit log cannot be written")
                return real(action, **kwargs)

            monkeypatch.setattr(audit_service, "log_action", log_action)
            assert scheduler_service.tick(force=True)["jobs"]["crl_refresh"]["failed"] == [ca.id]
            assert _rows("crl_refresh_failed") == []
            assert app.extensions[scheduler_service.REPORTED]["crl_refresh"] == {}
            down[0] = False
            for _ in range(2):
                scheduler_service.tick(force=True)
            assert len(_rows("crl_refresh_failed")) == 1

    def test_a_ca_revoked_meanwhile_is_forgotten(self, app, db):
        with app.app_context():
            ca = _ca("Sched Revoked")
            _due(ca)
            _leave_behind(ca)
            scheduler_service.tick(force=True)
            assert list(app.extensions[scheduler_service.REPORTED]["crl_refresh"]) == [ca.id]
            ca.is_revoked = True
            _db.session.commit()
            job = scheduler_service.tick(force=True)["jobs"]["crl_refresh"]
            assert job["failed"] == [] and app.extensions[scheduler_service.REPORTED]["crl_refresh"] == {}

    def test_the_responder_job_follows_the_same_rule(self, app, db, caplog, monkeypatch):
        monkeypatch.setitem(app.config, "OCSP_DELEGATED_RESPONDER", True)
        with app.app_context():
            ca = _ca("Sched Responder")
            _leave_behind(ca)
            caplog.set_level(logging.WARNING, logger=SCHEDULER_LOG)
            now = scheduler_service._utcnow()
            for _ in range(3):
                job = scheduler_service.job_ocsp_responders(now)
                assert job["failed"] == [ca.id] and job["rotated"] == []
            row, = _rows("ocsp_responder_failed")
            assert row.username == "scheduler"
            assert json.loads(row.details) == {"trigger": "scheduler", "error": _reason(ca.id)}
            messages = [r.getMessage() for r in _scheduler_records(caplog)]
            assert messages == [f"OCSP responder rotation failed for CA {ca.id}: {_reason(ca.id)}"] + [
                f"OCSP responder rotation still fails for CA {ca.id}: {_reason(ca.id)}"] * 2
            assert not any(_has_traceback(r) for r in _scheduler_records(caplog))

            # It works again, and the CA is forgotten: losing its responder and
            # its key once more — the same state as at the first failure, no
            # responder and the same reason — is a new failure.
            _repair(ca)
            assert scheduler_service.job_ocsp_responders(now)["rotated"] == [ca.id]
            assert app.extensions[scheduler_service.REPORTED]["ocsp_responders"] == {}
            ca.ocsp_responder_cert_pem = ca.ocsp_responder_key_enc = None
            _db.session.commit()
            _leave_behind(ca)
            for _ in range(2):
                assert scheduler_service.job_ocsp_responders(now)["failed"] == [ca.id]
            assert len(_rows("ocsp_responder_failed")) == 2

    def test_the_command_line_and_the_scheduler_give_the_same_reason(self, app, db):
        with app.app_context():
            ca = _ca("Same Sentence")
            _due(ca)
            _leave_behind(ca)
            ca_id = ca.id
            scheduler_service.tick(force=True)
        result = app.test_cli_runner().invoke(args=["crl", "refresh", "--all"])
        assert result.exit_code == 1
        assert f"FAILED [{ca_id}] Same Sentence: {_reason(ca_id)}" in result.output
        with app.app_context():
            by_scheduler, by_cli = _rows("crl_refresh_failed", ca_id)
            assert (by_scheduler.username, by_cli.username) == ("scheduler", "cli")
            assert json.loads(by_scheduler.details)["error"] == json.loads(by_cli.details)["error"] == _reason(ca_id)


# ---------------------------------------------------------------------------
# Generate CRL says why
# ---------------------------------------------------------------------------

class TestGenerateCrlSaysWhy:
    def test_json(self, app, auth_admin, db, caplog):
        with app.app_context():
            ca = _ca("Generate Broken")
            number = ca.crl_number
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{ca.id}/crl", headers=JSON)
            # still a server error — the request is fine — but no longer
            # "An unexpected error occurred while generating the CRL."
            assert r.status_code == 500
            assert r.get_json() == {"error": f"The CRL was not generated: {_reason(ca.id)}."}
            logged = [rec for rec in caplog.records if rec.name == "app.routes.ca"]
            assert [rec.getMessage() for rec in logged] == [f"CRL for CA {ca.id} not generated: {_reason(ca.id)}"]
            assert not any(_has_traceback(rec) for rec in caplog.records)
            db.session.expire_all()
            assert db.session.get(CertificateAuthority, ca.id).crl_number == number
            assert _rows("generate_crl") == []

    def test_html(self, app, auth_admin, db):
        with app.app_context():
            ca = _ca("Generate Broken Page")
            _leave_behind(ca)
            r = auth_admin.post(f"/ca/{ca.id}/crl", follow_redirects=True)
            assert r.status_code == 200
            page = r.get_data(as_text=True)
            assert f"The CRL was not generated: the private key of CA {ca.id} could not be decrypted" in page
            assert "flask keys check-passphrase --all" in page
            assert "An unexpected error occurred" not in page

    def test_it_works_again_once_the_key_is_back(self, app, auth_admin, db):
        with app.app_context():
            ca = _ca("Generate Repaired")
            number = ca.crl_number
            _leave_behind(ca)
            assert auth_admin.post(f"/ca/{ca.id}/crl", headers=JSON).status_code == 500
            _repair(ca)
            r = auth_admin.post(f"/ca/{ca.id}/crl", headers=JSON)
            assert r.status_code == 200 and r.get_json()["crl_number"] == number + 1

    def test_anything_else_is_still_the_unexpected_error_with_its_traceback(self, app, auth_admin, db, caplog,
                                                                           monkeypatch):
        with app.app_context():
            ca = _ca("Generate Token Gone")
            monkeypatch.setattr(crl_service, "generate_crl",
                                lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("token unreachable")))
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{ca.id}/crl", headers=JSON)
            assert r.status_code == 500
            assert r.get_json() == {"error": "An unexpected error occurred while generating the CRL."}
            logged, = [rec for rec in caplog.records if rec.name == "app.routes.ca"]
            assert logged.getMessage() == "Error generating CRL" and _has_traceback(logged)


# ---------------------------------------------------------------------------
# the same empty reason, elsewhere
# ---------------------------------------------------------------------------

class TestTheOtherReports:
    def test_revoking_a_certificate_warns_with_the_reason(self, app, auth_admin, db, caplog):
        with app.app_context():
            ca = _ca("Warn Issuer")
            leaf = _leaf(ca)
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/certificates/{leaf.id}/revoke", data={"reason": "superseded"}, headers=JSON)
            assert r.status_code == 200
            # until 3.11.0: "Revoked, but the CRL refresh failed: . Regenerate the CRL from the CA page."
            assert r.get_json()["warning"] == (f"Revoked, but the CRL refresh failed: {_reason(ca.id)}. "
                                               "Regenerate the CRL from the CA page.")
            logged, = [rec for rec in caplog.records if rec.name == "app.routes.certificates"]
            assert logged.getMessage() == f"CRL refresh after revocation failed: {_reason(ca.id)}"
            assert not _has_traceback(logged)   # a known state: a line
            db.session.refresh(leaf)
            assert leaf.is_revoked is True
            assert len(_rows("revoke_certificate", leaf.id)) == 1

    def test_revoking_a_ca_warns_with_the_reason(self, app, auth_admin, db, caplog):
        with app.app_context():
            ca = _ca("Warn Root")
            _leave_behind(ca)
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{ca.id}/revoke", data={"reason": "cessation_of_operation"}, headers=JSON)
            assert r.status_code == 200
            assert r.get_json()["warning"] == (f"Revoked, but the CRL refresh failed: {_reason(ca.id)}. "
                                               "Regenerate the CRL from the CA page.")
            logged, = [rec for rec in caplog.records if rec.name == "app.routes.ca"]
            assert logged.getMessage() == f"CRL refresh after revocation failed: {_reason(ca.id)}"
            assert not _has_traceback(logged)
            db.session.refresh(ca)
            assert ca.is_revoked is True

    def test_a_failure_with_a_text_keeps_it_in_the_warning(self, app, auth_admin, db, caplog, monkeypatch):
        with app.app_context():
            ca = _ca("Warn Token")
            leaf = _leaf(ca)
            monkeypatch.setattr(crl_service, "generate_crl",
                                lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("HSM unreachable")))
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/certificates/{leaf.id}/revoke", data={"reason": "superseded"}, headers=JSON)
            assert r.get_json()["warning"] == ("Revoked, but the CRL refresh failed: RuntimeError: HSM unreachable. "
                                               "Regenerate the CRL from the CA page.")
            logged, = [rec for rec in caplog.records if rec.name == "app.routes.certificates"]
            assert logged.getMessage() == "CRL refresh after revocation failed: RuntimeError: HSM unreachable"
            assert _has_traceback(logged)       # nobody planned for this one: its traceback

    def test_revoking_a_ca_names_a_failure_that_has_no_text(self, app, auth_admin, db, caplog, monkeypatch):
        class NoSuchKey(Exception):
            pass

        with app.app_context():
            ca = _ca("Warn HSM Root")
            monkeypatch.setattr(crl_service, "generate_crl", lambda *_a, **_k: (_ for _ in ()).throw(NoSuchKey()))
            caplog.set_level(logging.WARNING)
            r = auth_admin.post(f"/ca/{ca.id}/revoke", data={"reason": "cessation_of_operation"}, headers=JSON)
            assert r.status_code == 200
            assert r.get_json()["warning"] == ("Revoked, but the CRL refresh failed: NoSuchKey. "
                                               "Regenerate the CRL from the CA page.")
            logged, = [rec for rec in caplog.records if rec.name == "app.routes.ca"]
            assert logged.getMessage() == "CRL refresh after revocation failed: NoSuchKey" and _has_traceback(logged)

    def test_rotate_responders_prints_the_reason(self, app, db, monkeypatch):
        with app.app_context():
            broken, good = _ca("Rotate Broken"), _ca("Rotate Good")
            _leave_behind(broken)
            ids = (broken.id, good.id)
        result = app.test_cli_runner().invoke(args=["ocsp", "rotate-responders", "--force"])
        # until 3.11.0 the line ended after the dash
        assert f"CA {ids[0]} (Rotate Broken): FAILED — {_reason(ids[0])}" in result.output
        assert f"CA {ids[1]} (Rotate Good): new responder, valid until " in result.output
        assert "Rotated 1 responder(s)." in result.output
        assert "Traceback" not in result.output
        # the command reports and goes on; since 3.11.2 it then ends with 1
        # (tests/test_signing_failure_answers.py has the audit row and the rest)
        assert result.exit_code == 1
