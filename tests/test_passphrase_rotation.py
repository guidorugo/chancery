"""F18: master-passphrase rotation — the encrypted-column registry, the
rotate/check services, and the `flask keys rotate-passphrase` /
`check-passphrase` commands."""
import re
import sqlite3

import pytest
from cryptography.fernet import InvalidToken
from sqlalchemy import LargeBinary

from app import create_app
from app.extensions import db as _db
from app.models import __all__ as ALL_MODELS
from app import models as models_pkg
from app.models.audit_log import AuditLog
from app.models.ca import CertificateAuthority
from app.models.certificate import Certificate
from app.models.ldap_settings import LdapSettings
from app.models.webhook_settings import WebhookSettings
from app.services import ca_service, cert_service, crypto_utils, csr_service, passphrase_service

OLD = "test-passphrase"          # TestConfig.MASTER_PASSPHRASE
NEW = "a-much-longer-new-passphrase-2026"


def _seed_everything():
    """One row of every registered ciphertext kind, plus rows that must be left alone."""
    root = ca_service.create_root_ca(name="Rot Root", subject_attrs={"CN": "Rot Root"}, key_type="RSA",
                                     key_size=2048, validity_days=3650, passphrase=OLD)
    leaf = cert_service.create_certificate(root, {"CN": "leaf.example"}, [], 30, OLD)   # escrowed key
    csr_model, _k, _ = csr_service.create_csr({"CN": "signed.example"}, [], "RSA", 2048, None)
    signed = cert_service.sign_csr(csr_model, root, 30, OLD)                            # no key stored
    from tests.test_ca_import import _self_signed_ca
    _key, cert = _self_signed_ca("Offline Root")
    cert_only = ca_service.import_ca("Offline Root", cert.public_bytes(
        __import__("cryptography").hazmat.primitives.serialization.Encoding.PEM).decode(), None, OLD)
    ldap = LdapSettings(id=1, bind_password_enc=crypto_utils.encrypt_secret("bind-pw", OLD))
    hook = WebhookSettings(id=1, secret_enc=crypto_utils.encrypt_secret("hook-secret", OLD))
    _db.session.add_all([ldap, hook])
    from app.services import ocsp_service
    ocsp_service.ensure_responder(root, OLD)   # F7: the delegated responder key is a registered column too
    from app.models.user import User
    totp_user = User(username="rot-totp", role="admin", totp_enabled=True,
                     totp_secret_enc=crypto_utils.encrypt_secret("JBSWY3DPEHPK3PXP", OLD))   # F13
    totp_user.set_password("rot-totp-password")
    _db.session.add(totp_user)
    from app.services.acme import service as acme_service
    acme_service.create_eab_key(root, name="rot")   # F14: the EAB MAC key is a registered column too
    _db.session.commit()
    return root, leaf, signed, cert_only, ldap, hook


def _snapshot():
    return {
        "ca": {c.id: c.private_key_enc for c in CertificateAuthority.query.all()},
        "cert": {c.id: c.private_key_enc for c in Certificate.query.all()},
        "ldap": {r.id: r.bind_password_enc for r in LdapSettings.query.all()},
        "hook": {r.id: r.secret_enc for r in WebhookSettings.query.all()},
        "totp": {u.id: u.totp_secret_enc for u in __import__("app.models.user", fromlist=["User"]).User.query.all()},
    }


class TestRegistry:
    def test_every_enc_column_is_registered(self, app):
        """Adding a `*_enc` LargeBinary column without registering it must fail here."""
        registered = {(m.__tablename__, col) for m, _a, col, _k in passphrase_service.registered()}
        found = set()
        for name in ALL_MODELS:
            model = getattr(models_pkg, name)
            for column in model.__table__.columns:
                if column.name.endswith("_enc") and isinstance(column.type, LargeBinary):
                    found.add((model.__tablename__, column.name))
        assert found == registered
        assert len(found) >= 4


class TestRewrapHelpers:
    def test_rewrap_keeps_payload_and_changes_salt(self):
        blob = crypto_utils.encrypt_secret("hello", OLD)
        new_blob = crypto_utils.rewrap(blob, OLD, NEW)
        assert new_blob[:16] != blob[:16]
        assert crypto_utils.decrypt_secret(new_blob, NEW) == "hello"
        assert not crypto_utils.can_decrypt(new_blob, OLD)
        with pytest.raises(InvalidToken):
            crypto_utils.rewrap(blob, "wrong", NEW)


class TestRotateService:
    def test_round_trip_every_column_and_untouched_sentinels(self, app, db):
        with app.app_context():
            root, leaf, signed, cert_only, ldap, hook = _seed_everything()
            before = _snapshot()
            stats = passphrase_service.rotate(OLD, NEW)
            db.session.commit()
            assert stats == {"certificate_authorities.private_key_enc": 1,
                             "certificate_authorities.ocsp_responder_key_enc": 1,
                             "certificates.private_key_enc": 1,
                             "ldap_settings.bind_password_enc": 1,
                             "users.totp_secret_enc": 1,
                             "acme_eab_keys.hmac_key_enc": 1,
                             "webhook_settings.secret_enc": 1}
            after = _snapshot()
            # rotated blobs changed and open with NEW only
            assert after["ca"][root.id] != before["ca"][root.id]
            assert crypto_utils.decrypt_private_key(after["ca"][root.id], NEW)
            assert not crypto_utils.can_decrypt(after["ca"][root.id], OLD)
            assert crypto_utils.decrypt_private_key(after["cert"][leaf.id], NEW)
            assert crypto_utils.decrypt_secret(after["ldap"][ldap.id], NEW) == "bind-pw"
            assert crypto_utils.decrypt_secret(after["hook"][hook.id], NEW) == "hook-secret"
            assert crypto_utils.decrypt_private_key(db.session.get(CertificateAuthority, root.id).ocsp_responder_key_enc, NEW)
            totp_blobs = [b for b in after["totp"].values() if b]
            assert len(totp_blobs) == 1 and crypto_utils.decrypt_secret(totp_blobs[0], NEW) == "JBSWY3DPEHPK3PXP"
            # sentinels / NULLs untouched
            assert after["ca"][cert_only.id] == b""
            assert after["cert"][signed.id] is None
            # the CA still signs with the new passphrase
            cert = cert_service.create_certificate(root, {"CN": "post.example"}, [], 30, NEW)
            assert cert.id

    def test_wrong_current_passphrase_writes_nothing(self, app, db):
        with app.app_context():
            _seed_everything()
            before = _snapshot()
            with pytest.raises(passphrase_service.PassphraseError, match="does not decrypt"):
                passphrase_service.rotate("not-the-passphrase", NEW)
            db.session.rollback()
            assert _snapshot() == before

    def test_midway_failure_rolls_everything_back(self, app, db, monkeypatch):
        with app.app_context():
            _seed_everything()
            before = _snapshot()
            real = crypto_utils.rewrap
            calls = {"n": 0}

            def flaky(blob, old, new):
                calls["n"] += 1
                if calls["n"] == 3:
                    raise RuntimeError("disk on fire")
                return real(blob, old, new)

            monkeypatch.setattr(crypto_utils, "rewrap", flaky)
            with pytest.raises(RuntimeError, match="disk on fire"):
                passphrase_service.rotate(OLD, NEW)
            db.session.rollback()
            assert _snapshot() == before
            assert all(crypto_utils.can_decrypt(b, OLD) for b in before["ca"].values() if b)

    def test_check_reports_per_column(self, app, db):
        with app.app_context():
            _seed_everything()
            report = {f"{e['table']}.{e['column']}": e for e in passphrase_service.check(OLD)}
            assert report["certificate_authorities.private_key_enc"]["rows"] == 1  # cert-only excluded
            assert all(e["ok"] is True for e in report.values())
            bad = passphrase_service.check("wrong")
            assert all(e["ok"] is False for e in bad)
            empty = passphrase_service.check(OLD)
            assert empty  # no exception on an empty table set either

    @pytest.mark.parametrize("value,msg", [
        ("", "empty"), ("short", "at least 12"), ("dev-passphrase", "insecure"), (OLD, "identical"),
    ])
    def test_new_passphrase_validation(self, value, msg):
        with pytest.raises(passphrase_service.PassphraseError, match=msg):
            passphrase_service.validate_new_passphrase(value, OLD)


class TestCli:
    def test_check_passphrase_ok_and_fail(self, app, db):
        with app.app_context():
            _seed_everything()
            r = app.test_cli_runner().invoke(args=["keys", "check-passphrase"])
            assert r.exit_code == 0, r.output
            assert "OK: the running passphrase" in r.output
            app.config["MASTER_PASSPHRASE"] = "wrong-passphrase"
            try:
                r = app.test_cli_runner().invoke(args=["keys", "check-passphrase"])
                assert r.exit_code != 0
                assert "FAIL" in r.output
            finally:
                app.config["MASTER_PASSPHRASE"] = OLD

    def test_rotate_via_file_then_check_flags_the_unswapped_secret(self, app, db, tmp_path):
        with app.app_context():
            root, *_ = _seed_everything()
            path = tmp_path / "new.txt"
            path.write_text(NEW + "\n")
            r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", str(path), "--yes"])
            assert r.exit_code == 0, r.output
            assert "Rotated:" in r.output and "force-recreate" in r.output
            # the last step it prints is the check that opens every ciphertext, not one of each kind
            assert r.output.rstrip().endswith("flask keys check-passphrase --all")
            row = AuditLog.query.filter_by(action="rotate_passphrase").first()
            assert row is not None and row.username == "cli"
            db.session.expire_all()
            assert crypto_utils.decrypt_private_key(db.session.get(CertificateAuthority, root.id).private_key_enc, NEW)
            # the running config still holds OLD → check must now fail (the documented swap step)
            r = app.test_cli_runner().invoke(args=["keys", "check-passphrase"])
            assert r.exit_code != 0

    def test_rotate_via_stdin_and_dry_run(self, app, db):
        with app.app_context():
            _seed_everything()
            before = _snapshot()
            r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--dry-run"],
                                             input=NEW + "\n")
            assert r.exit_code == 0, r.output
            assert "nothing written" in r.output
            db.session.expire_all()
            assert _snapshot() == before
            assert AuditLog.query.filter_by(action="rotate_passphrase").count() == 0

    def test_rotate_refuses_bad_new_values(self, app, db):
        with app.app_context():
            _seed_everything()
            r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--yes"],
                                             input="short\n")
            assert r.exit_code != 0 and "at least 12" in r.output
            r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--yes"],
                                             input=OLD + "\n")
            assert r.exit_code != 0 and "identical" in r.output

    def test_rotate_refuses_when_current_passphrase_is_wrong(self, app, db):
        with app.app_context():
            _seed_everything()
            before = _snapshot()
            app.config["MASTER_PASSPHRASE"] = "wrong-passphrase"
            try:
                r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--yes"],
                                                 input=NEW + "\n")
                assert r.exit_code != 0 and "does not decrypt" in r.output
            finally:
                app.config["MASTER_PASSPHRASE"] = OLD
            db.session.expire_all()
            assert _snapshot() == before


# --------------------------------------------------------------------------
# 3.9.2: the rotation must not hold the database's write lock while it computes
# --------------------------------------------------------------------------

@pytest.fixture
def file_app(tmp_path):
    """An app on a database FILE. The lock under test exists between two
    connections; the suite's in-memory database is one shared connection."""
    from tests.conftest import TestConfig
    path = tmp_path / "rotation.db"

    class FileConfig(TestConfig):
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{path}"

    app = create_app(FileConfig)
    with app.app_context():
        app.db_path = str(path)
        yield app
        _db.session.remove()
        _db.engine.dispose()


def _seed_light():
    """Four ciphertexts in four registered columns, cheap to create."""
    from app.models.user import User
    root = ca_service.create_root_ca(name="Lock Root", subject_attrs={"CN": "Lock Root"}, key_type="EC",
                                     key_size=256, validity_days=3650, passphrase=OLD)
    ldap = LdapSettings(id=1, bind_password_enc=crypto_utils.encrypt_secret("bind-pw", OLD))
    hook = WebhookSettings(id=1, secret_enc=crypto_utils.encrypt_secret("hook-secret", OLD))
    user = User(username="lock-totp", role="admin", totp_enabled=True,
                totp_secret_enc=crypto_utils.encrypt_secret("JBSWY3DPEHPK3PXP", OLD))
    user.set_password("lock-totp-password")
    _db.session.add_all([ldap, hook, user])
    _db.session.commit()
    return root


class _OtherProcess:
    """What any other process is to the rotation: its own connection, which
    gives up at once when the database is locked instead of waiting."""

    def __init__(self, path):
        self.conn = sqlite3.connect(path, timeout=0.05)
        self.conn.execute("CREATE TABLE IF NOT EXISTS other_process (n INTEGER)")
        self.conn.commit()
        self.outcomes = []

    def write(self, sql="INSERT INTO other_process VALUES (1)", params=()):
        try:
            self.conn.execute(sql, params)
            self.conn.commit()
            self.outcomes.append("written")
        except sqlite3.OperationalError as exc:
            self.conn.rollback()
            self.outcomes.append(str(exc))
        return self.outcomes[-1]

    def close(self):
        self.conn.close()


@pytest.fixture
def other(file_app):
    process = _OtherProcess(file_app.db_path)
    yield process
    process.close()


def _during_the_plan(monkeypatch, action, at=None):
    """Run `action()` right before a ciphertext is re-wrapped: before every one,
    or only before the `at`-th (1-based)."""
    real = crypto_utils.rewrap
    calls = []

    def rewrap(blob, old, new):
        calls.append(1)
        if at is None or len(calls) == at:
            action()
        return real(blob, old, new)

    monkeypatch.setattr(crypto_utils, "rewrap", rewrap)
    return calls


class TestRotationKeepsTheDatabaseWritable:
    """Until 3.9.1 the first flush came with the query for the second registered
    column and the write lock stayed until the CLI committed: about a second
    for each stored key during which the scheduler logged "database is locked"
    and a request that had to write failed."""

    def test_other_writers_are_never_locked_out_while_keys_are_rewrapped(self, file_app, other, monkeypatch):
        _seed_light()
        calls = _during_the_plan(monkeypatch, other.write)
        stats = passphrase_service.rotate(OLD, NEW)
        assert len(calls) == 4 and sum(stats.values()) == 4
        assert other.outcomes == ["written"] * 4
        # the write itself is the caller's transaction — and only that part holds the lock
        assert "locked" in other.write()
        _db.session.commit()
        assert other.write() == "written"

    def test_a_dry_run_sends_nothing_that_could_take_the_lock(self, file_app, other, monkeypatch):
        _seed_light()
        before = _snapshot()
        calls = _during_the_plan(monkeypatch, other.write)
        stats = passphrase_service.rotate(OLD, NEW, dry_run=True)
        assert len(calls) == 4 and sum(stats.values()) == 4
        # not rolled back yet: a write of the dry run would still hold the lock here
        assert other.write() == "written"
        assert other.outcomes == ["written"] * 5
        _db.session.rollback()
        _db.session.expire_all()
        assert _snapshot() == before

    def test_the_cli_dry_run_leaves_the_database_writable_throughout(self, file_app, other, monkeypatch):
        _seed_light()
        before = _snapshot()
        _during_the_plan(monkeypatch, other.write)
        r = file_app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--dry-run"],
                                              input=NEW + "\n")
        assert r.exit_code == 0, r.output
        assert "nothing written" in r.output
        assert other.outcomes == ["written"] * 4
        _db.session.expire_all()
        assert _snapshot() == before


def _at_the_lock(monkeypatch, action=None):
    """Wrap the write step: run `action()` right before it — after the last
    look at the database, before the lock — and record how many ciphertexts
    were re-wrapped before and during it."""
    real_rewrap, real_apply = crypto_utils.rewrap, passphrase_service._apply
    seen = {"rewraps": 0}

    def rewrap(blob, old, new):
        seen["rewraps"] += 1
        return real_rewrap(blob, old, new)

    def apply(plan, current, new, stats):
        seen["before_the_lock"] = seen["rewraps"]
        if action is not None:
            action()
        late = real_apply(plan, current, new, stats)
        seen["under_the_lock"] = seen["rewraps"] - seen["before_the_lock"]
        return late

    monkeypatch.setattr(crypto_utils, "rewrap", rewrap)
    monkeypatch.setattr(passphrase_service, "_apply", apply)
    return seen


class TestRotationAndConcurrentChanges:
    """The price of not holding the lock: the running app may replace or store
    a ciphertext between the moment the plan read it and the write. Each of
    those must end up under the new passphrase with ITS content — never be
    overwritten with the re-wrap of what was there before, never be left
    under the old passphrase."""

    def test_what_changed_while_computing_is_caught_up_with_before_the_lock(self, file_app, other, monkeypatch):
        """Re-wrapping costs about a second for each ciphertext. Done inside the
        write transaction that is a second of `database is locked` each for
        everybody else, so it has to happen before the lock is taken."""
        _seed_light()
        seen = _at_the_lock(monkeypatch, other.write)       # wraps crypto_utils.rewrap first ...
        newer = crypto_utils.encrypt_secret("bind-pw-changed-meanwhile", OLD)
        _during_the_plan(monkeypatch, lambda: other.write(  # ... and this one wraps that
            "UPDATE ldap_settings SET bind_password_enc = ? WHERE id = 1", (newer,)), at=3)
        info = {}
        stats = passphrase_service.rotate(OLD, NEW, info=info)
        _db.session.commit()
        # the replacement and a write right before the lock both went through
        assert other.outcomes == ["written", "written"]
        # five re-wraps (four ciphertexts and the replaced one), every one of them before the lock
        assert seen == {"rewraps": 5, "before_the_lock": 5, "under_the_lock": 0}
        assert info == {"late": 1} and sum(stats.values()) == 4
        assert crypto_utils.decrypt_secret(_db.session.get(LdapSettings, 1).bind_password_enc, NEW) \
            == "bind-pw-changed-meanwhile"

    def test_a_secret_replaced_in_the_last_instant_is_rewrapped_under_the_lock(self, file_app, other, monkeypatch):
        """Between the last look and the lock there is always an instant; the
        compare-and-swap and the read under the lock are what cover it."""
        _seed_light()
        newer = crypto_utils.encrypt_secret("bind-pw-changed-at-the-last-instant", OLD)
        seen = _at_the_lock(monkeypatch, lambda: other.write(
            "UPDATE ldap_settings SET bind_password_enc = ? WHERE id = 1", (newer,)))
        info = {}
        stats = passphrase_service.rotate(OLD, NEW, info=info)
        _db.session.commit()
        assert other.outcomes == ["written"]
        assert seen == {"rewraps": 5, "before_the_lock": 4, "under_the_lock": 1}
        assert info == {"late": 1}
        assert stats["ldap_settings.bind_password_enc"] == 1 and sum(stats.values()) == 4
        assert crypto_utils.decrypt_secret(_db.session.get(LdapSettings, 1).bind_password_enc, NEW) \
            == "bind-pw-changed-at-the-last-instant"
        assert [e["ok"] for e in passphrase_service.check(NEW) if e["rows"]] == [True] * 4

    def test_a_secret_stored_in_the_last_instant_is_rewrapped_under_the_lock(self, file_app, other, monkeypatch):
        _seed_light()
        _db.session.delete(_db.session.get(WebhookSettings, 1))
        _db.session.commit()
        hook_secret = crypto_utils.encrypt_secret("hook-stored-at-the-last-instant", OLD)
        seen = _at_the_lock(monkeypatch, lambda: other.write(
            "INSERT INTO webhook_settings (id, enabled, url, secret_enc, events, timeout_seconds, updated_at) "
            "VALUES (1, 0, '', ?, '', 5, '2026-12-31 00:00:00')", (hook_secret,)))
        info = {}
        stats = passphrase_service.rotate(OLD, NEW, info=info)
        _db.session.commit()
        assert other.outcomes == ["written"]
        assert seen["under_the_lock"] == 1 and info == {"late": 1}
        assert stats["webhook_settings.secret_enc"] == 1
        assert crypto_utils.decrypt_secret(_db.session.get(WebhookSettings, 1).secret_enc, NEW) \
            == "hook-stored-at-the-last-instant"

    def test_an_app_that_never_stops_storing_cannot_keep_the_command_from_finishing(self, file_app, other, monkeypatch):
        """Catching up is bounded: after CATCH_UP_ROUNDS passes the write goes
        ahead and the lock settles what is left."""
        _seed_light()
        versions = []

        def replace_again():
            versions.append(crypto_utils.encrypt_secret(f"bind-pw-{len(versions)}", OLD))
            other.write("UPDATE ldap_settings SET bind_password_enc = ? WHERE id = 1", (versions[-1],))

        seen = _at_the_lock(monkeypatch)
        _during_the_plan(monkeypatch, replace_again)        # before EVERY re-wrap, whoever asks for it
        info = {}
        stats = passphrase_service.rotate(OLD, NEW, info=info)
        _db.session.commit()
        rounds = passphrase_service.CATCH_UP_ROUNDS
        # four in the first pass, one in each catch-up pass, and the last one under the lock
        assert seen == {"rewraps": 4 + rounds + 1, "before_the_lock": 4 + rounds, "under_the_lock": 1}
        assert info == {"late": rounds + 1} and sum(stats.values()) == 4
        # every replacement went through except the one attempted while the lock was held
        assert other.outcomes[:-1] == ["written"] * (4 + rounds) and "locked" in other.outcomes[-1]
        stored = _db.session.get(LdapSettings, 1).bind_password_enc
        assert crypto_utils.decrypt_secret(stored, NEW) == f"bind-pw-{len(versions) - 2}"
        assert [e["ok"] for e in passphrase_service.check(NEW) if e["rows"]] == [True] * 4

    def test_a_secret_replaced_meanwhile_keeps_its_new_content(self, file_app, other, monkeypatch):
        _seed_light()
        newer = crypto_utils.encrypt_secret("bind-pw-changed-meanwhile", OLD)
        # the LDAP password is the 2nd ciphertext of the plan; replace it while the 3rd is computed
        _during_the_plan(monkeypatch, lambda: other.write(
            "UPDATE ldap_settings SET bind_password_enc = ? WHERE id = 1", (newer,)), at=3)
        info = {}
        stats = passphrase_service.rotate(OLD, NEW, info=info)
        _db.session.commit()
        assert other.outcomes == ["written"]
        assert info == {"late": 1}
        assert stats["ldap_settings.bind_password_enc"] == 1 and sum(stats.values()) == 4
        blob = _db.session.get(LdapSettings, 1).bind_password_enc
        assert crypto_utils.decrypt_secret(blob, NEW) == "bind-pw-changed-meanwhile"
        assert [e["ok"] for e in passphrase_service.check(NEW) if e["rows"]] == [True] * 4

    def test_a_secret_stored_meanwhile_is_rewrapped_too(self, file_app, other, monkeypatch):
        from app.models.user import User
        _seed_light()
        _db.session.delete(_db.session.get(WebhookSettings, 1))
        late_user = User(username="enrols-during-rotation", role="admin")
        late_user.set_password("enrols-during-rotation")
        _db.session.add(late_user)
        _db.session.commit()
        user_id = late_user.id
        # no webhook secret and one TOTP secret when the plan reads them; both appear afterwards
        hook_secret = crypto_utils.encrypt_secret("hook-stored-meanwhile", OLD)
        totp_secret = crypto_utils.encrypt_secret("GEZDGNBVGY3TQOJQ", OLD)

        def app_stores_secrets():
            other.write("INSERT INTO webhook_settings (id, enabled, url, secret_enc, events, timeout_seconds, updated_at) "
                        "VALUES (1, 0, '', ?, '', 5, '2026-12-31 00:00:00')", (hook_secret,))
            other.write("UPDATE users SET totp_secret_enc = ? WHERE id = ?", (totp_secret, user_id))

        _during_the_plan(monkeypatch, app_stores_secrets, at=3)     # the last ciphertext of the plan
        info = {}
        stats = passphrase_service.rotate(OLD, NEW, info=info)
        _db.session.commit()
        assert other.outcomes == ["written", "written"]
        assert info == {"late": 2}
        assert stats["webhook_settings.secret_enc"] == 1 and stats["users.totp_secret_enc"] == 2
        assert crypto_utils.decrypt_secret(_db.session.get(WebhookSettings, 1).secret_enc, NEW) == "hook-stored-meanwhile"
        assert crypto_utils.decrypt_secret(_db.session.get(User, user_id).totp_secret_enc, NEW) == "GEZDGNBVGY3TQOJQ"
        # nothing anywhere is left under the old passphrase
        for model, column_attr, column, _kind in passphrase_service.registered():
            for _row_id, blob in passphrase_service._ciphertexts(model, column_attr):
                assert crypto_utils.can_decrypt(blob, NEW), (model.__tablename__, column)

    def test_a_row_that_disappeared_meanwhile_is_skipped(self, file_app, other, monkeypatch):
        _seed_light()
        _during_the_plan(monkeypatch, lambda: other.write("DELETE FROM ldap_settings"), at=3)
        info = {}
        stats = passphrase_service.rotate(OLD, NEW, info=info)
        _db.session.commit()
        assert info == {"late": 0}
        assert stats["ldap_settings.bind_password_enc"] == 0 and sum(stats.values()) == 3
        assert LdapSettings.query.count() == 0
        assert [e["ok"] for e in passphrase_service.check(NEW) if e["rows"]] == [True] * 3

    def test_a_late_ciphertext_that_does_not_open_aborts_and_changes_nothing(self, file_app, other, monkeypatch):
        root = _seed_light()
        foreign = crypto_utils.encrypt_secret("not-ours", "some-other-passphrase")
        _during_the_plan(monkeypatch, lambda: other.write(
            "UPDATE ldap_settings SET bind_password_enc = ? WHERE id = 1", (foreign,)), at=3)
        seen = _at_the_lock(monkeypatch)
        with pytest.raises(passphrase_service.PassphraseError, match="nothing was changed"):
            passphrase_service.rotate(OLD, NEW)
        assert "before_the_lock" not in seen        # found while catching up: the write never started
        # the lock is free and every other blob is as it was
        assert other.write() == "written"
        _db.session.expire_all()
        assert crypto_utils.decrypt_private_key(_db.session.get(CertificateAuthority, root.id).private_key_enc, OLD)
        assert crypto_utils.decrypt_secret(_db.session.get(WebhookSettings, 1).secret_enc, OLD) == "hook-secret"
        assert _db.session.get(LdapSettings, 1).bind_password_enc == foreign

    def test_the_cli_reports_and_audits_what_changed_meanwhile(self, file_app, other, monkeypatch):
        _seed_light()
        newer = crypto_utils.encrypt_secret("hook-changed-meanwhile", OLD)
        _during_the_plan(monkeypatch, lambda: other.write(
            "UPDATE webhook_settings SET secret_enc = ? WHERE id = 1", (newer,)), at=4)
        r = file_app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--yes"],
                                              input=NEW + "\n")
        assert r.exit_code == 0, r.output
        assert "Rotated:" in r.output
        assert "Note: 1 of them were stored or replaced by the running app" in r.output
        row = AuditLog.query.filter_by(action="rotate_passphrase").one()
        assert '"changed_meanwhile": 1' in row.details
        _db.session.expire_all()
        assert crypto_utils.decrypt_secret(_db.session.get(WebhookSettings, 1).secret_enc, NEW) == "hook-changed-meanwhile"
        # and the common case says nothing of the kind
        assert other.write() == "written"

    def test_an_undisturbed_run_reports_nothing_late(self, app, db):
        with app.app_context():
            _seed_everything()
            info = {}
            passphrase_service.rotate(OLD, NEW, info=info)
            db.session.commit()
            assert info == {"late": 0}
            r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--yes"],
                                             input="yet-another-new-passphrase\n")
            # the running config still holds OLD, so this second run is refused — and says so, not "Note:"
            assert r.exit_code != 0 and "Note:" not in r.output


# --------------------------------------------------------------------------
# 3.11.0: `check-passphrase --all` opens every ciphertext, not one of each kind
# --------------------------------------------------------------------------

EARLIER = "the-passphrase-before-a-rotation"
CA_KEYS = "certificate_authorities.private_key_enc"


def _leave_behind(model, column, row_id, under=EARLIER):
    """Put one row's ciphertext under another passphrase: what a rotation by
    3.9.1 or older left of a key that was stored while it ran."""
    row = _db.session.get(model, row_id)
    setattr(row, column, crypto_utils.rewrap(bytes(getattr(row, column)), OLD, under))
    _db.session.commit()


def _second_root(name="Rot Root 2"):
    return ca_service.create_root_ca(name=name, subject_attrs={"CN": name}, key_type="EC", key_size=256,
                                     validity_days=3650, passphrase=OLD)


def _by_name(report):
    return {f"{e['table']}.{e['column']}": e for e in report}


def _meanwhile(monkeypatch, ca):
    """The running application stores an escrowed key while the check opens its
    first ciphertext (a kind the check has not reached yet)."""
    real, state = crypto_utils.can_decrypt, {"stored": False}

    def storing(blob, passphrase):
        if not state["stored"]:
            state["stored"] = True
            cert_service.create_certificate(ca, {"CN": "meanwhile.example"}, [], 30, OLD)
            _db.session.commit()
        return real(blob, passphrase)

    monkeypatch.setattr(crypto_utils, "can_decrypt", storing)


class TestCheckAllService:
    def test_every_ciphertext_is_opened(self, app, db):
        with app.app_context():
            _seed_everything()
            seen = []
            report = passphrase_service.check_all(OLD, progress=seen.append)
            names = [f"{e['table']}.{e['column']}" for e in report]
            assert names == [f"{model.__tablename__}.{column}"
                             for model, _attr, column, _kind in passphrase_service.registered()]
            # one ciphertext of each registered kind; the certificate-only CA and the
            # CSR-signed certificate hold none
            assert [e["rows"] for e in report] == [1] * len(passphrase_service.ENCRYPTED_COLUMNS)
            assert all(e["ok"] is True and e["failed"] == [] for e in report)
            assert seen == report                      # reported column by column, in order

    def test_a_single_key_under_another_passphrase_is_found(self, app, db):
        """The quick check opens the oldest ciphertext of each kind and sees
        nothing wrong; only opening every one finds the key left behind."""
        with app.app_context():
            root, *_ = _seed_everything()
            second, third = _second_root(), _second_root("Rot Root 3")
            _leave_behind(CertificateAuthority, "private_key_enc", second.id)
            assert _by_name(passphrase_service.check(OLD))[CA_KEYS]["ok"] is True
            full = _by_name(passphrase_service.check_all(OLD))
            assert full[CA_KEYS] == {"table": "certificate_authorities", "column": "private_key_enc",
                                     "kind": "CA private key", "rows": 3, "ok": False, "failed": [second.id]}
            assert all(e["ok"] is True and e["failed"] == [] for name, e in full.items() if name != CA_KEYS)
            assert root.id != second.id != third.id

    def test_several_kinds_and_rows_are_listed_oldest_first(self, app, db):
        with app.app_context():
            _root, leaf, *_ = _seed_everything()
            second, third = _second_root(), _second_root("Rot Root 3")
            _leave_behind(CertificateAuthority, "private_key_enc", third.id)
            _leave_behind(CertificateAuthority, "private_key_enc", second.id)
            _leave_behind(Certificate, "private_key_enc", leaf.id)
            _leave_behind(WebhookSettings, "secret_enc", 1)
            full = _by_name(passphrase_service.check_all(OLD))
            assert full[CA_KEYS]["failed"] == [second.id, third.id]
            assert full["certificates.private_key_enc"]["failed"] == [leaf.id]
            assert full["webhook_settings.secret_enc"]["failed"] == [1]
            assert sum(len(e["failed"]) for e in full.values()) == 4

    def test_nothing_stored_and_keyless_rows(self, app, db):
        with app.app_context():
            report = passphrase_service.check_all(OLD)
            assert all(e["ok"] is None and e["rows"] == 0 and e["failed"] == [] for e in report)
            announced = []
            passphrase_service.check_all(OLD, announce=announced.append)
            assert announced == [0]
            from tests.test_ca_import import _self_signed_ca
            from cryptography.hazmat.primitives import serialization
            _key, cert = _self_signed_ca("Offline Root")
            ca_service.import_ca("Offline Root", cert.public_bytes(serialization.Encoding.PEM).decode(), None, OLD)
            # a certificate-only CA holds the empty sentinel, not a ciphertext
            assert _by_name(passphrase_service.check_all(OLD))[CA_KEYS]["rows"] == 0

    def test_the_rows_are_read_once_before_the_slow_part(self, app, db, monkeypatch):
        """What is announced, what is opened and what the report counts are one
        set of rows: the ones stored when the check began. A key the running
        application stores while the check computes is not half counted."""
        with app.app_context():
            root, *_ = _seed_everything()
            _meanwhile(monkeypatch, root)
            announced, seen = [], []
            report = passphrase_service.check_all(OLD, progress=seen.append, announce=announced.append)
            assert announced == [len(passphrase_service.ENCRYPTED_COLUMNS)]
            assert sum(e["rows"] for e in report) == announced[0]
            assert _by_name(report)["certificates.private_key_enc"]["rows"] == 1
            # ... and the key stored meanwhile is there for the next run
            assert Certificate.query.filter(Certificate.private_key_enc != b"").count() == 2
            assert sum(e["rows"] for e in passphrase_service.check_all(OLD)) == announced[0] + 1


class TestCheckAllCli:
    def test_everything_opens(self, app, db):
        with app.app_context():
            _seed_everything()
            r = app.test_cli_runner().invoke(args=["keys", "check-passphrase", "--all"])
            assert r.exit_code == 0, r.output
            total = len(passphrase_service.ENCRYPTED_COLUMNS)
            assert r.output.startswith(f"Opening {total} stored ciphertext(s), about a quarter of a second each ...\n")
            assert r.output.rstrip().endswith(f"OK: the running passphrase decrypts all {total} stored ciphertexts.")
            assert "FAIL" not in r.output and "not opened" not in r.output
            assert r.output.count(" ok ") == total

    def test_the_count_announced_is_the_count_in_the_verdict(self, app, db, monkeypatch):
        """Seen on a deployment whose scheduler stored a key during the run: the
        first line said 425 ciphertexts and the last one 426."""
        with app.app_context():
            root, *_ = _seed_everything()
            _meanwhile(monkeypatch, root)
            r = app.test_cli_runner().invoke(args=["keys", "check-passphrase", "--all"])
            assert r.exit_code == 0, r.output
            announced = int(re.search(r"^Opening (\d+) stored ciphertext", r.output, re.M).group(1))
            assert announced == len(passphrase_service.ENCRYPTED_COLUMNS)
            assert r.output.rstrip().endswith(f"OK: the running passphrase decrypts all {announced} stored ciphertexts.")

    def test_a_key_left_behind_fails_the_full_check_only(self, app, db):
        with app.app_context():
            _seed_everything()
            second = _second_root()
            _leave_behind(CertificateAuthority, "private_key_enc", second.id)
            runner = app.test_cli_runner()
            quick = runner.invoke(args=["keys", "check-passphrase"])
            assert quick.exit_code == 0, quick.output
            assert "OK: the running passphrase decrypts every stored ciphertext kind." in quick.output
            r = runner.invoke(args=["keys", "check-passphrase", "--all"])
            assert r.exit_code == 1
            line = next(l for l in r.output.splitlines() if l.startswith(CA_KEYS))
            assert "FAIL" in line and "2 row(s)" in line
            assert f"not opened: id {second.id}" in r.output
            total = len(passphrase_service.ENCRYPTED_COLUMNS) + 1
            assert f"does not open 1 of the {total} stored ciphertexts" in r.output
            assert "another passphrase" in r.output and "README" in r.output
            assert "does not decrypt the database" not in r.output
            assert AuditLog.query.filter(AuditLog.action.like("%passphrase%")).count() == 0

    def test_the_wrong_secret_is_still_called_the_wrong_secret(self, app, db):
        with app.app_context():
            _seed_everything()
            app.config["MASTER_PASSPHRASE"] = "wrong-passphrase"
            try:
                r = app.test_cli_runner().invoke(args=["keys", "check-passphrase", "--all"])
            finally:
                app.config["MASTER_PASSPHRASE"] = OLD
            assert r.exit_code == 1
            assert "does not decrypt the database" in r.output
            assert "another passphrase" not in r.output
            assert r.output.count("FAIL") == len(passphrase_service.ENCRYPTED_COLUMNS)

    def test_nothing_stored(self, app, db):
        with app.app_context():
            r = app.test_cli_runner().invoke(args=["keys", "check-passphrase", "--all"])
            assert r.exit_code == 0, r.output
            assert r.output.count("row(s)  no ciphertext") == len(passphrase_service.ENCRYPTED_COLUMNS)
            assert "Opening" not in r.output
            assert r.output.rstrip().endswith("OK: no ciphertext is stored.")

    def test_a_long_list_of_rows_is_cut_short(self, app, db, monkeypatch):
        with app.app_context():
            from app.models.user import User
            for n in range(25):
                user = User(username=f"totp-{n}", role="csr_requester", totp_secret_enc=b"not-a-ciphertext-%d" % n)
                user.set_password("totp-user-password")
                _db.session.add(user)
            _db.session.add(LdapSettings(id=1, bind_password_enc=crypto_utils.encrypt_secret("bind-pw", OLD)))
            _db.session.commit()
            real = crypto_utils.can_decrypt
            monkeypatch.setattr(crypto_utils, "can_decrypt",
                                lambda blob, passphrase: not blob.startswith(b"not-a-") and real(blob, passphrase))
            r = app.test_cli_runner().invoke(args=["keys", "check-passphrase", "--all"])
            assert r.exit_code == 1
            assert "does not open 25 of the 26 stored ciphertexts" in r.output
            listed = next(l for l in r.output.splitlines() if "not opened:" in l)
            assert listed.count(",") == 19 and listed.rstrip().endswith("and 5 more")

    def test_it_only_reads_and_never_takes_the_lock(self, file_app, other, monkeypatch):
        _seed_light()
        before = _snapshot()
        audit_rows = AuditLog.query.count()
        real = crypto_utils.can_decrypt
        opened = []

        def can_decrypt(blob, passphrase):
            opened.append(1)
            other.write()
            return real(blob, passphrase)

        monkeypatch.setattr(crypto_utils, "can_decrypt", can_decrypt)
        r = file_app.test_cli_runner().invoke(args=["keys", "check-passphrase", "--all"])
        assert r.exit_code == 0, r.output
        assert len(opened) == 4 and other.outcomes == ["written"] * 4
        assert other.write() == "written"            # nothing left open behind the command
        _db.session.expire_all()
        assert _snapshot() == before and AuditLog.query.count() == audit_rows

    def test_the_rotation_points_at_the_full_check_when_a_ciphertext_does_not_open(self, app, db):
        with app.app_context():
            _seed_everything()
            second = _second_root()
            _leave_behind(CertificateAuthority, "private_key_enc", second.id)
            r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--dry-run"],
                                             input=NEW + "\n")
            assert r.exit_code != 0
            assert "nothing was changed" in r.output
            assert "check-passphrase --all" in r.output

