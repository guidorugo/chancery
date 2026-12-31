"""3.10.1: CRL generation must not hold the database's write lock while it signs.

Until 3.10.0 `crl_service.generate_crl` took the write lock with its first
statement (the CRL-number increment) and kept it through the key decryption and
the signature, about a quarter of a second for a software key, before it
committed. One CRL is harmless. A pass over dozens of CAs (`flask crl refresh
--all`, or the scheduler when many CRLs come due in one tick) left every other
writer only millisecond gaps: requests waited up to SQLite's five seconds and
some of them failed with "database is locked".

Now the CRL is signed first, from plain reads, and published with one short
write that only goes through when nobody else published a CRL for that CA in
the meantime (a compare-and-swap on the CRL number); otherwise it starts over
from what is stored by then. A CA that several processes keep refreshing at
the same moment is the one case left where the lock is taken first, after
`OPTIMISTIC_ATTEMPTS` lost races, so that the call always ends with its own
CRL stored.

The lock exists between two connections, so these tests run on a database FILE
with a second connection that gives up at once. The suite's in-memory database
is one shared connection and cannot show a lock.
"""
import sqlite3
from datetime import datetime, timezone

import pytest
from cryptography import x509

from app import create_app
from app.extensions import db as _db
from app.models.audit_log import AuditLog
from app.models.ca import CertificateAuthority
from app.services import ca_service, cert_service, crl_service, scheduler_service

PASSPHRASE = "test-passphrase"


@pytest.fixture
def file_app(tmp_path):
    from tests.conftest import TestConfig
    path = tmp_path / "crl.db"

    class FileConfig(TestConfig):
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{path}"

    app = create_app(FileConfig)
    with app.app_context():
        app.db_path = str(path)
        yield app
        _db.session.remove()
        _db.engine.dispose()


class _OtherProcess:
    """What any other process is to a CRL refresh: its own connection, which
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

    def one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        self.conn.commit()
        return row

    def publish_crl(self, ca_id, marker="published by the other process"):
        """A CRL of another process for the same CA: the next number is taken."""
        return self.write("UPDATE certificate_authorities SET crl_number = crl_number + 1, crl_pem = ? "
                          "WHERE id = ?", (marker, ca_id))

    def revoke(self, cert_id, reason="key_compromise"):
        return self.write("UPDATE certificates SET is_revoked = 1, revoked_at = ?, revocation_reason = ? "
                          "WHERE id = ?", (datetime.now(timezone.utc).replace(tzinfo=None).isoformat(" "),
                                           reason, cert_id))

    def close(self):
        self.conn.close()


@pytest.fixture
def other(file_app):
    process = _OtherProcess(file_app.db_path)
    yield process
    process.close()


def _root(name="Lock Root"):
    return ca_service.create_root_ca(name=name, subject_attrs={"CN": name}, key_type="EC", key_size=256,
                                     validity_days=3650, passphrase=PASSPHRASE)


def _leaf(ca, cn):
    return cert_service.create_certificate(ca, {"CN": cn}, [f"DNS:{cn}"], 30, PASSPHRASE,
                                           key_type="EC", key_size=256)


def _while_signing(monkeypatch, action, at=None):
    """Run `action()` at the moment a CRL is about to be signed: every time, or
    only the `at`-th time (1-based). Returns the list of CA ids signed for."""
    real = crl_service.backend_for_ca
    calls = []

    class _Watched:
        def __init__(self, backend):
            self._backend = backend

        def sign_crl(self, builder, ca, *, secret=None):
            calls.append(ca.id)
            if at is None or len(calls) == at:
                action()
            return self._backend.sign_crl(builder, ca, secret=secret)

    monkeypatch.setattr(crl_service, "backend_for_ca", lambda ca: _Watched(real(ca)))
    return calls


def _after_the_revocations_are_read(monkeypatch, action, at=1):
    """Run `action()` right after the `at`-th read of a CA's revocations."""
    real = crl_service._revoked_entries
    calls = []

    def entries(ca_id):
        result = real(ca_id)
        calls.append(ca_id)
        if len(calls) == at:
            action()
        return result

    monkeypatch.setattr(crl_service, "_revoked_entries", entries)
    return calls


def _number(crl):
    return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def _serials(crl):
    return {entry.serial_number for entry in crl}


def _stored(ca_id):
    """(crl_number, parsed CRL) as committed in the database."""
    _db.session.expire_all()
    ca = _db.session.get(CertificateAuthority, ca_id)
    return ca.crl_number, x509.load_pem_x509_crl(ca.crl_pem.encode())


# --------------------------------------------------------------------------
# the lock
# --------------------------------------------------------------------------

class TestSigningKeepsTheDatabaseWritable:

    def test_other_writers_are_not_locked_out_while_a_crl_is_signed(self, file_app, other, monkeypatch):
        root = _root()
        before = root.crl_number
        calls = _while_signing(monkeypatch, other.write)
        crl = crl_service.generate_crl(root, PASSPHRASE)
        assert calls == [root.id]
        assert other.outcomes == ["written"]
        assert _number(crl) == before + 1
        number, stored = _stored(root.id)
        assert number == before + 1 and _number(stored) == before + 1
        # generate_crl commits, as it always has: nothing is left locked behind it
        assert other.write() == "written"

    def test_a_scheduler_pass_over_several_cas_never_locks_them_out(self, file_app, other, monkeypatch):
        ids = [_root(f"Lock Root {n}").id for n in range(3)]
        file_app.config["CRL_REFRESH_BEFORE_DAYS"] = 8          # every CRL is due: they are valid for 7 days
        calls = _while_signing(monkeypatch, other.write)
        result = scheduler_service.job_crl_refresh(datetime.now(timezone.utc).replace(tzinfo=None))
        assert result["refreshed"] == ids and result["failed"] == []
        assert calls == ids
        assert other.outcomes == ["written"] * 3
        assert AuditLog.query.filter_by(action="crl_refreshed").count() == 3
        for ca_id in ids:
            number, stored = _stored(ca_id)
            assert number == 2 and _number(stored) == 2

    def test_the_cli_refresh_of_every_ca_never_locks_them_out(self, file_app, other, monkeypatch):
        ids = [_root(f"Lock Root {n}").id for n in range(3)]
        calls = _while_signing(monkeypatch, other.write)
        r = file_app.test_cli_runner().invoke(args=["crl", "refresh", "--all"])
        assert r.exit_code == 0, r.output
        assert "3 CRL(s) refreshed" in r.output
        assert calls == ids
        assert other.outcomes == ["written"] * 3

    def test_revoking_a_ca_publishes_its_crls_without_locking_them_out(self, file_app, other, monkeypatch):
        root = _root()
        child = ca_service.create_intermediate_ca(
            name="Lock Issuing", parent_ca=root, subject_attrs={"CN": "Lock Issuing"}, key_type="EC",
            key_size=256, validity_days=1825, passphrase=PASSPHRASE)
        leaf = _leaf(child, "leaf.lock.example.com")
        calls = _while_signing(monkeypatch, other.write)
        crl_service.revoke_ca(child.id, "cessation_of_operation", passphrase=PASSPHRASE)
        # the parent's CRL lists the intermediate, the intermediate's final CRL lists its leaf
        assert calls == [root.id, child.id]
        assert other.outcomes == ["written"] * 2
        _, parent_crl = _stored(root.id)
        _, final_crl = _stored(child.id)
        assert int(child.serial_number, 16) in _serials(parent_crl)
        assert int(leaf.serial_number, 16) in _serials(final_crl)


# --------------------------------------------------------------------------
# two processes publishing for the same CA
# --------------------------------------------------------------------------

class TestConcurrentPublication:

    def test_a_crl_published_meanwhile_is_not_replaced_by_an_older_one(self, file_app, other, monkeypatch):
        """Another process revokes a certificate and publishes its CRL while
        ours is being signed from a list read before that. Ours must not take
        the place of the newer one: it starts over and lists the revocation."""
        root = _root()
        leaf = _leaf(root, "meanwhile.lock.example.com")
        before = root.crl_number
        root_id, leaf_id, serial = root.id, leaf.id, int(leaf.serial_number, 16)

        def meanwhile():
            assert other.revoke(leaf_id) == "written"
            assert other.publish_crl(root_id) == "written"

        calls = _while_signing(monkeypatch, meanwhile, at=1)
        crl = crl_service.generate_crl(root, PASSPHRASE)
        assert calls == [root_id, root_id]                    # signed, lost the race, signed again
        assert _number(crl) == before + 2
        assert serial in _serials(crl)
        number, stored = _stored(root_id)
        assert number == before + 2
        assert _number(stored) == before + 2 and serial in _serials(stored)

    def test_a_crl_signed_from_an_older_list_never_follows_a_newer_one(self, file_app, other, monkeypatch):
        """The narrow window: our list of revocations has just been read when
        another process revokes a certificate and publishes its CRL. The CRL
        number has to be the one read BEFORE the list. Read after it, ours
        would be signed without the revocation, get the number that follows
        the newer CRL, and replace it."""
        root = _root()
        leaf = _leaf(root, "window.lock.example.com")
        before = root.crl_number
        root_id, leaf_id, serial = root.id, leaf.id, int(leaf.serial_number, 16)

        def meanwhile():
            assert other.revoke(leaf_id) == "written"
            assert other.publish_crl(root_id) == "written"

        reads = _after_the_revocations_are_read(monkeypatch, meanwhile)
        signed = _while_signing(monkeypatch, lambda: None)
        crl = crl_service.generate_crl(root, PASSPHRASE)
        assert len(reads) == 2 and len(signed) == 2
        assert _number(crl) == before + 2 and serial in _serials(crl)
        number, stored = _stored(root_id)
        assert number == before + 2 and serial in _serials(stored)

    def test_the_revocation_behind_a_refresh_is_in_the_stored_crl_when_it_returns(self, file_app, other,
                                                                                 monkeypatch):
        """A revocation is committed, then its CRL refresh runs. Another process
        publishes a CRL from an older list in between. The refresh must not
        return with that one stored: it publishes its own on top."""
        root = _root()
        leaf = _leaf(root, "revoked.lock.example.com")
        serial = int(leaf.serial_number, 16)
        root_id = root.id
        crl_service.revoke_certificate(leaf.id, "superseded", commit=True, refresh=False)
        before = _db.session.get(CertificateAuthority, root_id).crl_number
        calls = _while_signing(monkeypatch, lambda: other.publish_crl(root_id), at=1)
        crl = crl_service.refresh_crl(_db.session.get(CertificateAuthority, root_id), PASSPHRASE)
        assert len(calls) == 2
        assert _number(crl) == before + 2 and serial in _serials(crl)
        number, stored = _stored(root_id)
        assert number == before + 2 and serial in _serials(stored)

    def test_a_lost_race_leaves_no_lock_behind_for_the_next_signature(self, file_app, other, monkeypatch):
        """The write that lost changed nothing, but it opened a write
        transaction. Unless that is ended, the second signature is made under
        the lock after all."""
        root = _root()
        root_id, before = root.id, root.crl_number
        seen = []

        def meanwhile():
            seen.append(other.publish_crl(root_id) if not seen else other.write())

        calls = _while_signing(monkeypatch, meanwhile)
        crl = crl_service.generate_crl(root, PASSPHRASE)
        assert calls == [root_id, root_id]
        assert seen == ["written", "written"]                 # published during the first, wrote during the second
        assert _number(crl) == before + 2 == _stored(root_id)[0]

    def test_a_ca_that_is_fought_over_gets_its_crl_under_the_lock_and_cannot_lose(self, file_app, other,
                                                                                 monkeypatch):
        """Another process publishes a CRL every time ours is being signed. The
        first signatures are made without the lock, and lose. The next one
        takes the lock first: the other process cannot publish in between, so
        the call ends with its own CRL stored instead of giving up."""
        root = _root()
        leaf = _leaf(root, "fought.lock.example.com")
        serial, root_id, before = int(leaf.serial_number, 16), root.id, root.crl_number
        crl_service.revoke_certificate(leaf.id, "superseded", commit=True, refresh=False)
        attempts = crl_service.OPTIMISTIC_ATTEMPTS
        calls = _while_signing(monkeypatch, lambda: other.publish_crl(root_id))
        crl = crl_service.generate_crl(_db.session.get(CertificateAuthority, root_id), PASSPHRASE)
        assert calls == [root_id] * (attempts + 1)
        # the other process got through during each lock-free signature and was shut out during the last
        assert other.outcomes == ["written"] * attempts + ["database is locked"]
        assert _number(crl) == before + attempts + 1 and serial in _serials(crl)
        number, stored = _stored(root_id)
        assert number == before + attempts + 1 == _number(stored) and serial in _serials(stored)
        assert other.write() == "written"                     # committed: nothing is left locked

    def test_a_failure_under_the_lock_gives_the_lock_back_and_takes_no_number(self, file_app, other, monkeypatch):
        root = _root()
        root_id, before = root.id, root.crl_number
        attempts = crl_service.OPTIMISTIC_ATTEMPTS
        real = crl_service.backend_for_ca
        calls = []

        def backend_for(ca):
            calls.append(ca.id)
            if len(calls) > attempts:
                raise RuntimeError("the token is gone")
            assert other.publish_crl(root_id) == "written"
            return real(ca)

        monkeypatch.setattr(crl_service, "backend_for_ca", backend_for)
        with pytest.raises(RuntimeError, match="the token is gone"):
            crl_service.generate_crl(root, PASSPHRASE)
        assert len(calls) == attempts + 1
        assert other.write() == "written"                     # the lock was given back with the failure
        number, pem = other.one("SELECT crl_number, crl_pem FROM certificate_authorities WHERE id = ?", (root_id,))
        assert number == before + attempts                    # our increment went with the rollback
        assert pem == "published by the other process"

    @pytest.mark.parametrize("lock_free_attempts", [2, 0])
    def test_both_ways_of_publishing_number_alike(self, file_app, other, monkeypatch, lock_free_attempts):
        """With no lock-free attempt at all every CRL takes the lock first, as
        until 3.10.0: same numbers, same content, and a CA whose number was
        never set starts at 1 either way."""
        monkeypatch.setattr(crl_service, "OPTIMISTIC_ATTEMPTS", lock_free_attempts)
        root = _root()
        leaf = _leaf(root, "alike.lock.example.com")
        serial, root_id, before = int(leaf.serial_number, 16), root.id, root.crl_number
        crl_service.revoke_certificate(leaf.id, "key_compromise", commit=True, refresh=False)
        calls = _while_signing(monkeypatch, other.write)
        crl = crl_service.generate_crl(_db.session.get(CertificateAuthority, root_id), PASSPHRASE)
        assert _number(crl) == before + 1 and serial in _serials(crl)
        assert other.outcomes == (["written"] if lock_free_attempts else ["database is locked"])
        number, stored = _stored(root_id)
        assert number == before + 1 == _number(stored) and serial in _serials(stored)
        assert other.write("UPDATE certificate_authorities SET crl_number = NULL WHERE id = ?",
                           (root_id,)) == "written"
        _db.session.expire_all()
        crl = crl_service.generate_crl(_db.session.get(CertificateAuthority, root_id), PASSPHRASE)
        assert _number(crl) == 1 == _stored(root_id)[0]
        assert len(calls) == 2

    def test_numbers_stay_consecutive_and_match_the_stored_crl(self, file_app, other):
        root = _root()
        first = root.crl_number
        for step in (1, 2, 3):
            crl = crl_service.generate_crl(root, PASSPHRASE)
            number, stored = _stored(root.id)
            assert _number(crl) == number == _number(stored) == first + step


# --------------------------------------------------------------------------
# a caller that has not committed yet
# --------------------------------------------------------------------------

class TestUncommittedCallerState:

    def test_a_revocation_not_committed_yet_is_published_and_committed_with_the_crl(self, file_app, other):
        root = _root()
        leaf = _leaf(root, "pending.lock.example.com")
        serial, leaf_id, root_id = int(leaf.serial_number, 16), leaf.id, root.id
        crl_service.revoke_certificate(leaf_id, "superseded", commit=False, refresh=False)
        crl = crl_service.generate_crl(root, PASSPHRASE)
        assert serial in _serials(crl)
        # committed: the other process sees both the revocation and the CRL
        assert other.one("SELECT is_revoked FROM certificates WHERE id = ?", (leaf_id,))[0] == 1
        pem = other.one("SELECT crl_pem FROM certificate_authorities WHERE id = ?", (root_id,))[0]
        assert serial in _serials(x509.load_pem_x509_crl(pem.encode()))

    def test_objects_added_but_not_flushed_survive_the_call(self, file_app, other):
        """`generate_crl` commits the session, as before: a row the caller added
        and has not flushed is stored with it, not dropped."""
        root = _root()
        with _db.session.no_autoflush:
            _db.session.add(AuditLog(action="added_before_the_crl", username="test", ip_address="local"))
            crl_service.generate_crl(root, PASSPHRASE)
        assert other.one("SELECT COUNT(*) FROM audit_logs WHERE action = 'added_before_the_crl'")[0] == 1
