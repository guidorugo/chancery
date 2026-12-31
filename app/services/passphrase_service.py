"""Master-passphrase rotation (F18, assessment G13-2).

Every secret at rest is wrapped under `MASTER_PASSPHRASE` with the same
salt + PBKDF2-600k + Fernet format (`crypto_utils`). Rotating the passphrase
means re-wrapping every such ciphertext, which needs a registry of where
they live — `ENCRYPTED_COLUMNS`. A feature that adds a new `*_enc` column
must register it here; `tests/test_passphrase_rotation.py` fails otherwise.

`rotate()` verifies the current passphrase against one blob per column
before touching anything and then works in three steps, so that the database
stays writable for everybody else during the slow part (3.9.2):

1. *Plan* — every ciphertext is read as a plain value, re-wrapped with a
   fresh salt and verified, all in memory. This is the long part (four PBKDF2
   runs for each blob, about a second) and it holds no database lock.
2. *Catch up* — the running application may have stored or replaced a
   ciphertext while step 1 was computing. The columns are read again and
   whatever the plan does not cover is planned too, still without a lock,
   until a pass finds nothing new (at most `CATCH_UP_ROUNDS` passes; each is
   as short as the handful of keys stored during the one before).
3. *Apply* — one short transaction. Every planned blob is written with a
   compare-and-swap on the ciphertext it was computed from; then every
   registered column is read once more, and whatever is not this run's own
   output — stored in the instant between the last look and the lock — is
   re-wrapped on the spot. The first UPDATE takes SQLite's write lock, so
   nothing can change behind that last read.

Step 2 is what keeps step 3 short: re-wrapping under the lock costs the same
second for each ciphertext, and SQLite's other writers give up after five.

Until 3.9.1 the rows were modified through the ORM while the loop was still
computing: the query for the next registered column flushed them, which
opened the write transaction after the first column and kept every other
writer out — the scheduler's lease, a request that issues a certificate —
for the rest of the run (`database is locked`), a dry run included.

The session is left flushed but uncommitted so the caller (the CLI) can
commit together with its audit row. A dry run stops after the plan and
never writes. HSM-backed and certificate-only CAs hold the empty-bytes
sentinel and are skipped; NULL columns are skipped.
"""
import importlib
import logging

from cryptography.fernet import InvalidToken
from sqlalchemy import update

from ..extensions import db
from . import crypto_utils

log = logging.getLogger(__name__)

# (module, class, column, kind) — kind is documentation only; both kinds
# share the wrapping format.
ENCRYPTED_COLUMNS = (
    ("app.models.ca", "CertificateAuthority", "private_key_enc", "CA private key"),
    ("app.models.ca", "CertificateAuthority", "ocsp_responder_key_enc", "OCSP responder private key"),
    ("app.models.certificate", "Certificate", "private_key_enc", "escrowed leaf private key"),
    ("app.models.ldap_settings", "LdapSettings", "bind_password_enc", "LDAP bind password"),
    ("app.models.webhook_settings", "WebhookSettings", "secret_enc", "webhook signing secret"),
    ("app.models.user", "User", "totp_secret_enc", "TOTP secret"),
    ("app.models.acme", "AcmeEabKey", "hmac_key_enc", "ACME external account binding key"),
)

MIN_NEW_PASSPHRASE_LEN = 12

# How often the plan is brought up to date before the write (see the module
# docstring). A pass finds only what was stored during the pass before, so this
# converges after one or two unless the application stores keys faster than one
# a second; whatever is left then is re-wrapped under the lock, as before.
CATCH_UP_ROUNDS = 5


class PassphraseError(ValueError):
    """Wrong current passphrase or an unusable new one — nothing was written."""


def registered():
    """Yield (model_class, column_attr, column_name, kind) for the registry."""
    for module_name, class_name, column, kind in ENCRYPTED_COLUMNS:
        model = getattr(importlib.import_module(module_name), class_name)
        yield model, getattr(model, column), column, kind


def _ciphertexts(model, column_attr):
    """[(row id, ciphertext)] of the rows that hold any, oldest first.

    Plain values, not model instances: nothing is added to the session, so
    reading can never lead to a flush — and with it a write transaction.
    """
    rows = (db.session.query(model.id, column_attr)
            .filter(column_attr.isnot(None), column_attr != b"")
            .order_by(model.id).all())
    return [(row_id, bytes(blob)) for row_id, blob in rows]


def check(passphrase):
    """Try to decrypt one blob per registered column with `passphrase`.

    Returns a list of dicts: {table, column, kind, rows, ok} — `ok` is None
    when the column holds no ciphertext at all.
    """
    report = []
    for model, column_attr, column, kind in registered():
        rows = _ciphertexts(model, column_attr)
        ok = None
        if rows:
            ok = crypto_utils.can_decrypt(rows[0][1], passphrase)
        report.append({"table": model.__tablename__, "column": column, "kind": kind,
                       "rows": len(rows), "ok": ok})
    return report


def check_all(passphrase, progress=None, announce=None):
    """Try to decrypt EVERY stored ciphertext with `passphrase` (3.11.0).

    `check()` opens one ciphertext per registered column. That tells a wrong
    secret file from the right one; it cannot find a single key or secret that
    is wrapped under another passphrase unless that happens to be the row it
    picks. This opens them all: one PBKDF2 run each, about a quarter of a
    second.

    The rows are read first, all of them, as plain values; the slow part
    follows and touches the database no more. So nothing is written and no
    lock is taken however long it runs, and what is counted, what is opened
    and what is reported is one set of rows: the ciphertexts stored when the
    check began. A key the running application stores meanwhile belongs to the
    next run.

    Returns `check()`'s list with one more key per column: `failed`, the ids
    of the rows `passphrase` does not open, oldest first. `ok` is None for a
    column without any ciphertext, False when `failed` is not empty.
    `announce`, when given, is called once with the number of ciphertexts
    before the first one is opened; `progress` with each column's entry as it
    is done.
    """
    stored = [(model.__tablename__, column, kind, _ciphertexts(model, column_attr))
              for model, column_attr, column, kind in registered()]
    if announce is not None:
        announce(sum(len(rows) for _table, _column, _kind, rows in stored))
    report = []
    for table, column, kind, rows in stored:
        failed = [row_id for row_id, blob in rows if not crypto_utils.can_decrypt(blob, passphrase)]
        entry = {"table": table, "column": column, "kind": kind,
                 "rows": len(rows), "ok": (not failed) if rows else None, "failed": failed}
        report.append(entry)
        if progress is not None:
            progress(entry)
    return report


def validate_new_passphrase(new, current):
    text = (new or "").strip()
    if not text:
        raise PassphraseError("The new passphrase is empty.")
    if len(text) < MIN_NEW_PASSPHRASE_LEN:
        raise PassphraseError(f"The new passphrase must be at least {MIN_NEW_PASSPHRASE_LEN} characters "
                              "(scripts/init-secrets.sh generates 32).")
    if text == "dev-passphrase":
        raise PassphraseError("The new passphrase is the insecure development default.")
    if text == current:
        raise PassphraseError("The new passphrase is identical to the current one.")
    return text


def _rewrapped(blob, current, new, where):
    """`blob` under the new passphrase, verified to carry the same payload."""
    new_blob = crypto_utils.rewrap(blob, current, new)
    if crypto_utils.decrypt_payload(new_blob, new) != crypto_utils.decrypt_payload(blob, current):
        raise RuntimeError(f"Verification of the re-wrapped {where} failed.")
    return new_blob


def _plan(plan, current, new):
    """Bring `plan` up to date with what the registered columns hold now.

    `plan` maps ("table.column", row id) to (model, column, row id, the
    ciphertext that was read, its re-wrap). A stored ciphertext is covered
    when the plan was computed from exactly those bytes; one that is new, or
    that has been replaced since, is planned (again). A column is read when
    its turn comes, as plain values, and the work happens in memory: no
    database lock. Returns how many entries were added or redone.
    """
    planned = 0
    for model, column_attr, column, _kind in registered():
        name = f"{model.__tablename__}.{column}"
        for row_id, blob in _ciphertexts(model, column_attr):
            entry = plan.get((name, row_id))
            if entry is not None and entry[3] == blob:
                continue
            new_blob = _rewrapped(blob, current, new, f"{name} row {row_id}")
            plan[(name, row_id)] = (model, column, row_id, blob, new_blob)
            planned += 1
    return planned


def _apply(plan, current, new, stats):
    """Write `plan` inside the caller's transaction.

    Returns how many ciphertexts had to be re-wrapped here, under the lock,
    because they were changed or stored after the plan last read them.
    """
    written = {}
    for model, column, row_id, old_blob, new_blob in plan.values():
        table = model.__table__
        # Compare-and-swap: only the ciphertext the plan was computed from is
        # replaced. A row that has changed since is left for the pass below.
        result = db.session.execute(
            update(table)
            .where(table.c.id == row_id, table.c[column] == old_blob)
            .values({column: new_blob}))
        if result.rowcount == 1:
            written[(table.name, column, row_id)] = new_blob
            stats[f"{table.name}.{column}"] += 1

    # The first UPDATE above took the write lock (SQLite allows one writer),
    # so from here on nobody else can store or replace a ciphertext. Whatever
    # is in a registered column now and is not this run's own output was
    # written by the running application, under the current passphrase, after
    # the plan last looked.
    late = 0
    for model, column_attr, column, _kind in registered():
        table = model.__table__
        name = f"{table.name}.{column}"
        for row_id, blob in _ciphertexts(model, column_attr):
            if written.get((table.name, column, row_id)) == blob:
                continue
            new_blob = _rewrapped(blob, current, new, f"{name} row {row_id}")
            db.session.execute(update(table).where(table.c.id == row_id).values({column: new_blob}))
            stats[name] += 1
            late += 1

    # The statements above went around the ORM: forget what the session has
    # loaded so that nobody reads a ciphertext from before the rotation.
    db.session.expire_all()
    return late


def rotate(current, new, dry_run=False, info=None):
    """Re-wrap every registered ciphertext from `current` to `new`.

    Flushes, does NOT commit: the caller commits (with its audit row) or
    rolls back. Raises PassphraseError before any write if `current` fails
    to decrypt a column; any later failure rolls the session back and
    re-raises, so the database is never left half-rotated.

    With `dry_run` everything is re-wrapped and verified in memory and nothing
    is written — no statement that could take a write lock is sent at all.
    `info`, when given, is a dict that receives `late`: the number of
    ciphertexts that changed, or were stored, while the command was computing
    (caught up with before the write, or re-wrapped during it).

    Returns {table.column: rows re-wrapped}.
    """
    # 1. Cheap gate: the current passphrase must open one blob per column
    #    that has any. Catches a wrong MASTER_PASSPHRASE before the long loop.
    for model, column_attr, column, kind in registered():
        first = (db.session.query(column_attr)
                 .filter(column_attr.isnot(None), column_attr != b"")
                 .order_by(model.id).first())
        if first is not None and not crypto_utils.can_decrypt(bytes(first[0]), current):
            raise PassphraseError(
                f"The current passphrase does not decrypt {model.__tablename__}.{column} "
                "— refusing to rotate (is MASTER_PASSPHRASE the one the database was written with?).")

    stats = {f"{model.__tablename__}.{column}": 0 for model, _attr, column, _kind in registered()}
    late = 0
    try:
        # 2. Plan: the slow part, in memory, without a database lock.
        plan = {}
        _plan(plan, current, new)
        if dry_run:
            for name, _row_id in plan:
                stats[name] += 1
        else:
            # 3. Catch up with what the application stored or replaced
            #    meanwhile — still no lock, and seconds where step 2 took minutes.
            for _round in range(CATCH_UP_ROUNDS):
                more = _plan(plan, current, new)
                if not more:
                    break
                late += more
            # 4. Apply: one short transaction, left open for the caller.
            late += _apply(plan, current, new, stats)
    except InvalidToken as exc:
        db.session.rollback()
        raise PassphraseError("A ciphertext could not be decrypted with the current passphrase; "
                              "nothing was changed. `flask keys check-passphrase --all` lists "
                              "the rows it does not open.") from exc
    except Exception:
        db.session.rollback()
        raise
    if late:
        log.warning("Passphrase rotation: %d ciphertext(s) changed or were stored while the rotation "
                    "was computing; they were re-wrapped as well.", late)
    if info is not None:
        info["late"] = late
    return stats
