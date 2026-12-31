"""Process-wide PKCS#11 session management for the SoftHSM backend (A1).

PKCS#11 initialises the underlying library once per process (C_Initialize) and
its sessions are not reliably thread-safe. We therefore keep a single logged-in
session per process and serialise every token operation through a lock. gunicorn
runs several worker processes; each gets its own session — and its own picture
of what the token holds, which can fall behind the other processes' (see
`resync`).

This module is only imported when `KEY_BACKEND=softhsm` (or a CA is HSM-backed),
so `import pkcs11` never runs in the default software deployment.
"""
import threading
from contextlib import contextmanager

from flask import current_app

_lib = None
_lib_path = None
_lib_lock = threading.Lock()

_session = None
_session_lock = threading.RLock()


def _get_lib():
    global _lib, _lib_path
    import pkcs11
    path = current_app.config["PKCS11_MODULE"]
    with _lib_lock:
        if _lib is None:
            _lib = pkcs11.lib(path)
            _lib_path = path
        elif _lib_path != path:
            # C_Initialize is per-process; SoftHSM also reads SOFTHSM2_CONF once.
            raise RuntimeError(
                f"PKCS#11 library already initialised with {_lib_path!r}; "
                f"cannot switch to {path!r} in the same process."
            )
        return _lib


def _open_session():
    label = current_app.config["PKCS11_TOKEN_LABEL"]
    pin = current_app.config.get("PKCS11_USER_PIN")
    token = _get_lib().get_token(token_label=label)
    return token.open(rw=True, user_pin=pin)


@contextmanager
def session_scope():
    """Yield the process's logged-in session, serialised by a lock.

    The lock is held for the whole operation because PKCS#11 sessions are not
    thread-safe; at homelab / small-company scale, serialising CA signing is an
    acceptable trade for correctness.
    """
    global _session
    with _session_lock:
        if _session is None:
            _session = _open_session()
        try:
            yield _session
        except Exception:
            # HSM-3: a token/session error (e.g. CKR_SESSION_HANDLE_INVALID after
            # the token was re-initialised or the store replaced) leaves the
            # cached handle dead. Drop it so the next call re-opens a fresh
            # session instead of failing for the rest of the worker's lifetime.
            try:
                _session.close()
            except Exception:
                pass
            _session = None
            raise


def mechanisms():
    """The mechanisms the token's slot offers, as a set.

    Experimental branch (ML-DSA in the token): this is how a module that can
    hold ML-DSA keys is told from one that cannot. SoftHSM reports version 2.7
    both for the 2.7.0 release and for the unreleased build that has ML-DSA, so
    the version says nothing. C_GetMechanismList needs no session and no login.
    """
    label = current_app.config["PKCS11_TOKEN_LABEL"]
    with _session_lock:
        return set(_get_lib().get_token(token_label=label).slot.get_mechanisms())


def resync():
    """Make this process read the token again.

    SoftHSM keeps, per process, a list of the token's objects and re-reads the
    token only when a search finds its generation counter changed. Creating an
    object stores the counter the process has just written as the one it has
    seen. A process that creates an object after another process did, with no
    search in between, therefore never loads the other's objects: looking one
    up answers "no such key" until some other process changes the token again
    or this one restarts. The gunicorn workers and `flask keys migrate-to-hsm`
    are such processes — two HSM-backed CAs created one after the other by
    different workers were enough.

    `Pkcs11Backend` searches before it creates, which keeps the list complete,
    and calls this when a key lookup still finds nothing: C_Finalize +
    C_Initialize drop the list and the token is read from disk. Every session
    handle dies with the library state, so the cached session is closed first
    and the next `session_scope()` logs in again.
    """
    global _lib, _lib_path, _session
    with _session_lock:
        if _session is not None:
            try:
                _session.close()
            except Exception:
                pass
            _session = None
        with _lib_lock:
            if _lib is None:
                return
            try:
                _lib.reinitialize()
            except Exception:
                # The library did not come back: forget it, so the next call
                # loads and initialises it afresh and reports what is wrong.
                _lib = None
                _lib_path = None


def reset():
    """Drop the cached library/session. Tests only."""
    global _lib, _lib_path, _session
    with _session_lock:
        if _session is not None:
            try:
                _session.close()
            except Exception:
                pass
        _session = None
    with _lib_lock:
        _lib = None
        _lib_path = None
