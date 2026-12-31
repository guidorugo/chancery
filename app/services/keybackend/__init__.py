"""Key-backend registry (finding A1).

`get_backend(name)` returns a backend by name; `backend_for_ca(ca)` returns the
backend a specific CA's key lives in (following `ca.key_backend`). New CAs use
the configured default `KEY_BACKEND`.
"""
from flask import current_app

from .base import KeyBackend, OcspResponseSpec
from .software import SoftwareBackend

_REGISTRY = {}


def _registry():
    # Lazily built so the (heavier) HSM backend is only imported when selected.
    if not _REGISTRY:
        _REGISTRY["software"] = SoftwareBackend()
    return _REGISTRY


def get_backend(name) -> KeyBackend:
    name = name or "software"
    reg = _registry()
    if name not in reg:
        if name == "softhsm":
            from .softhsm import Pkcs11Backend  # imported on demand (Phase 2)
            reg["softhsm"] = Pkcs11Backend()
        else:
            raise ValueError(f"Unknown key backend: {name}")
    return reg[name]


def default_backend_name() -> str:
    try:
        return current_app.config.get("KEY_BACKEND", "software")
    except RuntimeError:
        return "software"


def backend_for_ca(ca) -> KeyBackend:
    """Backend holding this CA's signing key. Raises for keyless CAs and for
    dual-control pending CAs (defense-in-depth: every issuing path resolves
    the ISSUING CA through here; a pending root still self-signs at creation
    because that path uses get_backend directly)."""
    if not getattr(ca, "has_signing_key", False):
        raise ValueError("This CA has no signing key (imported certificate-only).")
    if getattr(ca, "approval_status", "approved") == "pending":
        raise ValueError("This CA is awaiting dual-control approval and cannot sign yet.")
    return get_backend(getattr(ca, "key_backend", None) or "software")


def hsm_available() -> bool:
    """Whether the softhsm backend can plausibly be used right now: library
    importable, PKCS#11 module present, and a user PIN configured. Used to
    decide whether to offer HSM in the create/import UI (not a hard guarantee
    the token is reachable — signing surfaces any real error)."""
    import os
    try:
        import pkcs11  # noqa: F401
    except Exception:
        return False
    try:
        cfg = current_app.config
    except RuntimeError:
        return False
    module = cfg.get("PKCS11_MODULE")
    return bool(cfg.get("PKCS11_USER_PIN")) and bool(module) and os.path.exists(module)


def hsm_holds(key_type) -> bool:
    """Whether a NEW CA key of `key_type` can be created in the HSM on this
    server: the backend is configured (`hsm_available`) and its module can hold
    the type. Experimental branch: for ML-DSA the answer comes from the token's
    mechanism list; for the classical types it is `hsm_available()`. Used by
    the forms and notices, never as the guard — `Pkcs11Backend` refuses on its
    own."""
    if not hsm_available():
        return False
    try:
        return bool(get_backend("softhsm").supports_key_type(key_type))
    except Exception:
        return False


__all__ = [
    "KeyBackend", "OcspResponseSpec", "get_backend", "backend_for_ca",
    "default_backend_name", "hsm_available", "hsm_holds",
]
