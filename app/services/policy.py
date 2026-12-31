"""Server-side issuance policy enforcement (B4, B5).

These checks run in the service layer so they apply regardless of the caller
(web form, Basic-Auth API, or a direct service call) — the UI checkboxes are
not a security boundary.
"""
from datetime import timedelta, timezone

from flask import current_app
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
from cryptography.x509.oid import NameOID

from . import pqc

# One wording for every "we do not do that algorithm" refusal (G4-3).
UNSUPPORTED_KEY_ALGORITHM = ("Unsupported key algorithm; Chancery supports RSA, EC P-256/P-384/P-521, "
                             "Ed25519, Ed448 and ML-DSA-44/65/87.")


def _cfg(key, default):
    try:
        return current_app.config.get(key, default)
    except RuntimeError:  # outside app context — fall back to the secure default
        return default


def enforce_key_strength(key_type, key_size, *, kem=False):
    """Reject weak — or absurdly large (G7-1) — key parameters before generating a key (B5).

    `kem=True` is said only by direct certificate creation (and the re-key of
    such a certificate): an ML-KEM key cannot sign, so every other caller — CA
    creation, CSR generation, the OCSP responder — refuses it here (F23)."""
    if key_type == "RSA":
        minimum = _cfg("MIN_RSA_KEY_SIZE", 2048)
        if key_size < minimum:
            raise ValueError(f"RSA key size must be at least {minimum} bits (got {key_size}).")
        maximum = _cfg("MAX_RSA_KEY_SIZE", 8192)
        if key_size > maximum:
            raise ValueError(f"RSA key size must be at most {maximum} bits (got {key_size}).")
    elif key_type == "EC":
        if key_size not in (256, 384, 521):
            raise ValueError("EC key size must be one of 256, 384, or 521.")
    elif key_type in ("ED25519", "ED448"):
        return  # F5: fixed-size curves — nothing to choose
    elif pqc.is_signature(key_type):
        return  # F23: the parameter set is the name — nothing to choose
    elif pqc.is_kem(key_type):
        if not kem:
            raise ValueError(pqc.KEM_REFUSAL.format(key_type=key_type))
    else:
        raise ValueError(f"Unsupported key type: {key_type}")


def public_key_of(obj):
    """`obj.public_key()` for a certificate or CSR, with the library's
    `UnsupportedAlgorithm` (SLH-DSA, ML-KEM-512, anything it has no code for)
    turned into the same ValueError every other unsupported key gets — the
    callers answer 400 for a ValueError and 500 for anything else."""
    try:
        return obj.public_key()
    except UnsupportedAlgorithm:
        raise ValueError(UNSUPPORTED_KEY_ALGORITHM) from None


def enforce_public_key_strength(public_key, *, kem=False):
    """Reject a weak public key presented in a CSR or import (B5).

    `kem=True` accepts an ML-KEM key too: only the renewal of a certificate
    that was created with one says so. A CSR or a CA certificate never
    legitimately carries a key that cannot sign."""
    if isinstance(public_key, rsa.RSAPublicKey):
        minimum = _cfg("MIN_RSA_KEY_SIZE", 2048)
        if public_key.key_size < minimum:
            raise ValueError(
                f"Public key is too weak: RSA {public_key.key_size} bits (minimum {minimum})."
            )
        maximum = _cfg("MAX_RSA_KEY_SIZE", 8192)
        if public_key.key_size > maximum:
            raise ValueError(
                f"Public key is too large: RSA {public_key.key_size} bits (maximum {maximum})."
            )
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        if not isinstance(public_key.curve, (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1)):
            raise ValueError("Unsupported EC curve; use P-256, P-384, or P-521.")
    elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return  # F5: accepted deliberately
    elif pqc.is_signature(pqc.name_of(public_key)):
        return  # F23: ML-DSA-44/65/87 — fixed parameter sets, nothing to measure
    elif pqc.is_kem(pqc.name_of(public_key)):
        if not kem:
            raise ValueError(pqc.KEM_REFUSAL.format(key_type=pqc.name_of(public_key)))
    else:
        # G4-3: an explicit allow-list — DSA, other curves and unknown
        # algorithms can no longer be signed or imported.
        raise ValueError(UNSUPPORTED_KEY_ALGORITHM)


def bounded_not_after(now, validity_days, ca_not_after=None, is_ca=False, is_intermediate=False):
    """Return `now + validity_days`, bounded by the configured per-kind maximum
    and by the issuing CA's own expiry (B4). Raises ValueError on violation.

    Three tiers (F20): a leaf (`is_ca=False`) is capped by `MAX_CERT_VALIDITY_DAYS`
    (default 1825, 5y); an intermediate (`is_ca=True, is_intermediate=True`) by
    `MAX_INTERMEDIATE_VALIDITY_DAYS` (3650, 10y); a root (`is_ca=True`) by
    `MAX_CA_VALIDITY_DAYS` (7300, 20y). `ca_not_after` may be naive (SQLite drops
    tzinfo) — treated as UTC.
    """
    if validity_days is None or validity_days < 1:
        raise ValueError("Validity (days) must be a positive integer.")
    if not is_ca:
        max_days, kind = _cfg("MAX_CERT_VALIDITY_DAYS", 1825), "certificate"
    elif is_intermediate:
        max_days, kind = _cfg("MAX_INTERMEDIATE_VALIDITY_DAYS", 3650), "intermediate CA"
    else:
        max_days, kind = _cfg("MAX_CA_VALIDITY_DAYS", 7300), "root CA"
    if validity_days > max_days:
        raise ValueError(f"{kind} validity {validity_days} days exceeds the maximum of {max_days} days.")
    not_after = now + timedelta(days=validity_days)
    if ca_not_after is not None:
        ca_na = ca_not_after if ca_not_after.tzinfo else ca_not_after.replace(tzinfo=timezone.utc)
        # A certificate must not outlive its issuer. Clamp rather than reject so
        # that "same validity as the CA" (which would outlive it by the
        # creation-time delta) issues cleanly, capped at the CA's expiry.
        if not_after > ca_na:
            not_after = ca_na
    return not_after


# Subject attributes we accept, in canonical order, each with its OID and a
# human label. cryptography enforces X.520 length limits on some of these
# (COUNTRY_NAME must be exactly 2, COMMON_NAME 1..64) and raises a terse,
# field-less ValueError — e.g. "Attribute's length must be >= 2 and <= 2, but
# it was 1" for a one-letter country. We validate here, in the service layer,
# so every caller (web form, Basic-Auth/JSON API, CLI, or a direct service
# call) gets a message that names the offending field.
_SUBJECT_ATTRS = (
    ("CN", "Common Name", NameOID.COMMON_NAME),
    ("O", "Organization", NameOID.ORGANIZATION_NAME),
    ("OU", "Organizational Unit", NameOID.ORGANIZATIONAL_UNIT_NAME),
    ("C", "Country", NameOID.COUNTRY_NAME),
    ("ST", "State/Province", NameOID.STATE_OR_PROVINCE_NAME),
    ("L", "Locality", NameOID.LOCALITY_NAME),
)


def build_subject(attrs):
    """Validate subject attributes and build an ``x509.Name``.

    Raises ``ValueError`` with a field-named message (the create routes surface
    it as a 400) instead of letting cryptography's terse length error bubble up
    as an opaque 500. Empty/omitted fields are skipped; values are stripped.
    """
    name_attrs = []
    for key, label, oid in _SUBJECT_ATTRS:
        raw = attrs.get(key)
        value = raw.strip() if isinstance(raw, str) else raw
        if not value:
            continue
        if key == "C" and len(value) != 2:
            raise ValueError(
                f"{label} (C) must be the two-letter ISO 3166 country code, "
                f"e.g. US, DE, GB (got '{value}')."
            )
        try:
            name_attrs.append(x509.NameAttribute(oid, value))
        except ValueError as exc:
            # Safety net for any other constraint cryptography enforces (e.g. a
            # Common Name over 64 chars, or a value it cannot encode): name the
            # field so the caller knows which one to fix.
            raise ValueError(f"{label} ({key}) is invalid: {exc}") from exc
    return x509.Name(name_attrs)
