"""Key-algorithm notices (3.10.0): what NIST's transition timeline says about a
key type, and what the HSM cannot hold.

This module only *tells*. Nothing here refuses a key: "deprecated" is NIST's
own word for "still allowed, on its way out", deployments depend on these
keys, and a server-wide algorithm policy is a separate decision.

Source for the status and the dates — NIST CSRC, *Cryptographic Algorithm
Transitions* (https://csrc.nist.gov/projects/crypto-transitions), as updated
on 30 December 2026. The page says of itself that its statuses and dates
supersede the transition guidelines in SP 800-131A and NIST IR 8547:

    now                 elliptic-curve cryptography on curves smaller than 384
                        bits, "including P-256 and Ed25519", is deprecated
    after 31 Dec 2027   those curves are disallowed; verifying a signature made
                        before that stays allowed as legacy use
    after 31 Dec 2028   RSA and the larger curves (P-384, P-521, Ed448) are
                        deprecated
    after 31 Dec 2032   quantum-vulnerable public-key algorithms are planned to
                        be generally disallowed
    ML-DSA              acceptable throughout

The joint US-government statement of the same day (*USG Follow-Up Joint
Statement on Post Quantum Cryptography*) names "Prime Field Elliptic Curves
other than P-384 or P-521 (such as EC DH P-256, EC DSA P-256, or Ed25519)" for
migration on an accelerated timeline.

Only the first two rows are shown to the operator today. NIST says it will
update the page as research is assessed: when it does, the table and the text
below are the one place to change, and `tests/test_algorithm_notices.py` pins
the dates so that a change is deliberate.
"""
from datetime import date

from . import pqc

SOURCE = "NIST, Cryptographic Algorithm Transitions (December 2026)"
SOURCE_URL = "https://csrc.nist.gov/projects/crypto-transitions"
DISALLOWED_AFTER = date(2027, 12, 31)

# (key_type, key_size or None when the type has one size) -> the name the
# algorithm is known by. `key_type` / `key_size` are the stored columns.
_DEPRECATED = {
    ("EC", 256): "P-256",
    ("ED25519", None): "Ed25519",
}

LABEL = "Deprecated algorithm"

DEPRECATION_TEXT = (
    "{name} is deprecated. NIST's transition timeline of December 2026 deprecates elliptic "
    "curves smaller than 384 bits and disallows them after 31 December 2027; a signature made "
    "until then stays verifiable. Choose P-384 or P-521 (acceptable through 2028) or ML-DSA "
    "for a key that has to last."
)

# The CA form's warning. An HSM-held CA key can therefore only be classical.
HSM_PQ_TEXT = (
    "An ML-DSA key cannot be kept in the HSM. The SoftHSM release in the image has no ML-DSA "
    "mechanism, so this CA's private key is a software key: stored in the database, encrypted "
    "under the master passphrase, and exportable. Keys the HSM can hold are RSA, EC and "
    "Ed25519 / Ed448 — of those, P-256 and Ed25519 are deprecated."
)
HSM_PQ_SHORT = "An ML-DSA key cannot be kept in the HSM"


def deprecated_name(key_type, key_size=None):
    """"P-256" / "Ed25519" when NIST deprecates the key's algorithm, else None."""
    if key_type == "EC":
        try:
            return _DEPRECATED.get(("EC", int(key_size)))
        except (TypeError, ValueError):
            return None
    return _DEPRECATED.get((key_type, None))


def notice(key_type, key_size=None):
    """None, or what to tell the operator about a deprecated key algorithm:
    {"name", "label", "text", "source", "url"}."""
    name = deprecated_name(key_type, key_size)
    if name is None:
        return None
    return {"name": name, "label": LABEL, "text": DEPRECATION_TEXT.format(name=name),
            "source": SOURCE, "url": SOURCE_URL}


def form_table():
    """The notices keyed the way the key forms' script looks them up:
    "EC:256" for a type with sizes, the bare type otherwise."""
    table = {}
    for (key_type, key_size), name in _DEPRECATED.items():
        key = key_type if key_size is None else f"{key_type}:{key_size}"
        table[key] = DEPRECATION_TEXT.format(name=name)
    return table


def hsm_notice(key_type):
    """None, or the reason a key of this type is not in the HSM (a software
    post-quantum signature key: the token has no mechanism for it)."""
    if pqc.is_signature(key_type) and not pqc.hsm_capable(key_type):
        return HSM_PQ_SHORT
    return None
