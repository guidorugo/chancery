"""Post-quantum key algorithms (F23, 3.9.0).

Two NIST families, as pyca/cryptography (51 in the lockfile) implements them:

- **ML-DSA** (FIPS 204, signatures) — ML-DSA-44 / -65 / -87. A signature key
  like RSA or Ed25519, so it is offered wherever one is: CA keys, certificates,
  CSRs, renewal, the delegated OCSP responder. X.509 conventions are RFC 9881:
  the algorithm identifiers carry no parameters and the message itself is
  signed ("pure" ML-DSA, empty context) — there is no separate digest, which
  is why `crypto_utils.hash_for_key` answers None for these keys, exactly as
  for EdDSA.
- **ML-KEM** (FIPS 203, key encapsulation) — ML-KEM-768 / -1024. A KEM key
  cannot sign anything: not a certificate, not a CRL, not even its own CSR.
  It is therefore offered for one thing only, an end-entity certificate the
  CA creates directly (the CA generates and escrows the key). RFC 9935 is the
  X.509 profile.

Limits that come from the libraries, not from policy:

- No SoftHSM *release* implements either family (2.7.0 is the newest), so with
  a released module a post-quantum CA key lives on the software backend only.
  EXPERIMENTAL BRANCH `experimental/softhsm-ml-dsa`: the image of this branch
  builds SoftHSM from an unreleased upstream commit that has ML-DSA, and the
  PKCS#11 backend then generates and uses ML-DSA CA keys in the token. Which
  of the two applies is asked of the token (`Pkcs11Backend.supports_key_type`),
  never assumed. An existing ML-DSA key still cannot be moved into the token
  (`HSM_IMPORT_REFUSAL`). An HSM-held CA of any type can *issue* for a
  post-quantum subject key.
- pyca cannot write these keys into PKCS#12; the key and the certificate are
  exported as PEM instead (`pkcs12_capable`).
- pyca reads the *seed* form of a private key (RFC 9881 §6 / RFC 9935 §6, the
  recommended one). OpenSSL writes seed + expanded key by default; `seed_form`
  turns that into the seed form on import.
- SLH-DSA, ML-KEM-512 and composite/hybrid keys are not implemented by the
  library and are refused like any other unknown algorithm.

The stored `key_size` (the column is NOT NULL) is the public key's length in
bits, the same convention the Edwards curves use.
"""
from asn1crypto import core, pem

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
except ImportError:  # pragma: no cover - the lockfile pins a version that has both
    mldsa = mlkem = None  # a build without them offers no post-quantum type at all


def _table(module, spec):
    if module is None:
        return {}
    return {name: {"private": getattr(module, f"{cls}PrivateKey"),
                   "public": getattr(module, f"{cls}PublicKey"),
                   "oid": oid, "key_size": bits, "category": category}
            for name, cls, oid, bits, category in spec}


# name -> pyca classes, the id-ml-dsa-* / id-alg-ml-kem-* OID, the stored
# key_size (public key bits) and the NIST security category.
ML_DSA = _table(mldsa, (
    ("ML-DSA-44", "MLDSA44", "2.16.840.1.101.3.4.3.17", 1312 * 8, 2),
    ("ML-DSA-65", "MLDSA65", "2.16.840.1.101.3.4.3.18", 1952 * 8, 3),
    ("ML-DSA-87", "MLDSA87", "2.16.840.1.101.3.4.3.19", 2592 * 8, 5),
))
ML_KEM = _table(mlkem, (
    ("ML-KEM-768", "MLKEM768", "2.16.840.1.101.3.4.4.2", 1184 * 8, 3),
    ("ML-KEM-1024", "MLKEM1024", "2.16.840.1.101.3.4.4.3", 1568 * 8, 5),
))

SIGNATURE_TYPES = tuple(ML_DSA)   # CA keys, certificates, CSRs
KEM_TYPES = tuple(ML_KEM)         # directly created end-entity certificates only
ALL_TYPES = SIGNATURE_TYPES + KEM_TYPES
_SPECS = {**ML_DSA, **ML_KEM}
KEY_SIZES = {name: spec["key_size"] for name, spec in _SPECS.items()}

KEM_REFUSAL = ("{key_type} is a key-encapsulation key and cannot sign, so it is only available for "
               "a certificate the CA creates directly — not for a CA, and not for a certificate "
               "request (a request is signed with its own key).")
HSM_REFUSAL = ("{key_type} keys cannot be held in the HSM token (the PKCS#11 module in use has no "
               "mechanism for them: no SoftHSM release up to 2.7.0 implements ML-DSA / ML-KEM); use "
               "the software key backend for this CA.")
# Experimental branch: the module can hold an ML-DSA key, but only one it generated itself.
HSM_IMPORT_REFUSAL = ("An existing {key_type} key cannot be moved into the HSM token: the token needs "
                      "the expanded private key and the cryptography library keeps only the seed. "
                      "The key stays on the software backend; a new CA can be created with its "
                      "{key_type} key in the token.")
PKCS12_REFUSAL = ("PKCS#12 export is not available for {key_type} keys (the cryptography library "
                  "cannot write them into a PKCS#12 bundle); download the certificate and the "
                  "private key as PEM instead.")


def is_pq(key_type):
    return key_type in _SPECS


def is_signature(key_type):
    return key_type in ML_DSA


def is_kem(key_type):
    return key_type in ML_KEM


def generate(key_type):
    """A fresh private key of a post-quantum `key_type` (no size to choose)."""
    return _SPECS[key_type]["private"].generate()


def name_of(key):
    """The key type name for a post-quantum private or public key object,
    None for anything else."""
    for name, spec in _SPECS.items():
        if isinstance(key, (spec["public"], spec["private"])):
            return name
    return None


def hsm_capable(key_type):
    """True for the key types every supported PKCS#11 module holds (the classical
    ones). False for the post-quantum types: ML-KEM never (it cannot sign, so it is
    never a CA key), ML-DSA only when the module in use has the mechanisms — that
    is a property of the token, see `Pkcs11Backend.supports_key_type`."""
    return not is_pq(key_type)


def pkcs12_capable(key_type):
    """False for the algorithms pyca cannot serialise into PKCS#12."""
    return not is_pq(key_type)


# --- Key Usage (RFC 9881 §5, RFC 9935 §5) -----------------------------------------

KU_FIELDS = ("digital_signature", "key_encipherment", "content_commitment",
             "data_encipherment", "key_agreement")
# What an end-entity certificate for the key may assert. ML-DSA: a signature
# usage, and never an encipherment / agreement one. ML-KEM: keyEncipherment
# and nothing else.
_ALLOWED_KU = {"signature": ("digital_signature", "content_commitment"),
               "kem": ("key_encipherment",)}
_DEFAULT_KU = {"signature": ("digital_signature",), "kem": ("key_encipherment",)}


def allowed_key_usages(key_type):
    """The Key Usage names an end-entity certificate for this key type may
    carry, or None when the algorithm does not restrict them."""
    if is_signature(key_type):
        return _ALLOWED_KU["signature"]
    if is_kem(key_type):
        return _ALLOWED_KU["kem"]
    return None


def key_usage(key_type, requested):
    """The Key Usage a certificate for a post-quantum key carries, as the
    explicit five-field dict `cert_service` stores and encodes.

    `requested` is the request's or profile's Key Usage (or None for "the
    default"). The usages the algorithm cannot carry are dropped — an ML-DSA
    certificate never asserts keyEncipherment even under a profile written for
    RSA — and the request is refused when nothing usable remains. Any other
    key type gets `requested` back untouched."""
    allowed = allowed_key_usages(key_type)
    if allowed is None:
        return requested
    kind = "signature" if is_signature(key_type) else "kem"
    if requested:
        # An absent field means what it means to the certificate builder:
        # digitalSignature and keyEncipherment default to on.
        wanted = [f for f in KU_FIELDS
                  if requested.get(f, f in ("digital_signature", "key_encipherment"))]
        kept = [f for f in wanted if f in allowed]
        if not kept:
            if kind == "signature":
                raise ValueError(
                    f"An {key_type} key can only sign: its certificate may carry digitalSignature "
                    "and contentCommitment (nonRepudiation), and the requested Key Usage has "
                    "neither (RFC 9881).")
            raise ValueError(
                f"An {key_type} key can only encapsulate: its certificate carries keyEncipherment "
                "alone, and the requested Key Usage does not include it (RFC 9935).")
    else:
        kept = list(_DEFAULT_KU[kind])
    if kind == "kem":
        kept = ["key_encipherment"]  # "MUST be the only key usage set"
    return {f: (f in kept) for f in KU_FIELDS}


# --- private key import -----------------------------------------------------------

class _Algorithm(core.Sequence):
    _fields = [("algorithm", core.ObjectIdentifier), ("parameters", core.Any, {"optional": True})]


class _PrivateKeyInfo(core.Sequence):
    _fields = [("version", core.Integer), ("algorithm", _Algorithm),
               ("private_key", core.OctetString),
               ("attributes", core.Any, {"implicit": 0, "optional": True}),
               ("public_key", core.Any, {"implicit": 1, "optional": True})]


class _SeedAndExpandedKey(core.Sequence):
    _fields = [("seed", core.OctetString), ("expanded_key", core.OctetString)]


_SEED_BYTES = 32  # ML-DSA: the 32-byte seed xi (FIPS 204)
SEED_FORM_HINT = ("An ML-DSA private key must contain its 32-byte seed (the RFC 9881 `seed` or "
                  "`both` form). OpenSSL converts a key that still has one with: openssl pkey "
                  "-in ca.key -provparam ml-dsa.output_formats=seed-only -out ca-seed.key")
# An encrypted key cannot be looked into, so it has to arrive in the seed form.
# The option belongs on the command that writes the key: OpenSSL re-expands a
# seed-only key it merely re-encodes. The hint starts with the passphrase
# because the failure it follows can also be a wrong passphrase (see
# ca_service._load_import_private_key).
ENCRYPTED_FORM_HINT = ("Check the key passphrase. If it is correct, the key inside is in a form the "
                       "library does not read (algorithm or encoding). An encrypted ML-DSA key has to "
                       "be written in the seed-only form: openssl pkey -in ca.key -provparam "
                       "ml-dsa.output_formats=seed-only -aes256 -out ca-seed.key")


def seed_form(key_pem):
    """Seed-form PKCS#8 PEM for an unencrypted ML-DSA private key that carries
    both the seed and the expanded key — what `openssl genpkey` writes by
    default and pyca does not read. Returns None when `key_pem` is not such a
    key (nothing to convert). Raises ValueError for an ML-DSA key that holds
    the expanded key only: the seed cannot be recovered from it.

    Only the seed is kept; the caller still checks the resulting key against
    the certificate, which covers a seed that does not belong to the expanded
    key next to it."""
    try:
        label, _headers, der = pem.unarmor(key_pem)
        if label != "PRIVATE KEY":   # an encrypted key cannot be looked into
            return None
        info = _PrivateKeyInfo.load(der)
        oid = info["algorithm"]["algorithm"].dotted
        inner = info["private_key"].native
    except Exception:
        return None
    if oid not in {spec["oid"] for spec in ML_DSA.values()} or not inner:
        return None
    if inner[0] == 0x80:      # seed [0] IMPLICIT OCTET STRING — already the form pyca reads
        return None
    if inner[0] == 0x04:      # expandedKey OCTET STRING
        raise ValueError("This ML-DSA private key is stored as the expanded key only, without its "
                         "seed, and cannot be imported. " + SEED_FORM_HINT)
    try:
        seed = _SeedAndExpandedKey.load(inner)["seed"].native
    except Exception:
        return None
    if len(seed) != _SEED_BYTES:
        return None
    converted = _PrivateKeyInfo({
        "version": 0,
        "algorithm": {"algorithm": oid},
        "private_key": bytes([0x80, len(seed)]) + seed,
    }).dump()
    return pem.armor("PRIVATE KEY", converted)
