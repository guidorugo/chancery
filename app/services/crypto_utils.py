import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

from . import pqc


SALT_SIZE = 16
PBKDF2_ITERATIONS = 600_000

# --- key algorithms (F5, 2.20.0) ------------------------------------------------
#
# The key types Chancery generates and accepts, everywhere (CA, certificate,
# CSR, import, profiles). RSA and the three NIST curves as before; Ed25519 and
# Ed448 are deliberate additions (assessment G4-3): they sign with EdDSA and no
# separate hash (`hash_for_key` returns None, which is what pyca expects).
# Anything else — DSA, other curves, unknown algorithms — is refused at every
# entry point instead of being carried along as key_type "Unknown".
#
# Post-quantum (F23, 3.9.0, `services.pqc`): ML-DSA-44/65/87 are signature
# keys and join KEY_TYPES; like the Edwards curves they have no size to choose
# and no separate digest. ML-KEM-768/1024 cannot sign, so they are a separate
# list that only direct certificate creation accepts (`kem=True`).
CLASSICAL_KEY_TYPES = ("RSA", "EC", "ED25519", "ED448")
KEY_TYPES = CLASSICAL_KEY_TYPES + pqc.SIGNATURE_TYPES    # CA keys, certificates, CSRs
KEM_KEY_TYPES = pqc.KEM_TYPES                            # directly created certificates only
CERTIFICATE_KEY_TYPES = KEY_TYPES + KEM_KEY_TYPES
EC_SIZES = (256, 384, 521)
# The `key_size` stored for an Edwards key (the column is NOT NULL): the key's
# bit length, fixed per algorithm.
ED_KEY_SIZES = {"ED25519": 256, "ED448": 456}
_EC_CURVES = {256: ec.SECP256R1, 384: ec.SECP384R1, 521: ec.SECP521R1}
_ED_PRIVATE = {"ED25519": ed25519.Ed25519PrivateKey, "ED448": ed448.Ed448PrivateKey}
_ED_PUBLIC = {ed25519.Ed25519PublicKey: "ED25519", ed448.Ed448PublicKey: "ED448"}


def generate_key(key_type, key_size=None, *, kem=False):
    """Generate a private key of `key_type` after the key policy check (B5).
    `key_size` is bits for RSA, the curve size for EC, and ignored for the
    Edwards curves and the post-quantum algorithms (nothing to choose).
    An ML-KEM key is only generated for a caller that says `kem=True` — it
    cannot sign, so only direct certificate creation and its re-key ask."""
    from .policy import enforce_key_strength
    enforce_key_strength(key_type, key_size, kem=kem)
    if key_type == "RSA":
        return rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    if key_type == "EC":
        return ec.generate_private_key(_EC_CURVES[key_size]())
    if key_type in _ED_PRIVATE:
        return _ED_PRIVATE[key_type].generate()
    if pqc.is_pq(key_type):
        return pqc.generate(key_type)
    raise ValueError(f"Unsupported key type: {key_type}")


def key_info(public_key):
    """(key_type, key_size) for a public (or private) key object, as stored on
    CAs and certificates. Raises ValueError for an algorithm Chancery does not
    support (G4-3) instead of returning "Unknown"."""
    if hasattr(public_key, "public_key") and not hasattr(public_key, "public_bytes"):
        public_key = public_key.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.curve.key_size
    for cls, name in _ED_PUBLIC.items():
        if isinstance(public_key, cls):
            return name, ED_KEY_SIZES[name]
    pq_name = pqc.name_of(public_key)
    if pq_name is not None:
        return pq_name, pqc.KEY_SIZES[pq_name]
    from .policy import UNSUPPORTED_KEY_ALGORITHM
    raise ValueError(UNSUPPORTED_KEY_ALGORITHM)


def key_display(key_type, key_size):
    """How a stored key is shown: "RSA 2048", "EC 384", "ED25519 256" — and
    just the name for a post-quantum key, whose parameter set is in it."""
    if pqc.is_pq(key_type):
        return key_type
    return f"{key_type} {key_size}"


def is_ed_key(key):
    """True for an Ed25519/Ed448 private or public key."""
    return isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey,
                            ed448.Ed448PrivateKey, ed448.Ed448PublicKey))


def signs_without_digest(key):
    """True for a key whose signature takes no separate hash: EdDSA and
    ML-DSA sign the message itself."""
    return is_ed_key(key) or pqc.name_of(key) is not None


# F6: digest names accepted by RSA_SIGNATURE_HASH, and the per-curve mapping
# used under SIGNATURE_HASH_POLICY=match-curve.
HASH_ALGORITHMS = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
SIGNATURE_HASH_POLICIES = ("legacy", "match-curve")
_CURVE_HASH = {256: "sha256", 384: "sha384", 521: "sha512"}


def _signature_hash_config():
    try:
        from flask import current_app
        return (current_app.config.get("SIGNATURE_HASH_POLICY", "legacy"),
                current_app.config.get("RSA_SIGNATURE_HASH", "sha256"))
    except RuntimeError:
        return "legacy", "sha256"  # outside an app context: today's behaviour


def signature_hash_name(key_type, key_size):
    """The digest NAME ("sha256"/"sha384"/"sha512") a signature by a key of
    this type/size gets under the configured policy, or None for the Edwards
    curves and ML-DSA. Keyed on the stored columns so it also works while a
    root CA is being self-signed (no certificate yet)."""
    if key_type in ED_KEY_SIZES or pqc.is_pq(key_type):
        return None
    policy, rsa_hash = _signature_hash_config()
    if policy != "match-curve":
        return "sha256"
    if key_type == "RSA":
        return rsa_hash if rsa_hash in HASH_ALGORITHMS else "sha256"
    return _CURVE_HASH.get(key_size, "sha256")


def hash_for_key_params(key_type, key_size):
    """pyca hash instance (or None) for `signature_hash_name`."""
    name = signature_hash_name(key_type, key_size)
    return None if name is None else HASH_ALGORITHMS[name]()


def hash_for_key(key):
    """The digest to pass to a pyca `sign()` for this key: None for the
    Edwards curves and ML-DSA (both sign the message itself, and pyca refuses
    a digest for them); otherwise SHA-256, or the curve-matched / configured
    digest under SIGNATURE_HASH_POLICY=match-curve (F6)."""
    if signs_without_digest(key):
        return None
    return hash_for_key_params(*key_info(key))


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def encrypt_private_key(private_key, passphrase: str) -> bytes:
    if isinstance(private_key, bytes):
        key_pem = private_key
    else:
        key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    salt = os.urandom(SALT_SIZE)
    fernet_key = _derive_key(passphrase, salt)
    f = Fernet(fernet_key)
    encrypted = f.encrypt(key_pem)
    return salt + encrypted


def decrypt_private_key(encrypted_data: bytes, passphrase: str):
    salt = encrypted_data[:SALT_SIZE]
    token = encrypted_data[SALT_SIZE:]
    fernet_key = _derive_key(passphrase, salt)
    f = Fernet(fernet_key)
    key_pem = f.decrypt(token)
    return serialization.load_pem_private_key(key_pem, password=None)


class StoredKeyNotDecrypted(InvalidToken):
    """A stored key did not open under the passphrase in use — a known state
    of a deployment (a key left under an earlier passphrase), not an accident.

    pyca's InvalidToken carries no text — `str()` of it is empty — so every
    audit detail, warning and log line built from the exception said nothing
    about the cause (until 3.11.0). The subclasses say which key and what to
    do about it, and they are still an InvalidToken for whoever catches that."""

    def __init__(self, ca_id, text):
        self.ca_id = ca_id
        super().__init__(text)


class CaKeyNotDecrypted(StoredKeyNotDecrypted):
    """A CA's stored private key did not open. Raised by the software key
    backend, the one place that loads a CA key to sign with it."""

    def __init__(self, ca_id=None):
        which = f"CA {ca_id}" if ca_id is not None else "this CA"
        super().__init__(ca_id, (
            f"the private key of {which} could not be decrypted with the running MASTER_PASSPHRASE "
            "(`flask keys check-passphrase --all` lists every stored key it does not open)"))


class ResponderKeyNotDecrypted(StoredKeyNotDecrypted):
    """The key of a CA's delegated OCSP responder did not open (3.11.2). The CA
    key may be fine — OCSP then answers with it — and a forced rotation, which
    issues a responder with a new key, ends the state."""

    def __init__(self, ca_id=None):
        which = f"CA {ca_id}" if ca_id is not None else "this CA"
        option = f" --ca-id {ca_id}" if ca_id is not None else ""
        super().__init__(ca_id, (
            f"the OCSP responder key of {which} could not be decrypted with the running MASTER_PASSPHRASE "
            f"(`flask ocsp rotate-responders{option} --force` issues a new responder)"))


class CertificateKeyNotDecrypted(StoredKeyNotDecrypted):
    """The escrowed private key of a certificate did not open (3.11.3). Nothing
    signs with such a key; it is read where it is exported."""

    def __init__(self, certificate_id=None):
        self.certificate_id = certificate_id
        which = f"certificate {certificate_id}" if certificate_id is not None else "this certificate"
        super().__init__(None, (
            f"the private key of {which} could not be decrypted with the running MASTER_PASSPHRASE "
            "(`flask keys check-passphrase --all` lists every stored key it does not open)"))


def failure_reason(exc) -> str:
    """Why something failed, as one line that is never empty — for an audit
    detail, a log line or a message shown to an administrator.

    An exception that explains itself (StoredKeyNotDecrypted) is quoted as it
    is. Anything else gets its class in front: many exceptions carry no text
    at all (pyca's InvalidToken, python-pkcs11's NoSuchKey) and some only a
    fragment (KeyError), so `str(exc)` alone left reports empty."""
    if isinstance(exc, StoredKeyNotDecrypted):
        text = str(exc)
    else:
        text = f"{type(exc).__name__}: {exc}"
    return " ".join(text.split()).rstrip(": ")


def log_failure(logger, message, *args, exc):
    """Log a failure by the rule for reports: `message: reason` at ERROR, as
    one line when the cause is a stored key that does not open — a known
    state, and the reason says what to do — and with the traceback for
    anything else, because that is unexpected."""
    logger.error(message + ": %s", *args, failure_reason(exc),
                 exc_info=None if isinstance(exc, StoredKeyNotDecrypted) else exc)


def decrypt_ca_key(ca, passphrase: str):
    """The private key of a software CA — or CaKeyNotDecrypted, which names the
    CA and says where to look, when the passphrase does not open it (pyca's
    own InvalidToken has no text at all; `from None` because the original adds
    a second traceback and nothing else).

    Every reader of a CA key goes through here: the software key backend, to
    sign, and since 3.11.3 the two exports and the move into the HSM token,
    which used to decrypt on their own and failed with the bare exception."""
    try:
        return decrypt_private_key(ca.private_key_enc, passphrase)
    except InvalidToken:
        raise CaKeyNotDecrypted(getattr(ca, "id", None)) from None


def decrypt_certificate_key(certificate, passphrase: str):
    """The escrowed private key of a certificate, or CertificateKeyNotDecrypted
    (3.11.3) — for the key download and the PKCS#12 export."""
    try:
        return decrypt_private_key(certificate.private_key_enc, passphrase)
    except InvalidToken:
        raise CertificateKeyNotDecrypted(getattr(certificate, "id", None)) from None


def decrypt_payload(encrypted_data: bytes, passphrase: str) -> bytes:
    """Raw Fernet payload (key PEM or secret bytes) under `passphrase`. Raises
    cryptography.fernet.InvalidToken on a wrong passphrase or corrupt data."""
    salt = encrypted_data[:SALT_SIZE]
    token = encrypted_data[SALT_SIZE:]
    return Fernet(_derive_key(passphrase, salt)).decrypt(token)


def can_decrypt(encrypted_data: bytes, passphrase: str) -> bool:
    try:
        decrypt_payload(encrypted_data, passphrase)
        return True
    except (InvalidToken, ValueError, TypeError):
        return False


def rewrap(encrypted_data: bytes, old_passphrase: str, new_passphrase: str) -> bytes:
    """Re-encrypt a blob under a new passphrase with a fresh salt (F18). The
    payload is untouched, so it works for keys and secrets alike."""
    payload = decrypt_payload(encrypted_data, old_passphrase)
    salt = os.urandom(SALT_SIZE)
    return salt + Fernet(_derive_key(new_passphrase, salt)).encrypt(payload)


def encrypt_secret(plaintext: str, passphrase: str) -> bytes:
    """Encrypt an arbitrary secret string (same salt+Fernet format as keys)."""
    salt = os.urandom(SALT_SIZE)
    f = Fernet(_derive_key(passphrase, salt))
    return salt + f.encrypt(plaintext.encode("utf-8"))


def decrypt_secret(encrypted_data: bytes, passphrase: str) -> str:
    salt = encrypted_data[:SALT_SIZE]
    token = encrypted_data[SALT_SIZE:]
    f = Fernet(_derive_key(passphrase, salt))
    return f.decrypt(token).decode("utf-8")
