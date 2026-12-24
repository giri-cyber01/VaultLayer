"""Secure password hashing and verification using Python stdlib scrypt.

Stored hash format (self-describing, UTF-8 string):
    $scrypt$n=<N>,r=<R>,p=<P>,dklen=<DKLEN>$<salt_b64url>$<hash_b64url>

Binary values (salt and derived key) are encoded with unpadded URL-safe Base64.
No plaintext passwords, salts, or derived keys are logged or printed.
"""

import base64
import binascii
from dataclasses import dataclass
import hashlib
import hmac
import secrets


SCRYPT_ALGORITHM = "scrypt"

# Approved default scrypt parameters (~16 MiB RAM per hash/verify call, safe on
# 512 MiB free-tier hosts while staying resistant to brute-force attacks).
SCRYPT_N = 2**14  # 16384 (CPU/memory cost; must be a power of 2 > 1)
SCRYPT_R = 8      # Block size factor
SCRYPT_P = 1      # Parallelization factor
SCRYPT_DKLEN = 32 # Derived hash length in bytes (256 bits)
SALT_BYTES = 16   # Per-password CSPRNG salt length in bytes (128 bits)

# Input and parsing bounds to protect server resources without truncating inputs.
MAX_PASSWORD_BYTES = 1024
# Comfortably accommodates max supported params + generous salt (e.g., 64+ bytes)
# + 64-byte digest in Base64URL while rejecting oversized strings before parsing.
MAX_ENCODED_HASH_LENGTH = 512
MAX_SCRYPT_N = 2**20
MAX_SCRYPT_R = 32
MAX_SCRYPT_P = 16
MIN_DKLEN_BYTES = 16
MAX_DKLEN_BYTES = 64
MIN_SALT_BYTES = 16
MAX_SCRYPT_MEMORY_BYTES = 128 * 1024 * 1024  # 128 MiB hard ceiling on verify


@dataclass(frozen=True)
class ScryptHashParts:
    """Parsed components of an encoded VaultLayer scrypt password hash."""

    n: int
    r: int
    p: int
    dklen: int
    salt: bytes
    digest: bytes


def _b64url_encode(raw: bytes) -> str:
    """Encode bytes as unpadded URL-safe Base64 ASCII text."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode_strict(encoded: str) -> bytes:
    """Decode unpadded URL-safe Base64 strictly, rejecting non-canonical input."""
    if not encoded or not encoded.isascii() or "=" in encoded:
        raise ValueError("Invalid Base64URL encoding.")
    padding = "=" * (-len(encoded) % 4)
    try:
        decoded = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64URL encoding.") from exc
    if _b64url_encode(decoded) != encoded:
        raise ValueError("Non-canonical Base64URL encoding.")
    return decoded


def _validate_password_for_hashing(password: str) -> bytes:
    """Validate password input strictly without truncating or stripping."""
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    if len(password) == 0:
        raise ValueError("Password must not be empty.")
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > MAX_PASSWORD_BYTES:
        raise ValueError(
            f"Password exceeds maximum allowed length of {MAX_PASSWORD_BYTES} UTF-8 bytes."
        )
    return password_bytes


def _required_scrypt_maxmem(n: int, r: int, p: int) -> int:
    """Compute a safe OpenSSL maxmem limit strictly above scrypt's memory need."""
    # scrypt memory usage is approximately 128 * N * r * p bytes.
    estimated = 128 * n * r * p
    if estimated > MAX_SCRYPT_MEMORY_BYTES:
        raise ValueError("scrypt parameters exceed maximum allowed memory limit.")
    # Add headroom for OpenSSL's internal overhead.
    return max(32 * 1024 * 1024, estimated + 1024 * 1024)


def parse_password_hash(encoded_hash: str) -> ScryptHashParts:
    """Parse and strictly validate a self-describing scrypt hash string."""
    if not isinstance(encoded_hash, str):
        raise ValueError("Encoded password hash must be a string.")
    if len(encoded_hash) > MAX_ENCODED_HASH_LENGTH:
        raise ValueError(
            f"Encoded password hash exceeds maximum allowed length of {MAX_ENCODED_HASH_LENGTH} characters."
        )

    parts = encoded_hash.split("$")
    if len(parts) != 5 or parts[0] != "" or parts[1] != SCRYPT_ALGORITHM:
        raise ValueError("Unsupported or malformed password hash format.")

    params_raw, salt_b64, digest_b64 = parts[2], parts[3], parts[4]
    if not params_raw:
        raise ValueError("Missing scrypt parameters.")

    parsed_params: dict[str, int] = {}
    for item in params_raw.split(","):
        if "=" not in item:
            raise ValueError("Malformed scrypt parameter entry.")
        key, value = item.split("=", 1)
        if key in parsed_params or key not in {"n", "r", "p", "dklen"}:
            raise ValueError("Invalid or duplicate scrypt parameter.")
        if not value.isascii() or not value.isdigit():
            raise ValueError("scrypt parameter values must be positive integers.")
        parsed_params[key] = int(value)

    if set(parsed_params) != {"n", "r", "p", "dklen"}:
        raise ValueError("Incomplete scrypt parameter set.")

    n = parsed_params["n"]
    r = parsed_params["r"]
    p = parsed_params["p"]
    dklen = parsed_params["dklen"]

    if n < 2 or (n & (n - 1)) != 0 or n > MAX_SCRYPT_N:
        raise ValueError("Invalid scrypt cost parameter n.")
    if not (1 <= r <= MAX_SCRYPT_R):
        raise ValueError("Invalid scrypt block size parameter r.")
    if not (1 <= p <= MAX_SCRYPT_P):
        raise ValueError("Invalid scrypt parallelization parameter p.")
    if not (MIN_DKLEN_BYTES <= dklen <= MAX_DKLEN_BYTES):
        raise ValueError("Invalid scrypt derived key length.")

    _required_scrypt_maxmem(n, r, p)

    salt = _b64url_decode_strict(salt_b64)
    digest = _b64url_decode_strict(digest_b64)

    if len(salt) < MIN_SALT_BYTES:
        raise ValueError("Encoded salt is shorter than minimum required length.")
    if len(digest) != dklen:
        raise ValueError("Encoded derived hash length does not match dklen.")

    return ScryptHashParts(n=n, r=r, p=p, dklen=dklen, salt=salt, digest=digest)


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a unique CSPRNG salt.

    Returns a self-describing encoded string ready for storage in PostgreSQL.
    """
    password_bytes = _validate_password_for_hashing(password)
    salt = secrets.token_bytes(SALT_BYTES)
    maxmem = _required_scrypt_maxmem(SCRYPT_N, SCRYPT_R, SCRYPT_P)

    derived = hashlib.scrypt(
        password_bytes,
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=maxmem,
        dklen=SCRYPT_DKLEN,
    )

    params = f"n={SCRYPT_N},r={SCRYPT_R},p={SCRYPT_P},dklen={SCRYPT_DKLEN}"
    return f"${SCRYPT_ALGORITHM}${params}${_b64url_encode(salt)}${_b64url_encode(derived)}"


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify a password against a stored encoded scrypt hash in constant time.

    Returns False for incorrect passwords, invalid inputs, or malformed hashes.
    """
    try:
        password_bytes = _validate_password_for_hashing(password)
        parsed = parse_password_hash(encoded_hash)
        maxmem = _required_scrypt_maxmem(parsed.n, parsed.r, parsed.p)
        candidate = hashlib.scrypt(
            password_bytes,
            salt=parsed.salt,
            n=parsed.n,
            r=parsed.r,
            p=parsed.p,
            maxmem=maxmem,
            dklen=parsed.dklen,
        )
    except (TypeError, ValueError, OSError, MemoryError):
        return False

    return hmac.compare_digest(candidate, parsed.digest)


def needs_rehash(encoded_hash: str) -> bool:
    """Return True if a stored hash is malformed or uses outdated parameters."""
    try:
        parsed = parse_password_hash(encoded_hash)
    except ValueError:
        return True

    return (
        parsed.n != SCRYPT_N
        or parsed.r != SCRYPT_R
        or parsed.p != SCRYPT_P
        or parsed.dklen != SCRYPT_DKLEN
        or len(parsed.salt) < SALT_BYTES
    )
