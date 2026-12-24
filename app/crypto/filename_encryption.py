"""AES-256-GCM encryption and decryption for VaultLayer filenames.

Produces binary values directly compatible with PostgreSQL:
    - ``files.encrypted_filename`` (BYTEA: ciphertext || 16-byte GCM tag)
    - ``files.encrypted_filename_nonce`` (BYTEA: exact 12-byte nonce)

Reuses the file's 32-byte DEK with a **separate fresh random 12-byte nonce**
and a fixed domain-separation AAD (``b"VaultLayer:filename:v1"``) so filename
ciphertexts cannot be confused with file-content or private-key ciphertexts.

Never log filenames, DEKs, ciphertext, or decrypted plaintext.
Python bytes are immutable, so this module cannot guarantee secure erasure of
key material or plaintext from memory.
"""

import secrets
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


DEK_LENGTH_BYTES = 32
NONCE_LENGTH_BYTES = 12
TAG_LENGTH_BYTES = 16  # Standard 128-bit GCM authentication tag
MAX_FILENAME_UTF8_BYTES = 255
MIN_ENCRYPTED_FILENAME_BYTES = 1 + TAG_LENGTH_BYTES  # 17 bytes (min 1-byte name + tag)
MAX_ENCRYPTED_FILENAME_BYTES = MAX_FILENAME_UTF8_BYTES + TAG_LENGTH_BYTES  # 271 bytes

# Fixed domain-separation AAD bound to every encrypted filename.
FILENAME_AAD = b"VaultLayer:filename:v1"


class FilenameEncryptionError(Exception):
    """Safe, generic error raised for filename encryption or decryption failures."""


def _require_bytes(value: object, message: str) -> bytes:
    """Strictly require a bytes instance."""
    if not isinstance(value, bytes):
        raise FilenameEncryptionError(message)
    return value


def _validate_dek(dek: object) -> bytes:
    """Validate that DEK is exactly 32 bytes."""
    raw_dek = _require_bytes(dek, "Invalid DEK input.")
    if len(raw_dek) != DEK_LENGTH_BYTES:
        raise FilenameEncryptionError("Invalid DEK length.")
    return raw_dek


def _validate_nonce(nonce: object) -> bytes:
    """Validate that nonce is exactly 12 bytes."""
    raw_nonce = _require_bytes(nonce, "Invalid nonce input.")
    if len(raw_nonce) != NONCE_LENGTH_BYTES:
        raise FilenameEncryptionError("Invalid nonce length.")
    return raw_nonce


def _validate_filename(filename: object) -> bytes:
    """Validate filename rules and return its strict UTF-8 encoding."""
    if not isinstance(filename, str):
        raise FilenameEncryptionError("Invalid filename input.")
    if len(filename) == 0:
        raise FilenameEncryptionError("Filename must not be empty.")
    if filename in (".", ".."):
        raise FilenameEncryptionError("Invalid filename.")

    for ch in filename:
        if ch in ("/", "\\", "\x00") or unicodedata.category(ch) == "Cc":
            raise FilenameEncryptionError("Invalid filename.")

    try:
        encoded = filename.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise FilenameEncryptionError("Invalid filename encoding.") from None

    if len(encoded) == 0 or len(encoded) > MAX_FILENAME_UTF8_BYTES:
        raise FilenameEncryptionError("Filename exceeds maximum allowed length.")

    return encoded


def encrypt_filename(filename: str, dek: bytes) -> tuple[bytes, bytes]:
    """Encrypt a validated UTF-8 filename with AES-256-GCM and a fresh 12-byte nonce.

    Returns:
        Tuple of ``(encrypted_filename, nonce)`` where ``encrypted_filename``
        includes the 16-byte authentication tag.

    Raises:
        FilenameEncryptionError: On invalid filename, DEK, or crypto failure.
    """
    plaintext = _validate_filename(filename)
    raw_dek = _validate_dek(dek)

    try:
        nonce = secrets.token_bytes(NONCE_LENGTH_BYTES)
        encrypted_filename = AESGCM(raw_dek).encrypt(nonce, plaintext, FILENAME_AAD)
    except (ValueError, TypeError, OSError, MemoryError):
        raise FilenameEncryptionError("Unable to encrypt filename.") from None

    return encrypted_filename, nonce


def decrypt_filename(
    encrypted_filename: bytes,
    nonce: bytes,
    dek: bytes,
) -> str:
    """Authenticate, decrypt, decode, and re-validate an encrypted filename.

    Returns:
        Original validated UTF-8 filename string only after AES-GCM
        authentication succeeds.

    Raises:
        FilenameEncryptionError: On invalid inputs, auth failure, wrong DEK,
            invalid UTF-8, or a decrypted filename violating validation rules.
    """
    ciphertext = _require_bytes(encrypted_filename, "Invalid encrypted filename input.")
    if (
        len(ciphertext) < MIN_ENCRYPTED_FILENAME_BYTES
        or len(ciphertext) > MAX_ENCRYPTED_FILENAME_BYTES
    ):
        raise FilenameEncryptionError("Invalid encrypted filename length.")

    raw_nonce = _validate_nonce(nonce)
    raw_dek = _validate_dek(dek)

    try:
        plaintext = AESGCM(raw_dek).decrypt(raw_nonce, ciphertext, FILENAME_AAD)
        decoded = plaintext.decode("utf-8", errors="strict")
    except (InvalidTag, ValueError, TypeError, UnicodeDecodeError, OSError, MemoryError):
        raise FilenameEncryptionError("Unable to decrypt filename.") from None

    # Re-apply the exact same validation rules to authenticated plaintext.
    _validate_filename(decoded)
    return decoded
