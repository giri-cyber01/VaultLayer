"""AES-256-GCM file-content encryption and decryption for VaultLayer.

Independent of Flask, PostgreSQL, and object storage. Uses Python's CSPRNG
(``secrets.token_bytes``) for 32-byte DEKs and fresh 12-byte nonces, and
``cryptography``'s ``AESGCM`` with the standard 128-bit authentication tag.

Never log, print, persist, or expose plaintext, ciphertext, DEKs, or nonces
in error messages.
"""

import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


DEK_LENGTH_BYTES = 32
NONCE_LENGTH_BYTES = 12
TAG_LENGTH_BYTES = 16  # Standard 128-bit GCM authentication tag
MAX_PLAINTEXT_BYTES = 5 * 1024 * 1024  # 5 MiB approved VaultLayer limit
MAX_CIPHERTEXT_BYTES = MAX_PLAINTEXT_BYTES + TAG_LENGTH_BYTES


class FileEncryptionError(Exception):
    """Safe, generic error raised for file encryption or decryption failures."""


def _require_bytes(value: object, message: str) -> bytes:
    """Strictly require a bytes instance."""
    if not isinstance(value, bytes):
        raise FileEncryptionError(message)
    return value


def _validate_dek(dek: object) -> bytes:
    """Validate that DEK is exactly 32 bytes."""
    raw_dek = _require_bytes(dek, "Invalid DEK input.")
    if len(raw_dek) != DEK_LENGTH_BYTES:
        raise FileEncryptionError("Invalid DEK length.")
    return raw_dek


def _validate_nonce(nonce: object) -> bytes:
    """Validate that nonce is exactly 12 bytes."""
    raw_nonce = _require_bytes(nonce, "Invalid nonce input.")
    if len(raw_nonce) != NONCE_LENGTH_BYTES:
        raise FileEncryptionError("Invalid nonce length.")
    return raw_nonce


def generate_file_dek() -> bytes:
    """Generate a cryptographically secure random 32-byte AES-256 DEK."""
    try:
        dek = secrets.token_bytes(DEK_LENGTH_BYTES)
    except (OSError, MemoryError):
        raise FileEncryptionError("Unable to generate DEK.") from None

    if len(dek) != DEK_LENGTH_BYTES:
        raise FileEncryptionError("Unable to generate DEK.")
    return dek


def encrypt_file_data(plaintext: bytes, dek: bytes) -> tuple[bytes, bytes]:
    """Encrypt file bytes with AES-256-GCM using a fresh random 12-byte nonce.

    Empty plaintext (``b""``) is valid and produces a 16-byte GCM tag.

    Returns:
        Tuple of ``(ciphertext, nonce)`` where ``ciphertext`` includes the
        16-byte (128-bit) GCM authentication tag.
    """
    data = _require_bytes(plaintext, "Invalid plaintext input.")
    if len(data) > MAX_PLAINTEXT_BYTES:
        raise FileEncryptionError("Plaintext exceeds maximum allowed size.")

    raw_dek = _validate_dek(dek)

    try:
        nonce = secrets.token_bytes(NONCE_LENGTH_BYTES)
        ciphertext = AESGCM(raw_dek).encrypt(nonce, data, associated_data=None)
    except (ValueError, TypeError, OSError, MemoryError):
        raise FileEncryptionError("Unable to encrypt file data.") from None

    return ciphertext, nonce


def decrypt_file_data(ciphertext: bytes, nonce: bytes, dek: bytes) -> bytes:
    """Authenticate and decrypt AES-256-GCM file ciphertext.

    Raises:
        FileEncryptionError: On invalid types/lengths, authentication failure,
            wrong DEK, modified nonce/ciphertext, or backend resource failure.
    """
    data = _require_bytes(ciphertext, "Invalid ciphertext input.")
    if len(data) < TAG_LENGTH_BYTES or len(data) > MAX_CIPHERTEXT_BYTES:
        raise FileEncryptionError("Invalid ciphertext length.")

    raw_nonce = _validate_nonce(nonce)
    raw_dek = _validate_dek(dek)

    try:
        return AESGCM(raw_dek).decrypt(raw_nonce, data, associated_data=None)
    except (InvalidTag, ValueError, TypeError, OSError, MemoryError):
        raise FileEncryptionError("Unable to decrypt file data.") from None
