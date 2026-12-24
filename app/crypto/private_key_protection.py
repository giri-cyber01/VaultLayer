"""Password-based encryption and decryption for RSA private-key PEM bytes.

Uses Python's stdlib ``hashlib.scrypt`` to derive an ephemeral 256-bit key
encryption key (KEK) from the user's password and a fresh random 16-byte salt,
then protects the private-key PEM using ``AES-256-GCM`` with a fresh 12-byte
nonce. The salt generated here is independent from password-hashing salts in
``app/crypto/passwords.py``.

Versioned binary output format (suitable for PostgreSQL ``BYTEA`` storage):
    [1 byte ] format version (0x01)
    [16 bytes] random scrypt salt
    [12 bytes] random AES-256-GCM nonce
    [N bytes ] AES-256-GCM ciphertext || 16-byte authentication tag

The version byte and salt (bytes 0..16) are passed as AES-GCM Associated
Authenticated Data (AAD) so any modification to header fields, nonce, or
ciphertext causes authentication to fail.

Never log, print, or persist plaintext private keys or derived KEKs.
"""

import hashlib
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


FORMAT_VERSION = 0x01
FORMAT_VERSION_BYTES = bytes([FORMAT_VERSION])

# Explicit scrypt KDF parameters (~16 MiB RAM per call, safe on 512 MiB hosts).
SCRYPT_N = 2**14  # 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32  # 256-bit AES key
SCRYPT_SALT_BYTES = 16
SCRYPT_MAXMEM = 32 * 1024 * 1024  # 32 MiB (headroom above ~16 MiB required)

# AES-256-GCM framing constants.
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
HEADER_BYTES = 1 + SCRYPT_SALT_BYTES + GCM_NONCE_BYTES  # 29 bytes

# Strict input bounds checked BEFORE expensive scrypt key derivation.
MAX_PASSWORD_BYTES = 1024
MAX_PRIVATE_KEY_PEM_BYTES = 16 * 1024  # 16 KiB (RSA-2048 PKCS#8 PEM is ~1.7 KiB)
MIN_ENCRYPTED_DATA_BYTES = HEADER_BYTES + 1 + GCM_TAG_BYTES  # 46 bytes
MAX_ENCRYPTED_DATA_BYTES = HEADER_BYTES + MAX_PRIVATE_KEY_PEM_BYTES + GCM_TAG_BYTES


class PrivateKeyDecryptionError(ValueError):
    """Raised when decryption fails due to a wrong password or tampered data."""


def _validate_password(password: str) -> bytes:
    """Validate password strictly without stripping or truncating."""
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


def _derive_kek(password_bytes: bytes, salt: bytes) -> bytes:
    """Derive a 32-byte AES-256 KEK from password bytes and an independent salt."""
    return hashlib.scrypt(
        password_bytes,
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_DKLEN,
    )


def encrypt_private_key(private_key_pem: bytes, password: str) -> bytes:
    """Encrypt RSA private-key PEM bytes using a password-derived AES-256-GCM key.

    Args:
        private_key_pem: Non-empty private-key PEM bytes (max 16 KiB).
        password: Non-empty user password string (max 1024 UTF-8 bytes).

    Returns:
        Versioned binary envelope: version || salt || nonce || ciphertext+tag.
    """
    if not isinstance(private_key_pem, (bytes, bytearray)):
        raise TypeError("private_key_pem must be bytes.")
    pem_bytes = bytes(private_key_pem)
    if len(pem_bytes) == 0:
        raise ValueError("private_key_pem must not be empty.")
    if len(pem_bytes) > MAX_PRIVATE_KEY_PEM_BYTES:
        raise ValueError(
            f"private_key_pem exceeds maximum allowed size of {MAX_PRIVATE_KEY_PEM_BYTES} bytes."
        )

    password_bytes = _validate_password(password)

    salt = secrets.token_bytes(SCRYPT_SALT_BYTES)
    nonce = secrets.token_bytes(GCM_NONCE_BYTES)
    kek = _derive_kek(password_bytes, salt)
    aad = FORMAT_VERSION_BYTES + salt

    try:
        ciphertext_with_tag = AESGCM(kek).encrypt(nonce, pem_bytes, aad)
    finally:
        # Remove local reference promptly (Python bytes are immutable, so this
        # does not guarantee secure zeroing of heap memory).
        del kek

    return FORMAT_VERSION_BYTES + salt + nonce + ciphertext_with_tag


def decrypt_private_key(encrypted_data: bytes, password: str) -> bytes:
    """Decrypt a versioned encrypted RSA private-key envelope.

    Validates types, length bounds, and format version BEFORE running scrypt.

    Args:
        encrypted_data: Versioned binary envelope from ``encrypt_private_key``.
        password: User password string used during encryption.

    Returns:
        Decrypted private-key PEM bytes.

    Raises:
        TypeError: If input types are invalid.
        ValueError: If password or envelope framing/version is invalid.
        PrivateKeyDecryptionError: If password is incorrect or data is tampered.
    """
    if not isinstance(encrypted_data, (bytes, bytearray)):
        raise TypeError("encrypted_data must be bytes.")
    blob = bytes(encrypted_data)
    if len(blob) < MIN_ENCRYPTED_DATA_BYTES:
        raise ValueError("encrypted_data is too short to be valid.")
    if len(blob) > MAX_ENCRYPTED_DATA_BYTES:
        raise ValueError(
            f"encrypted_data exceeds maximum allowed size of {MAX_ENCRYPTED_DATA_BYTES} bytes."
        )

    version = blob[0]
    if version != FORMAT_VERSION:
        raise ValueError(f"Unsupported private-key envelope version: {version:#x}.")

    password_bytes = _validate_password(password)

    salt_start = 1
    salt_end = salt_start + SCRYPT_SALT_BYTES
    nonce_end = salt_end + GCM_NONCE_BYTES

    salt = blob[salt_start:salt_end]
    nonce = blob[salt_end:nonce_end]
    ciphertext_with_tag = blob[nonce_end:]
    aad = blob[:salt_end]

    try:
        kek = _derive_kek(password_bytes, salt)
    except (OSError, MemoryError):
        raise PrivateKeyDecryptionError(
            "Unable to decrypt private key safely."
        ) from None

    try:
        return AESGCM(kek).decrypt(nonce, ciphertext_with_tag, aad)
    except (InvalidTag, OSError, MemoryError):
        raise PrivateKeyDecryptionError(
            "Unable to decrypt private key: invalid password or corrupted data."
        ) from None
    finally:
        del kek
