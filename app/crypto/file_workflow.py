"""Integrated in-memory hybrid file-encryption workflow for VaultLayer.

Orchestrates ``app.crypto.file_encryption`` (AES-256-GCM) and
``app.crypto.key_wrapping`` (RSA-2048 OAEP-SHA256) into a single workflow.

Note: This module processes plaintext, DEKs, and private keys in memory on the
server side. It does NOT provide zero-knowledge end-to-end encryption.
Never log, print, or persist plaintext data, DEKs, or private keys.
"""

from dataclasses import dataclass

from app.crypto.file_encryption import (
    FileEncryptionError,
    decrypt_file_data,
    encrypt_file_data,
    generate_file_dek,
)
from app.crypto.key_wrapping import DEKWrappingError, unwrap_dek, wrap_dek


class FileWorkflowError(Exception):
    """Safe, generic error raised for file-encryption workflow failures."""


@dataclass(frozen=True)
class EncryptedFilePackage:
    """In-memory container for an encrypted file and its wrapped DEK."""

    ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes

    def __repr__(self) -> str:
        """Avoid dumping ciphertext, nonce, or wrapped DEK bytes into logs."""
        return (
            f"EncryptedFilePackage(ciphertext=<{len(self.ciphertext)} bytes>, "
            f"nonce=<{len(self.nonce)} bytes>, "
            f"wrapped_dek=<{len(self.wrapped_dek)} bytes>)"
        )


def encrypt_file_for_user(
    plaintext: bytes,
    public_key_pem: bytes,
) -> EncryptedFilePackage:
    """Encrypt file bytes with a fresh DEK and wrap the DEK for the recipient.

    Args:
        plaintext: File bytes to encrypt (empty ``bytes`` is valid).
        public_key_pem: Recipient's PEM-encoded RSA-2048 public key.

    Returns:
        EncryptedFilePackage containing ``ciphertext``, ``nonce``, and ``wrapped_dek``.

    Raises:
        FileWorkflowError: On invalid inputs or underlying cryptographic failure.
    """
    if not isinstance(plaintext, bytes):
        raise FileWorkflowError("Invalid plaintext input.")
    if not isinstance(public_key_pem, bytes):
        raise FileWorkflowError("Invalid public key input.")

    dek: bytes | None = None
    try:
        dek = generate_file_dek()
        ciphertext, nonce = encrypt_file_data(plaintext, dek)
        wrapped_dek = wrap_dek(dek, public_key_pem)
    except (FileEncryptionError, DEKWrappingError, OSError, MemoryError):
        raise FileWorkflowError("Unable to encrypt file.") from None
    finally:
        # Drop local reference promptly (immutable bytes cannot guarantee heap zeroing).
        del dek

    return EncryptedFilePackage(
        ciphertext=ciphertext,
        nonce=nonce,
        wrapped_dek=wrapped_dek,
    )


def decrypt_file_for_user(
    package: EncryptedFilePackage,
    private_key_pem: bytes,
) -> bytes:
    """Unwrap a file's DEK and return plaintext only after AES-GCM authentication.

    Args:
        package: EncryptedFilePackage holding ciphertext, nonce, and wrapped_dek.
        private_key_pem: Recipient's unencrypted PEM-encoded RSA-2048 private key.

    Returns:
        Authenticated decrypted plaintext bytes.

    Raises:
        FileWorkflowError: On invalid package/inputs or decryption/auth failure.
    """
    if not isinstance(package, EncryptedFilePackage):
        raise FileWorkflowError("Invalid encrypted file package.")
    if not isinstance(private_key_pem, bytes):
        raise FileWorkflowError("Invalid private key input.")
    if (
        not isinstance(package.ciphertext, bytes)
        or not isinstance(package.nonce, bytes)
        or not isinstance(package.wrapped_dek, bytes)
    ):
        raise FileWorkflowError("Invalid encrypted file package.")

    dek: bytes | None = None
    try:
        dek = unwrap_dek(package.wrapped_dek, private_key_pem)
        return decrypt_file_data(package.ciphertext, package.nonce, dek)
    except (DEKWrappingError, FileEncryptionError, OSError, MemoryError):
        raise FileWorkflowError("Unable to decrypt file.") from None
    finally:
        del dek
