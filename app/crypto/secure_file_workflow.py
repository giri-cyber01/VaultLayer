"""Integrated VaultLayer workflow for encrypted file blobs and metadata.

Combines the approved cryptographic modules without duplicating crypto logic:
    - ``app.crypto.file_encryption`` (single fresh 32-byte DEK + AES-256-GCM content)
    - ``app.crypto.filename_encryption`` (same DEK, separate fresh nonce + AAD)
    - ``app.crypto.key_wrapping`` (RSA-2048 OAEP-SHA256 DEK wrapping)
    - ``app.crypto.file_workflow`` (``EncryptedFilePackage`` container)
    - ``app.crypto.file_packaging`` (versioned blob + SHA-256 digest)

Never logs sensitive material, never stores plaintext filenames/content or raw
DEKs in the returned artifact. Because Python ``bytes`` are immutable, this
module cannot guarantee secure erasure of key material from heap memory.
"""

from dataclasses import dataclass

from app.crypto.file_encryption import (
    MAX_PLAINTEXT_BYTES,
    FileEncryptionError,
    encrypt_file_data,
    generate_file_dek,
)
from app.crypto.file_packaging import FilePackagingError, package_encrypted_file
from app.crypto.file_workflow import EncryptedFilePackage
from app.crypto.filename_encryption import FilenameEncryptionError, encrypt_filename
from app.crypto.key_wrapping import DEKWrappingError, wrap_dek


class SecureFileWorkflowError(Exception):
    """Safe, generic error raised when preparing a secure file artifact fails."""


@dataclass(frozen=True)
class PreparedSecureFile:
    """Complete encrypted artifact ready for separate DB and object storage."""

    blob: bytes
    wrapped_dek: bytes
    encrypted_filename: bytes
    encrypted_filename_nonce: bytes
    original_size_bytes: int
    encrypted_size_bytes: int
    file_hash: str

    def __repr__(self) -> str:
        """Redact all binary fields to prevent accidental leakage in logs."""
        return (
            f"PreparedSecureFile(blob=<{len(self.blob)} bytes>, "
            f"wrapped_dek=<{len(self.wrapped_dek)} bytes>, "
            f"encrypted_filename=<{len(self.encrypted_filename)} bytes>, "
            f"encrypted_filename_nonce=<{len(self.encrypted_filename_nonce)} bytes>, "
            f"original_size_bytes={self.original_size_bytes}, "
            f"encrypted_size_bytes={self.encrypted_size_bytes}, "
            f"file_hash={self.file_hash!r})"
        )


def prepare_secure_file(
    plaintext: bytes,
    filename: str,
    public_key_pem: bytes,
) -> PreparedSecureFile:
    """Encrypt file content and filename under one fresh DEK and package metadata.

    The single 32-byte DEK is used for:
      1. File-content AES-256-GCM encryption (fresh 12-byte nonce).
      2. Filename AES-256-GCM encryption (separate fresh 12-byte nonce + AAD).
      3. RSA-2048 OAEP-SHA256 wrapping with the recipient's public key.

    Raises:
        SecureFileWorkflowError: On invalid inputs, oversized files, or any
            expected cryptographic/packaging error.
    """
    if not isinstance(plaintext, bytes):
        raise SecureFileWorkflowError("Invalid plaintext input.")
    if not isinstance(filename, str):
        raise SecureFileWorkflowError("Invalid filename input.")
    if not isinstance(public_key_pem, bytes):
        raise SecureFileWorkflowError("Invalid public key input.")
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise SecureFileWorkflowError("File exceeds maximum allowed size.")

    dek: bytes | None = None
    try:
        dek = generate_file_dek()
        # Encrypt filename first via the approved module so invalid filenames fail
        # before encrypting potentially large (up to 5 MiB) file content.
        encrypted_filename, encrypted_filename_nonce = encrypt_filename(filename, dek)
        ciphertext, file_nonce = encrypt_file_data(plaintext, dek)

        if encrypted_filename_nonce == file_nonce:
            raise SecureFileWorkflowError("Unable to prepare secure file.")

        wrapped_dek = wrap_dek(dek, public_key_pem)
        package = EncryptedFilePackage(
            ciphertext=ciphertext,
            nonce=file_nonce,
            wrapped_dek=wrapped_dek,
        )
        artifact = package_encrypted_file(package, len(plaintext))
    except (
        FileEncryptionError,
        FilenameEncryptionError,
        DEKWrappingError,
        FilePackagingError,
        OSError,
        MemoryError,
    ):
        raise SecureFileWorkflowError("Unable to prepare secure file.") from None
    finally:
        # Remove local reference promptly (bytes immutability limits true zeroing).
        del dek

    return PreparedSecureFile(
        blob=artifact.blob,
        wrapped_dek=artifact.wrapped_dek,
        encrypted_filename=encrypted_filename,
        encrypted_filename_nonce=encrypted_filename_nonce,
        original_size_bytes=artifact.original_size_bytes,
        encrypted_size_bytes=artifact.encrypted_size_bytes,
        file_hash=artifact.file_hash,
    )
