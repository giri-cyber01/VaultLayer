"""Versioned binary packaging and integrity checks for encrypted file blobs.

Binary blob format (suitable for private Neon Object Storage):
    [ 1 byte  ] format version (0x01)
    [ 12 bytes] AES-256-GCM nonce
    [ N bytes ] AES-256-GCM ciphertext including the 16-byte authentication tag

Layout: ``version || nonce || ciphertext``

The RSA-OAEP ``wrapped_dek`` is NEVER embedded inside the blob; it is carried
separately for storage in PostgreSQL (``file_access.wrapped_dek``).

Note: SHA-256 blob hashing detects accidental corruption or unauthenticated
blob swaps in object storage. It does NOT replace AES-GCM authentication.
Independent of Flask, PostgreSQL, and object storage.
"""

from dataclasses import dataclass
import hashlib
import hmac
import re

from app.crypto.file_encryption import (
    MAX_CIPHERTEXT_BYTES,
    MAX_PLAINTEXT_BYTES,
    NONCE_LENGTH_BYTES,
    TAG_LENGTH_BYTES,
)
from app.crypto.file_workflow import EncryptedFilePackage
from app.crypto.key_wrapping import WRAPPED_DEK_LENGTH_BYTES


BLOB_FORMAT_VERSION = 0x01
BLOB_FORMAT_VERSION_BYTES = bytes([BLOB_FORMAT_VERSION])

HEADER_BYTES = 1 + NONCE_LENGTH_BYTES  # 13 bytes
MIN_CIPHERTEXT_BYTES = TAG_LENGTH_BYTES  # 16 bytes (empty plaintext + GCM tag)
MIN_BLOB_BYTES = HEADER_BYTES + MIN_CIPHERTEXT_BYTES  # 29 bytes
MAX_BLOB_BYTES = HEADER_BYTES + MAX_CIPHERTEXT_BYTES  # 5,242,909 bytes

_SHA256_HEX_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class FilePackagingError(Exception):
    """Safe, generic error raised for file packaging, parsing, or validation failures."""


@dataclass(frozen=True)
class PreparedFileArtifact:
    """Packaged encrypted blob paired with metadata ready for DB/storage layers."""

    blob: bytes
    wrapped_dek: bytes
    original_size_bytes: int
    encrypted_size_bytes: int
    file_hash: str

    def __repr__(self) -> str:
        """Avoid dumping binary blob or wrapped DEK bytes into logs/tracebacks."""
        return (
            f"PreparedFileArtifact(blob=<{len(self.blob)} bytes>, "
            f"wrapped_dek=<{len(self.wrapped_dek)} bytes>, "
            f"original_size_bytes={self.original_size_bytes}, "
            f"encrypted_size_bytes={self.encrypted_size_bytes}, "
            f"file_hash={self.file_hash!r})"
        )


def package_encrypted_file(
    package: EncryptedFilePackage,
    original_size_bytes: int,
) -> PreparedFileArtifact:
    """Build a versioned encrypted blob and prepare storage metadata.

    Args:
        package: EncryptedFilePackage from ``encrypt_file_for_user``.
        original_size_bytes: Plaintext size in bytes (0 .. 5 MiB inclusive).

    Returns:
        PreparedFileArtifact containing the versioned blob, separate
        ``wrapped_dek``, sizes, and lowercase 64-char hex SHA-256 ``file_hash``.

    Raises:
        FilePackagingError: On invalid package, sizes, field lengths, or errors.
    """
    if not isinstance(package, EncryptedFilePackage):
        raise FilePackagingError("Invalid encrypted file package.")
    if isinstance(original_size_bytes, bool) or not isinstance(original_size_bytes, int):
        raise FilePackagingError("Invalid original file size.")
    if not (0 <= original_size_bytes <= MAX_PLAINTEXT_BYTES):
        raise FilePackagingError("Original file size is out of allowed range.")

    if (
        not isinstance(package.ciphertext, bytes)
        or not isinstance(package.nonce, bytes)
        or not isinstance(package.wrapped_dek, bytes)
    ):
        raise FilePackagingError("Invalid encrypted file package.")

    if len(package.nonce) != NONCE_LENGTH_BYTES:
        raise FilePackagingError("Invalid nonce length.")
    if len(package.wrapped_dek) != WRAPPED_DEK_LENGTH_BYTES:
        raise FilePackagingError("Invalid wrapped DEK length.")
    if not (MIN_CIPHERTEXT_BYTES <= len(package.ciphertext) <= MAX_CIPHERTEXT_BYTES):
        raise FilePackagingError("Invalid ciphertext length.")
    if len(package.ciphertext) != original_size_bytes + TAG_LENGTH_BYTES:
        raise FilePackagingError("Ciphertext size does not match original file size.")

    try:
        blob = BLOB_FORMAT_VERSION_BYTES + package.nonce + package.ciphertext
        file_hash = hashlib.sha256(blob).hexdigest()
    except (OSError, MemoryError):
        raise FilePackagingError("Unable to package encrypted file.") from None

    return PreparedFileArtifact(
        blob=blob,
        wrapped_dek=package.wrapped_dek,
        original_size_bytes=original_size_bytes,
        encrypted_size_bytes=len(blob),
        file_hash=file_hash,
    )


def parse_encrypted_file_blob(blob: bytes) -> tuple[bytes, bytes]:
    """Parse a versioned encrypted file blob into ``(ciphertext, nonce)``.

    Does not perform any decryption or authentication.

    Raises:
        FilePackagingError: On invalid type, size bounds, or unsupported version.
    """
    if not isinstance(blob, bytes):
        raise FilePackagingError("Invalid encrypted blob input.")
    if len(blob) < MIN_BLOB_BYTES or len(blob) > MAX_BLOB_BYTES:
        raise FilePackagingError("Invalid encrypted blob length.")

    version = blob[0]
    if version != BLOB_FORMAT_VERSION:
        raise FilePackagingError("Unsupported encrypted blob version.")

    nonce = blob[1:HEADER_BYTES]
    ciphertext = blob[HEADER_BYTES:]
    return ciphertext, nonce


def verify_file_blob_hash(blob: bytes, expected_hash: str) -> bool:
    """Verify a blob's lowercase SHA-256 hex digest using constant-time comparison.

    Does NOT replace AES-GCM authentication.

    Returns:
        True if the SHA-256 digest matches ``expected_hash``, False otherwise.

    Raises:
        FilePackagingError: On invalid input types, oversized blob, or invalid
            hash format.
    """
    if not isinstance(blob, bytes):
        raise FilePackagingError("Invalid encrypted blob input.")
    if len(blob) > MAX_BLOB_BYTES:
        raise FilePackagingError("Invalid encrypted blob length.")
    if not isinstance(expected_hash, str) or not _SHA256_HEX_PATTERN.fullmatch(
        expected_hash
    ):
        raise FilePackagingError("Invalid SHA-256 hash format.")

    try:
        actual_hash = hashlib.sha256(blob).hexdigest()
    except (OSError, MemoryError):
        raise FilePackagingError("Unable to verify encrypted blob hash.") from None

    return hmac.compare_digest(actual_hash, expected_hash)
