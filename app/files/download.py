"""Authenticated encrypted file download and decryption service for VaultLayer.

Orchestrates existing approved modules without duplicating crypto or SQL:
    - ``app.models.file_repository.get_authorized_download_record`` (enforces
      active ``file_access`` AND active ``access_policies`` owner/download)
    - ``app.auth.authentication.authenticate_user`` (scrypt password check,
      private-key decryption, RSA-2048 keypair correspondence check)
    - ``app.storage.s3_storage.S3ObjectStorage.get_object`` (size-bounded fetch
      using DB-stored ``object_key`` only)
    - ``app.crypto.file_packaging.verify_file_blob_hash`` & ``parse_encrypted_file_blob``
    - ``app.crypto.key_wrapping.unwrap_dek`` (RSA-2048 OAEP-SHA256)
    - ``app.crypto.filename_encryption.decrypt_filename`` (AES-256-GCM + AAD)
    - ``app.crypto.file_encryption.decrypt_file_data`` (AES-256-GCM)

Security notes:
    - Passwords, decrypted private keys, DEKs, and plaintext NEVER enter Flask
      sessions, URLs, logs, database tables, or disk files.
    - Nonexistent files and unauthorized requests raise the exact same generic
      ``FileNotFoundOrDeniedError`` so file existence is never leaked.
    - Because Python ``bytes`` and ``str`` are immutable, dropping local
      references cannot guarantee secure erasure from heap memory.
"""

from dataclasses import dataclass
from uuid import UUID

import psycopg

from app.auth.authentication import (
    AuthenticationError,
    InvalidCredentialsError,
    authenticate_user,
)
from app.crypto.file_encryption import (
    MAX_PLAINTEXT_BYTES,
    FileEncryptionError,
    decrypt_file_data,
)
from app.crypto.file_packaging import (
    MAX_BLOB_BYTES,
    MIN_BLOB_BYTES,
    FilePackagingError,
    parse_encrypted_file_blob,
    verify_file_blob_hash,
)
from app.crypto.filename_encryption import (
    FilenameEncryptionError,
    decrypt_filename,
)
from app.crypto.key_wrapping import DEKWrappingError, unwrap_dek
from app.models.file_repository import (
    FileRepositoryError,
    get_authorized_download_record,
    list_accessible_files,
)
from app.storage.s3_storage import (
    ObjectNotFoundError,
    ObjectStorageBackend,
    ObjectStorageConfigError,
    ObjectStorageError,
    ObjectTooLargeError,
    get_object_storage,
)


GENERIC_NOT_FOUND_MESSAGE = "File not found or you do not have permission to access it."
GENERIC_AUTH_ERROR_MESSAGE = "Invalid password. Please try again."
GENERIC_INTEGRITY_ERROR_MESSAGE = (
    "File integrity verification failed. Download was blocked."
)


class FileDownloadError(Exception):
    """Safe, generic error raised when an encrypted file download fails."""


class FileNotFoundOrDeniedError(FileDownloadError):
    """Raised identically for missing files, invalid IDs, or unauthorized users."""


class DownloadAuthenticationError(FileDownloadError):
    """Raised when password confirmation fails or account identity mismatches."""


class DownloadStorageUnavailableError(FileDownloadError):
    """Raised when private object storage is unconfigured or unavailable."""


class DownloadObjectMissingError(FileDownloadError):
    """Raised when an authorized file's encrypted blob is missing from storage."""


class DownloadIntegrityError(FileDownloadError):
    """Raised when blob size, SHA-256 hash, DEK wrap, or AES-GCM auth fails."""


@dataclass(frozen=True)
class DownloadResult:
    """In-memory authenticated download result (redacted from logs/tracebacks)."""

    file_id: UUID
    filename: str
    plaintext: bytes
    size_bytes: int

    def __repr__(self) -> str:
        """Redact decrypted filename and plaintext bytes."""
        return (
            f"DownloadResult(file_id={self.file_id!r}, "
            "filename=<REDACTED>, "
            f"plaintext=<{len(self.plaintext)} bytes>, "
            f"size_bytes={self.size_bytes})"
        )


@dataclass(frozen=True)
class DashboardFileItem:
    """Safe metadata prepared for display on the authenticated dashboard."""

    id: str
    short_id: str
    original_size_display: str
    encrypted_size_display: str
    uploaded_at_display: str
    permission: str
    is_owner: bool


def format_byte_size(num_bytes: int) -> str:
    """Format a non-negative byte count into a human-readable string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 * 1024):.2f} MiB"


def get_dashboard_file_items(
    user_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> list[DashboardFileItem]:
    """Return safe dashboard file summaries for ``user_id``.

    Filenames remain encrypted in PostgreSQL until the user confirms their
    password during download, so plaintext filenames are intentionally absent.
    """
    records = list_accessible_files(user_id, conn=conn)
    return [
        DashboardFileItem(
            id=str(rec.id),
            short_id=str(rec.id)[:8],
            original_size_display=format_byte_size(rec.original_size_bytes),
            encrypted_size_display=format_byte_size(rec.encrypted_size_bytes),
            uploaded_at_display=rec.created_at.strftime("%Y-%m-%d %H:%M UTC"),
            permission=rec.permission,
            is_owner=rec.is_owner,
        )
        for rec in records
    ]


def _parse_uuid(value: object) -> UUID | None:
    if isinstance(value, UUID):
        return value
    if isinstance(value, str):
        try:
            return UUID(value)
        except ValueError:
            return None
    return None


def download_encrypted_file(
    *,
    file_id: UUID | str,
    user_id: UUID | str,
    email: str,
    password: str,
    storage: ObjectStorageBackend | None = None,
    conn: psycopg.Connection | None = None,
) -> DownloadResult:
    """Authorize, confirm password, verify integrity, and decrypt a stored file.

    Raises:
        FileNotFoundOrDeniedError: File does not exist, ID is invalid, or the
            user lacks active ``file_access`` + ``owner``/``download`` policy.
        DownloadAuthenticationError: Password confirmation failed or session
            identity did not match the authenticated account.
        DownloadStorageUnavailableError: S3 storage is unconfigured or failing.
        DownloadObjectMissingError: Storage object referenced by DB is missing.
        DownloadIntegrityError: Size, SHA-256, packaging, DEK unwrap, filename
            decryption, or AES-GCM authentication check failed.
        FileDownloadError: Unexpected database or authentication backend failure.
    """
    fid = _parse_uuid(file_id)
    uid = _parse_uuid(user_id)
    if fid is None or uid is None:
        raise FileNotFoundOrDeniedError(GENERIC_NOT_FOUND_MESSAGE)

    if not isinstance(email, str) or not email.strip():
        raise DownloadAuthenticationError(GENERIC_AUTH_ERROR_MESSAGE)
    if not isinstance(password, str) or len(password) == 0:
        raise DownloadAuthenticationError(GENERIC_AUTH_ERROR_MESSAGE)

    # 1. Verify active DB authorization BEFORE expensive scrypt or S3 calls.
    #    Identical failure for missing files and unauthorized users prevents probing.
    try:
        record = get_authorized_download_record(fid, uid, conn=conn)
    except (FileRepositoryError, ValueError):
        raise FileDownloadError("Unable to complete file download.") from None

    if record is None:
        raise FileNotFoundOrDeniedError(GENERIC_NOT_FOUND_MESSAGE)

    if (
        record.encrypted_size_bytes < MIN_BLOB_BYTES
        or record.encrypted_size_bytes > MAX_BLOB_BYTES
        or record.original_size_bytes < 0
        or record.original_size_bytes > MAX_PLAINTEXT_BYTES
    ):
        raise DownloadIntegrityError(GENERIC_INTEGRITY_ERROR_MESSAGE)

    # 2. Confirm password and unlock the user's RSA-2048 private key in memory.
    auth_result = None
    private_key_pem: bytes | None = None
    blob: bytes | None = None
    ciphertext: bytes | None = None
    dek: bytes | None = None

    try:
        try:
            auth_result = authenticate_user(email=email, password=password, conn=conn)
        except InvalidCredentialsError:
            raise DownloadAuthenticationError(GENERIC_AUTH_ERROR_MESSAGE) from None
        except AuthenticationError:
            raise FileDownloadError("Unable to verify your password right now.") from None

        if auth_result.user.id != uid:
            raise DownloadAuthenticationError(GENERIC_AUTH_ERROR_MESSAGE)

        private_key_pem = auth_result.private_key_pem

        # 3. Resolve private object storage and fetch blob using trusted DB object_key.
        try:
            backend = storage if storage is not None else get_object_storage()
        except ObjectStorageConfigError:
            raise DownloadStorageUnavailableError(
                "Cloud object storage is not configured yet."
            ) from None
        except ObjectStorageError:
            raise DownloadStorageUnavailableError(
                "Cloud object storage is currently unavailable."
            ) from None

        try:
            blob = backend.get_object(record.object_key, max_bytes=MAX_BLOB_BYTES)
        except ObjectNotFoundError:
            raise DownloadObjectMissingError(
                "The encrypted file could not be retrieved from storage."
            ) from None
        except ObjectTooLargeError:
            raise DownloadIntegrityError(GENERIC_INTEGRITY_ERROR_MESSAGE) from None
        except ObjectStorageError:
            raise DownloadStorageUnavailableError(
                "Unable to retrieve encrypted file right now. Please try again later."
            ) from None

        # 4. Verify blob length and SHA-256 digest BEFORE any decryption.
        if len(blob) != record.encrypted_size_bytes:
            raise DownloadIntegrityError(GENERIC_INTEGRITY_ERROR_MESSAGE)

        try:
            hash_matches = verify_file_blob_hash(blob, record.file_hash)
        except FilePackagingError:
            raise DownloadIntegrityError(GENERIC_INTEGRITY_ERROR_MESSAGE) from None

        if not hash_matches:
            raise DownloadIntegrityError(GENERIC_INTEGRITY_ERROR_MESSAGE)

        # 5. Parse blob, unwrap DEK, decrypt & authenticate filename and content.
        try:
            ciphertext, file_nonce = parse_encrypted_file_blob(blob)
            dek = unwrap_dek(record.wrapped_dek, private_key_pem)
            filename = decrypt_filename(
                record.encrypted_filename,
                record.encrypted_filename_nonce,
                dek,
            )
            plaintext = decrypt_file_data(ciphertext, file_nonce, dek)
        except (
            FilePackagingError,
            DEKWrappingError,
            FilenameEncryptionError,
            FileEncryptionError,
            OSError,
            MemoryError,
        ):
            raise DownloadIntegrityError(GENERIC_INTEGRITY_ERROR_MESSAGE) from None

        if len(plaintext) != record.original_size_bytes:
            raise DownloadIntegrityError(GENERIC_INTEGRITY_ERROR_MESSAGE)

        return DownloadResult(
            file_id=record.id,
            filename=filename,
            plaintext=plaintext,
            size_bytes=len(plaintext),
        )
    finally:
        # Promptly drop local references (Python bytes are immutable).
        del dek, ciphertext, blob, private_key_pem, auth_result
