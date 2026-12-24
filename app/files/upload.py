"""Authenticated encrypted file upload service for VaultLayer.

Orchestrates existing approved modules without duplicating crypto or SQL:
    - ``app.models.user_repository.get_user_by_id`` (public key + quota lookup)
    - ``app.crypto.secure_file_workflow.prepare_secure_file`` (single DEK,
      encrypted filename + content, RSA-OAEP wrap, versioned blob, SHA-256)
    - ``app.storage.s3_storage.S3ObjectStorage`` (private S3-compatible bucket)
    - ``app.models.file_repository.create_file_with_owner_access`` (atomic
      quota reservation + files + file_access + access_policies insert)

Browser-provided MIME types are intentionally ignored; metadata is always
stored as opaque ``application/octet-stream``.

Consistency note:
    The encrypted blob is uploaded first, then metadata + quota reservation
    commit in one PostgreSQL transaction. If the database transaction fails, a
    best-effort compensating ``delete_object()`` cleans up the uploaded blob so
    no misleading DB record or orphaned object remains. A hard process crash
    between S3 PUT and DB COMMIT would require a future background orphan sweep.
"""

from dataclasses import dataclass
from uuid import UUID, uuid4

import psycopg

from app.crypto.file_encryption import MAX_PLAINTEXT_BYTES
from app.crypto.secure_file_workflow import (
    SecureFileWorkflowError,
    prepare_secure_file,
)
from app.models.file_repository import (
    OPAQUE_MIME_TYPE,
    FileRecord,
    FileRepositoryError,
    GlobalQuotaExceededError,
    QuotaExceededError,
    create_file_with_owner_access,
)
from app.models.user_repository import UserRepositoryError, get_user_by_id
from app.storage.s3_storage import (
    ObjectStorageBackend,
    ObjectStorageConfigError,
    ObjectStorageError,
    get_object_storage,
)


DEFAULT_GLOBAL_QUOTA_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB soft cap


class FileUploadError(Exception):
    """Safe, generic error raised when an encrypted file upload fails."""


class FileValidationError(FileUploadError):
    """Raised when filename, account, or file payload validation fails."""


class FileSizeLimitError(FileValidationError):
    """Raised when the uploaded plaintext exceeds the 5 MiB limit."""


class FileQuotaExceededError(FileUploadError):
    """Raised when per-user or global storage quotas cannot accommodate the upload."""


class StorageUnavailableError(FileUploadError):
    """Raised when persistent S3-compatible object storage is unavailable/unconfigured."""


@dataclass(frozen=True)
class UploadResult:
    """Safe summary returned after an encrypted file upload commits."""

    file: FileRecord


def _build_object_key(owner_id: UUID, file_id: UUID) -> str:
    """Construct a non-guessable, filename-free object storage key."""
    return f"blobs/{owner_id}/{file_id}.bin"


def upload_encrypted_file(
    *,
    owner_id: UUID | str,
    filename: str,
    plaintext: bytes,
    storage: ObjectStorageBackend | None = None,
    global_quota_bytes: int = DEFAULT_GLOBAL_QUOTA_BYTES,
    conn: psycopg.Connection | None = None,
) -> UploadResult:
    """Encrypt, store, and record a file upload for an authenticated active user.

    Never stores plaintext files in persistent storage, never trusts browser
    MIME types, never exposes keys/plaintext/internal errors, and performs
    compensating object deletion if PostgreSQL persistence fails.
    """
    if not isinstance(plaintext, bytes):
        raise FileValidationError("Invalid file content.")
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise FileSizeLimitError("File exceeds the maximum allowed size of 5 MiB.")
    if not isinstance(filename, str) or not filename:
        raise FileValidationError("A valid filename is required.")

    # 1. Resolve owner profile, active status, RSA public key, and current quota.
    try:
        user = get_user_by_id(owner_id, conn=conn)
    except (UserRepositoryError, ValueError):
        raise FileUploadError("Unable to complete file upload.") from None

    if user is None or user.account_status != "active":
        raise FileValidationError("Account is not authorized to upload files.")

    # Fast pre-check before expensive encryption/storage (atomic check runs in DB too).
    if user.storage_used_bytes + len(plaintext) > user.storage_quota_bytes:
        raise FileQuotaExceededError("Upload exceeds your available storage quota.")

    # 2. Encrypt content + filename under one fresh DEK and wrap DEK with RSA-2048.
    try:
        public_key_pem = user.rsa_public_key.encode("ascii", errors="strict")
        artifact = prepare_secure_file(plaintext, filename, public_key_pem)
    except SecureFileWorkflowError:
        raise FileValidationError(
            "Invalid filename or unable to encrypt file."
        ) from None
    except UnicodeEncodeError:
        raise FileUploadError("Unable to complete file upload.") from None

    # Exact post-encryption quota pre-check using real ciphertext blob size.
    if user.storage_used_bytes + artifact.encrypted_size_bytes > user.storage_quota_bytes:
        raise FileQuotaExceededError("Upload exceeds your available storage quota.")

    # 3. Resolve persistent S3-compatible object storage client.
    try:
        backend = storage if storage is not None else get_object_storage()
    except ObjectStorageConfigError:
        raise StorageUnavailableError(
            "Cloud object storage is not configured yet."
        ) from None
    except ObjectStorageError:
        raise StorageUnavailableError(
            "Cloud object storage is currently unavailable."
        ) from None

    file_id = uuid4()
    object_key = _build_object_key(user.id, file_id)

    # 4. Upload ONLY the opaque encrypted blob to private S3-compatible storage.
    try:
        backend.put_object(
            object_key,
            artifact.blob,
            content_type=OPAQUE_MIME_TYPE,
        )
    except ObjectStorageError:
        raise StorageUnavailableError(
            "Unable to store encrypted file right now. Please try again later."
        ) from None

    # 5. Persist quota reservation, metadata, wrapped DEK, and owner policy atomically.
    try:
        record = create_file_with_owner_access(
            file_id=file_id,
            owner_id=user.id,
            encrypted_filename=artifact.encrypted_filename,
            encrypted_filename_nonce=artifact.encrypted_filename_nonce,
            original_size_bytes=artifact.original_size_bytes,
            encrypted_size_bytes=artifact.encrypted_size_bytes,
            object_key=object_key,
            file_hash=artifact.file_hash,
            wrapped_dek=artifact.wrapped_dek,
            global_quota_bytes=global_quota_bytes,
            mime_type=OPAQUE_MIME_TYPE,
            conn=conn,
        )
    except QuotaExceededError:
        _cleanup_blob(backend, object_key)
        raise FileQuotaExceededError(
            "Upload exceeds your available storage quota."
        ) from None
    except GlobalQuotaExceededError:
        _cleanup_blob(backend, object_key)
        raise FileQuotaExceededError(
            "VaultLayer has reached its temporary storage capacity limit."
        ) from None
    except (FileRepositoryError, ValueError):
        _cleanup_blob(backend, object_key)
        raise FileUploadError("Unable to complete file upload.") from None
    except Exception:
        _cleanup_blob(backend, object_key)
        raise

    return UploadResult(file=record)


def _cleanup_blob(backend: ObjectStorageBackend, object_key: str) -> None:
    """Best-effort compensating delete when database persistence fails."""
    try:
        backend.delete_object(object_key)
    except ObjectStorageError:
        # Never mask the primary failure or leak storage details.
        pass
