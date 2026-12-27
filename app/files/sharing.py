"""Authenticated encrypted file-sharing service for VaultLayer.

Orchestrates existing approved modules without duplicating crypto or SQL:
    - ``app.models.file_repository.get_owner_share_record`` (verifies active
      ownership in ``files``, ``file_access``, and ``access_policies``)
    - ``app.models.user_repository.get_user_by_email`` (fetches recipient's
      non-sensitive profile and RSA-2048 public key)
    - ``app.auth.authentication.authenticate_user`` (verifies owner password
      and unlocks RSA-2048 private key in memory only)
    - ``app.crypto.key_wrapping.unwrap_dek`` & ``wrap_dek`` (RSA-2048 OAEP-SHA256)
    - ``app.models.file_repository.create_file_share`` (atomic locked insert of
      recipient ``file_access`` grant + ``'download'`` ``access_policies`` row)

Security notes:
    - Never decrypts, duplicates, or re-uploads the encrypted file blob.
    - Passwords, decrypted private keys, raw DEKs, and wrapped DEKs NEVER enter
      Flask sessions, logs, exception messages, or ``ShareResult``.
    - Missing files and unauthorized share attempts raise the exact same
      generic ``ShareNotFoundOrDeniedError`` so file existence is never leaked.
    - Because Python ``bytes`` and ``str`` are immutable, dropping local
      references in ``finally`` blocks cannot guarantee secure erasure from
      heap memory.
"""

from dataclasses import dataclass
from datetime import datetime
import logging
from uuid import UUID, uuid4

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
    encrypt_file_data,
    generate_file_dek,
)
from app.crypto.file_packaging import (
    MAX_BLOB_BYTES,
    MIN_BLOB_BYTES,
    FilePackagingError,
    package_encrypted_file,
    parse_encrypted_file_blob,
    verify_file_blob_hash,
)
from app.crypto.file_workflow import EncryptedFilePackage
from app.crypto.filename_encryption import (
    FilenameEncryptionError,
    decrypt_filename,
    encrypt_filename,
)
from app.crypto.key_wrapping import DEKWrappingError, unwrap_dek, wrap_dek
from app.crypto.passwords import MAX_PASSWORD_BYTES
from app.models.authentication_repository import MAX_EMAIL_LENGTH
from app.models.file_repository import (
    OPAQUE_MIME_TYPE,
    ConcurrentFileModificationError,
    FileRepositoryError,
    GrantAlreadyRevokedError,
    GrantNotFoundError,
    ShareAlreadyExistsError,
    create_file_share,
    get_owner_revocation_context,
    get_owner_share_record,
    get_recipient_grant_status,
    rotate_file_key_and_revoke_recipient,
)
from app.models.user_repository import UserRepositoryError, get_user_by_email
from app.storage.s3_storage import (
    ObjectNotFoundError,
    ObjectStorageBackend,
    ObjectStorageConfigError,
    ObjectStorageError,
    ObjectTooLargeError,
    get_object_storage,
)


logger = logging.getLogger(__name__)


GENERIC_SHARE_NOT_FOUND_MESSAGE = (
    "File not found or you do not have permission to share it."
)
GENERIC_SHARE_AUTH_MESSAGE = "Invalid password. Please try again."
GENERIC_SHARE_RECIPIENT_MESSAGE = "Unable to share with that recipient."
GENERIC_SHARE_SELF_MESSAGE = "You cannot share a file with yourself."
GENERIC_SHARE_CONFLICT_MESSAGE = "This file is already shared with that user."
GENERIC_REVOKE_NOT_FOUND_MESSAGE = (
    "File not found or you do not have permission to revoke access."
)
GENERIC_REVOKE_AUTH_MESSAGE = "Invalid password. Please try again."
GENERIC_REVOKE_RECIPIENT_MESSAGE = "Unable to revoke access for that recipient."
GENERIC_REVOKE_SELF_MESSAGE = "You cannot revoke your own owner access."
GENERIC_REVOKE_CONFLICT_MESSAGE = "Access for that recipient has already been revoked."
GENERIC_REVOKE_CONCURRENT_MESSAGE = (
    "This file or its sharing permissions changed during revocation. Please try again."
)


class ShareError(Exception):
    """Safe, generic base error raised when file sharing cannot be completed."""


class ShareNotFoundOrDeniedError(ShareError):
    """Raised identically for missing files, invalid IDs, or non-owners."""


class ShareAuthenticationError(ShareError):
    """Raised when owner password confirmation or identity verification fails."""


class ShareValidationError(ShareError):
    """Raised for invalid, nonexistent, inactive, or self-share recipients."""


class ShareConflictError(ShareError):
    """Raised when an active share grant or download policy already exists."""


class RevocationError(Exception):
    """Safe, generic base error raised when access revocation cannot complete."""


class RevocationNotFoundOrDeniedError(RevocationError):
    """Raised identically for missing files, invalid IDs, or non-owners."""


class RevocationAuthenticationError(RevocationError):
    """Raised when owner password confirmation or identity verification fails."""


class RevocationValidationError(RevocationError):
    """Raised for invalid, unknown, self, or non-shared target recipients."""


class RevocationConflictError(RevocationError):
    """Raised when target access is already revoked or state changed concurrently."""


class RevocationStorageUnavailableError(RevocationError):
    """Raised when object storage is unconfigured or unavailable during rotation."""


@dataclass(frozen=True)
class RevocationResult:
    """Non-sensitive summary returned after DEK rotation and revocation commit."""

    file_id: UUID
    new_key_version: int
    rotated_recipient_count: int


@dataclass(frozen=True)
class ShareResult:
    """Non-sensitive summary returned after an encrypted file share commits."""

    file_access_id: UUID
    access_policy_id: UUID
    file_id: UUID
    recipient_user_id: UUID
    permission: str
    key_version: int
    granted_at: datetime


def _parse_uuid(value: object) -> UUID | None:
    if isinstance(value, UUID):
        return value
    if isinstance(value, str):
        try:
            return UUID(value)
        except ValueError:
            return None
    return None


def _validate_owner_credentials(owner_email: object, owner_password: object) -> None:
    if (
        not isinstance(owner_email, str)
        or not owner_email.strip()
        or len(owner_email) > MAX_EMAIL_LENGTH
    ):
        raise ShareAuthenticationError(GENERIC_SHARE_AUTH_MESSAGE)
    if not isinstance(owner_password, str) or len(owner_password) == 0:
        raise ShareAuthenticationError(GENERIC_SHARE_AUTH_MESSAGE)
    try:
        password_bytes = owner_password.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise ShareAuthenticationError(GENERIC_SHARE_AUTH_MESSAGE) from None
    if len(password_bytes) > MAX_PASSWORD_BYTES:
        raise ShareAuthenticationError(GENERIC_SHARE_AUTH_MESSAGE)


def _validate_recipient_email(recipient_email: object) -> str:
    if not isinstance(recipient_email, str):
        raise ShareValidationError(GENERIC_SHARE_RECIPIENT_MESSAGE)
    cleaned = recipient_email.strip()
    if not cleaned or len(cleaned) > MAX_EMAIL_LENGTH:
        raise ShareValidationError(GENERIC_SHARE_RECIPIENT_MESSAGE)
    return cleaned


def share_encrypted_file(
    *,
    file_id: UUID | str,
    owner_id: UUID | str,
    owner_email: str,
    owner_password: str,
    recipient_email: str,
    conn: psycopg.Connection | None = None,
) -> ShareResult:
    """Share an owner's encrypted file with another active VaultLayer user.

    Workflow:
      1. Validate identifiers, owner credentials, and recipient email.
      2. Verify active ownership via ``get_owner_share_record()`` before any
         recipient lookup, password hashing, or cryptographic work.
      3. Look up the recipient via ``get_user_by_email()``; reject missing,
         inactive, or self-sharing targets.
      4. Authenticate the owner via ``authenticate_user()`` and confirm that
         the authenticated user ID matches ``owner_id``.
      5. Unwrap the file's DEK with the owner's in-memory private key and
         re-wrap the same DEK with the recipient's RSA-2048 public key.
      6. Atomically persist recipient ``file_access`` and ``'download'``
         ``access_policies`` rows via ``create_file_share()``, propagating the
         owner's existing ``key_version``.

    Raises:
        ShareNotFoundOrDeniedError: Missing file, invalid ID, or non-owner.
        ShareAuthenticationError: Invalid owner password or identity mismatch.
        ShareValidationError: Invalid, unknown, inactive, or self recipient.
        ShareConflictError: Active share already exists for the recipient.
        ShareError: Unexpected cryptographic or repository failure.
    """
    fid = _parse_uuid(file_id)
    oid = _parse_uuid(owner_id)
    if fid is None or oid is None:
        raise ShareNotFoundOrDeniedError(GENERIC_SHARE_NOT_FOUND_MESSAGE)

    _validate_owner_credentials(owner_email, owner_password)
    clean_recipient_email = _validate_recipient_email(recipient_email)

    # 1. Verify active ownership BEFORE recipient lookup, scrypt, or RSA work.
    try:
        owner_record = get_owner_share_record(fid, oid, conn=conn)
    except (FileRepositoryError, ValueError):
        raise ShareError("Unable to complete file sharing.") from None

    if owner_record is None:
        raise ShareNotFoundOrDeniedError(GENERIC_SHARE_NOT_FOUND_MESSAGE)

    # 2. Retrieve recipient's public key and reject unknown, inactive, or self-share.
    try:
        recipient = get_user_by_email(clean_recipient_email, conn=conn)
    except (UserRepositoryError, ValueError):
        raise ShareError("Unable to complete file sharing.") from None

    if recipient is None or recipient.account_status != "active":
        raise ShareValidationError(GENERIC_SHARE_RECIPIENT_MESSAGE)

    if recipient.id == oid:
        raise ShareValidationError(GENERIC_SHARE_SELF_MESSAGE)

    # 3. Authenticate owner, unwrap existing DEK, re-wrap for recipient, persist atomically.
    auth_result = None
    owner_private_key_pem: bytes | None = None
    recipient_public_key_pem: bytes | None = None
    dek: bytes | None = None
    recipient_wrapped_dek: bytes | None = None

    try:
        try:
            auth_result = authenticate_user(
                email=owner_email,
                password=owner_password,
                conn=conn,
            )
        except InvalidCredentialsError:
            raise ShareAuthenticationError(GENERIC_SHARE_AUTH_MESSAGE) from None
        except AuthenticationError:
            raise ShareError("Unable to verify your password right now.") from None

        if auth_result.user.id != oid:
            raise ShareAuthenticationError(GENERIC_SHARE_AUTH_MESSAGE)

        owner_private_key_pem = auth_result.private_key_pem

        try:
            recipient_public_key_pem = recipient.rsa_public_key.encode(
                "ascii", errors="strict"
            )
            dek = unwrap_dek(owner_record.wrapped_dek, owner_private_key_pem)
            recipient_wrapped_dek = wrap_dek(dek, recipient_public_key_pem)
        except (DEKWrappingError, UnicodeEncodeError, OSError, MemoryError):
            raise ShareError("Unable to complete file sharing.") from None

        try:
            share_record = create_file_share(
                file_id=owner_record.file_id,
                owner_id=oid,
                recipient_user_id=recipient.id,
                recipient_wrapped_dek=recipient_wrapped_dek,
                key_version=owner_record.key_version,
                conn=conn,
            )
        except ShareAlreadyExistsError:
            raise ShareConflictError(GENERIC_SHARE_CONFLICT_MESSAGE) from None
        except ValueError:
            raise ShareValidationError(GENERIC_SHARE_RECIPIENT_MESSAGE) from None
        except FileRepositoryError:
            raise ShareError("Unable to complete file sharing.") from None

        if share_record is None:
            raise ShareNotFoundOrDeniedError(GENERIC_SHARE_NOT_FOUND_MESSAGE)

        return ShareResult(
            file_access_id=share_record.file_access_id,
            access_policy_id=share_record.access_policy_id,
            file_id=share_record.file_id,
            recipient_user_id=share_record.recipient_user_id,
            permission=share_record.permission,
            key_version=share_record.key_version,
            granted_at=share_record.granted_at,
        )
    finally:
        # Promptly drop local references (Python bytes are immutable).
        del (
            recipient_wrapped_dek,
            dek,
            recipient_public_key_pem,
            owner_private_key_pem,
            auth_result,
        )


def _build_rotated_object_key(owner_id: UUID, file_id: UUID, new_key_version: int) -> str:
    """Construct a unique, filename-free object key for a rotated blob version."""
    return f"blobs/{owner_id}/{file_id}.v{new_key_version}.{uuid4().hex}.bin"


def _cleanup_object_quietly(backend: ObjectStorageBackend, object_key: str, *, context: str) -> None:
    """Best-effort deletion that never masks primary errors or leaks storage details."""
    try:
        backend.delete_object(object_key)
    except ObjectStorageError as exc:
        logger.warning(
            "Object cleanup failed during revocation: stage=%s error=%s",
            context,
            type(exc).__name__,
        )


def revoke_file_share(
    *,
    file_id: UUID | str,
    owner_id: UUID | str,
    owner_email: str,
    owner_password: str,
    recipient_email: str,
    storage: ObjectStorageBackend | None = None,
    conn: psycopg.Connection | None = None,
) -> RevocationResult:
    """Revoke one recipient's access using staged DEK rotation and re-encryption.

    Workflow:
      1. Validate identifiers, owner credentials, and recipient email.
      2. Confirm active ownership and load file + active recipient snapshot.
      3. Confirm target recipient exists, is not the owner, and has an active
         grant (returning conflict on already-revoked grants).
      4. Authenticate owner and unlock their RSA-2048 private key in memory.
      5. Fetch the current encrypted blob, verify size + SHA-256 digest, unwrap
         the old DEK, and decrypt/authenticate filename and content in memory.
      6. Generate a fresh 32-byte DEK, re-encrypt filename and content with
         fresh distinct 12-byte nonces, and re-wrap the new DEK for the owner
         and every remaining active recipient.
      7. Upload the new blob to a **new unique object key** (preserving the
         original blob untouched until PostgreSQL commits).
      8. Atomically lock rows, verify no concurrent drift, swap ``files`` to the
         new key/hash/filename envelope, revoke target ``file_access`` and
         non-owner ``access_policies``, update remaining active wrapped DEKs,
         and append ``share.revoke`` / ``success`` in ``audit_logs``.
      9. On DB failure, delete the staged new blob so the original object stays
         authoritative. After DB commit, best-effort delete the old blob.
    """
    fid = _parse_uuid(file_id)
    oid = _parse_uuid(owner_id)
    if fid is None or oid is None:
        raise RevocationNotFoundOrDeniedError(GENERIC_REVOKE_NOT_FOUND_MESSAGE)

    try:
        _validate_owner_credentials(owner_email, owner_password)
    except ShareAuthenticationError:
        raise RevocationAuthenticationError(GENERIC_REVOKE_AUTH_MESSAGE) from None

    try:
        clean_recipient_email = _validate_recipient_email(recipient_email)
    except ShareValidationError:
        raise RevocationValidationError(GENERIC_REVOKE_RECIPIENT_MESSAGE) from None

    # 1. Verify active ownership and load snapshot before recipient lookup/crypto.
    try:
        ctx = get_owner_revocation_context(fid, oid, conn=conn)
    except (FileRepositoryError, ValueError):
        raise RevocationError("Unable to complete access revocation.") from None

    if ctx is None:
        raise RevocationNotFoundOrDeniedError(GENERIC_REVOKE_NOT_FOUND_MESSAGE)

    # 2. Validate recipient exists, is not self, and currently holds active access.
    try:
        recipient = get_user_by_email(clean_recipient_email, conn=conn)
    except (UserRepositoryError, ValueError):
        raise RevocationError("Unable to complete access revocation.") from None

    if recipient is None:
        raise RevocationValidationError(GENERIC_REVOKE_RECIPIENT_MESSAGE)
    if recipient.id == oid:
        raise RevocationValidationError(GENERIC_REVOKE_SELF_MESSAGE)

    try:
        grant_status = get_recipient_grant_status(fid, recipient.id, conn=conn)
    except (FileRepositoryError, ValueError):
        raise RevocationError("Unable to complete access revocation.") from None

    if grant_status == "revoked":
        raise RevocationConflictError(GENERIC_REVOKE_CONFLICT_MESSAGE)
    if grant_status != "active":
        raise RevocationValidationError(GENERIC_REVOKE_RECIPIENT_MESSAGE)

    if (
        ctx.encrypted_size_bytes < MIN_BLOB_BYTES
        or ctx.encrypted_size_bytes > MAX_BLOB_BYTES
        or ctx.original_size_bytes < 0
        or ctx.original_size_bytes > MAX_PLAINTEXT_BYTES
    ):
        raise RevocationError("Unable to complete access revocation.")

    # 3. Unlock owner key, download & decrypt current blob, rotate DEK, stage upload.
    auth_result = None
    owner_private_key_pem: bytes | None = None
    old_blob: bytes | None = None
    old_ciphertext: bytes | None = None
    old_dek: bytes | None = None
    new_dek: bytes | None = None
    plaintext: bytes | None = None
    filename: str | None = None
    new_ciphertext: bytes | None = None
    new_artifact = None
    rewrapped_deks: dict[UUID, bytes] = {}
    new_object_key: str | None = None
    backend: ObjectStorageBackend | None = None
    staged_uploaded = False
    committed = False

    try:
        try:
            auth_result = authenticate_user(
                email=owner_email,
                password=owner_password,
                conn=conn,
            )
        except InvalidCredentialsError:
            raise RevocationAuthenticationError(GENERIC_REVOKE_AUTH_MESSAGE) from None
        except AuthenticationError:
            raise RevocationError("Unable to verify your password right now.") from None

        if auth_result.user.id != oid:
            raise RevocationAuthenticationError(GENERIC_REVOKE_AUTH_MESSAGE)

        owner_private_key_pem = auth_result.private_key_pem

        try:
            backend = storage if storage is not None else get_object_storage()
        except ObjectStorageConfigError:
            raise RevocationStorageUnavailableError(
                "Cloud object storage is not configured yet."
            ) from None
        except ObjectStorageError:
            raise RevocationStorageUnavailableError(
                "Cloud object storage is currently unavailable."
            ) from None

        try:
            old_blob = backend.get_object(ctx.object_key, max_bytes=MAX_BLOB_BYTES)
        except (ObjectNotFoundError, ObjectTooLargeError, ObjectStorageError):
            raise RevocationStorageUnavailableError(
                "Unable to retrieve the encrypted file for rotation right now."
            ) from None

        if len(old_blob) != ctx.encrypted_size_bytes:
            raise RevocationError("File integrity verification failed. Revocation blocked.")

        try:
            if not verify_file_blob_hash(old_blob, ctx.file_hash):
                raise RevocationError("File integrity verification failed. Revocation blocked.")
            old_ciphertext, old_file_nonce = parse_encrypted_file_blob(old_blob)
            old_dek = unwrap_dek(ctx.owner_wrapped_dek, owner_private_key_pem)
            filename = decrypt_filename(
                ctx.encrypted_filename,
                ctx.encrypted_filename_nonce,
                old_dek,
            )
            plaintext = decrypt_file_data(old_ciphertext, old_file_nonce, old_dek)
        except RevocationError:
            raise
        except (
            FilePackagingError,
            DEKWrappingError,
            FilenameEncryptionError,
            FileEncryptionError,
            OSError,
            MemoryError,
        ):
            raise RevocationError("File integrity verification failed. Revocation blocked.") from None

        if len(plaintext) != ctx.original_size_bytes:
            raise RevocationError("File integrity verification failed. Revocation blocked.")

        # Generate a fresh DEK guaranteed distinct from the revoked DEK.
        try:
            new_dek = generate_file_dek()
            if new_dek == old_dek:
                new_dek = generate_file_dek()
            if new_dek == old_dek:
                raise RevocationError("Unable to rotate file encryption key.")

            new_encrypted_filename, new_filename_nonce = encrypt_filename(filename, new_dek)
            new_ciphertext, new_file_nonce = encrypt_file_data(plaintext, new_dek)
            if (
                new_filename_nonce == new_file_nonce
                or new_file_nonce == old_file_nonce
                or new_filename_nonce == ctx.encrypted_filename_nonce
            ):
                raise RevocationError("Unable to rotate file encryption key.")

            new_pkg = EncryptedFilePackage(
                ciphertext=new_ciphertext,
                nonce=new_file_nonce,
                wrapped_dek=wrap_dek(
                    new_dek,
                    auth_result.user.rsa_public_key.encode("ascii", errors="strict"),
                ),
            )
            new_artifact = package_encrypted_file(new_pkg, len(plaintext))
        except RevocationError:
            raise
        except (
            FileEncryptionError,
            FilenameEncryptionError,
            DEKWrappingError,
            FilePackagingError,
            UnicodeEncodeError,
            OSError,
            MemoryError,
        ):
            raise RevocationError("Unable to re-encrypt file during revocation.") from None

        if new_artifact.encrypted_size_bytes != ctx.encrypted_size_bytes:
            raise RevocationError("Unable to complete access revocation.")

        # Re-wrap new DEK for owner and every remaining active recipient.
        active_ids = {grant.user_id for grant in ctx.active_grants}
        if oid not in active_ids or recipient.id not in active_ids:
            raise RevocationConflictError(GENERIC_REVOKE_CONFLICT_MESSAGE)

        try:
            for grant in ctx.active_grants:
                if grant.user_id == recipient.id:
                    continue
                if grant.key_version != ctx.key_version:
                    raise RevocationConflictError(GENERIC_REVOKE_CONFLICT_MESSAGE)
                pub_pem = grant.rsa_public_key.encode("ascii", errors="strict")
                rewrapped_deks[grant.user_id] = wrap_dek(new_dek, pub_pem)
        except RevocationConflictError:
            raise
        except (DEKWrappingError, UnicodeEncodeError, OSError, MemoryError):
            raise RevocationError("Unable to re-wrap encryption keys for remaining users.") from None

        if oid not in rewrapped_deks:
            raise RevocationError("Unable to complete access revocation.")

        new_key_version = ctx.key_version + 1
        new_object_key = _build_rotated_object_key(oid, fid, new_key_version)

        # Stage the newly encrypted blob at a unique object key (original untouched).
        try:
            backend.put_object(
                new_object_key,
                new_artifact.blob,
                content_type=OPAQUE_MIME_TYPE,
            )
            staged_uploaded = True
        except ObjectStorageError:
            raise RevocationStorageUnavailableError(
                "Unable to store rotated encrypted file right now. Please try again later."
            ) from None

        # Atomically switch DB pointers, revoke target, update remaining DEKs, and audit.
        try:
            commit_record = rotate_file_key_and_revoke_recipient(
                file_id=fid,
                owner_id=oid,
                revoked_user_id=recipient.id,
                expected_old_object_key=ctx.object_key,
                expected_old_file_hash=ctx.file_hash,
                expected_old_key_version=ctx.key_version,
                new_object_key=new_object_key,
                new_file_hash=new_artifact.file_hash,
                new_encrypted_filename=new_encrypted_filename,
                new_encrypted_filename_nonce=new_filename_nonce,
                rewrapped_deks_by_user_id=rewrapped_deks,
                conn=conn,
            )
            committed = True
        except GrantAlreadyRevokedError:
            raise RevocationConflictError(GENERIC_REVOKE_CONFLICT_MESSAGE) from None
        except GrantNotFoundError:
            raise RevocationValidationError(GENERIC_REVOKE_RECIPIENT_MESSAGE) from None
        except ConcurrentFileModificationError:
            raise RevocationConflictError(GENERIC_REVOKE_CONCURRENT_MESSAGE) from None
        except (FileRepositoryError, ValueError):
            raise RevocationError("Unable to complete access revocation.") from None

        # Best-effort delete of the superseded old blob ONLY after DB commit succeeded.
        _cleanup_object_quietly(backend, commit_record.old_object_key, context="old_blob")

        return RevocationResult(
            file_id=commit_record.file_id,
            new_key_version=commit_record.new_key_version,
            rotated_recipient_count=commit_record.rotated_recipient_count,
        )
    finally:
        if staged_uploaded and not committed and backend is not None and new_object_key is not None:
            _cleanup_object_quietly(backend, new_object_key, context="staged_rollback")
        del (
            rewrapped_deks,
            new_artifact,
            new_ciphertext,
            filename,
            plaintext,
            new_dek,
            old_dek,
            old_ciphertext,
            old_blob,
            owner_private_key_pem,
            auth_result,
        )
