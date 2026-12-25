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
from uuid import UUID

import psycopg

from app.auth.authentication import (
    AuthenticationError,
    InvalidCredentialsError,
    authenticate_user,
)
from app.crypto.key_wrapping import DEKWrappingError, unwrap_dek, wrap_dek
from app.crypto.passwords import MAX_PASSWORD_BYTES
from app.models.authentication_repository import MAX_EMAIL_LENGTH
from app.models.file_repository import (
    FileRepositoryError,
    ShareAlreadyExistsError,
    create_file_share,
    get_owner_share_record,
)
from app.models.user_repository import UserRepositoryError, get_user_by_email


GENERIC_SHARE_NOT_FOUND_MESSAGE = (
    "File not found or you do not have permission to share it."
)
GENERIC_SHARE_AUTH_MESSAGE = "Invalid password. Please try again."
GENERIC_SHARE_RECIPIENT_MESSAGE = "Unable to share with that recipient."
GENERIC_SHARE_SELF_MESSAGE = "You cannot share a file with yourself."
GENERIC_SHARE_CONFLICT_MESSAGE = "This file is already shared with that user."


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
