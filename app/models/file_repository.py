"""PostgreSQL repository for VaultLayer encrypted file metadata and ownership.

Matches the exact existing schema in ``migrations/0001_initial_schema.sql``:
    - ``users`` (atomic ``storage_used_bytes`` reservation)
    - ``files`` (encrypted metadata only, opaque MIME type)
    - ``file_access`` (per-user RSA-OAEP-wrapped DEK)
    - ``access_policies`` (``'owner'`` authorization policy)

All SQL statements are parameterized with explicit column lists (no SELECT *).
Never logs or returns wrapped DEKs, encrypted filenames, or raw DB errors.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import re
from uuid import UUID

import psycopg
from psycopg import errors as pg_errors

from app.models.audit_repository import AuditRepositoryError, log_event
from app.models.database import DatabaseConnectionError, db_connection


MAX_PLAINTEXT_SIZE_BYTES = 5 * 1024 * 1024  # 5 MiB (matches chk_files_original_size_range)
OPAQUE_MIME_TYPE = "application/octet-stream"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Fixed 64-bit PostgreSQL transaction-level advisory lock key ("VLGQOTA1").
# Without this lock, concurrent transactions running under PostgreSQL's default
# READ COMMITTED isolation could both observe the same SUM(encrypted_size_bytes)
# total and both pass the global soft-cap check, exceeding 4 GiB.
GLOBAL_QUOTA_ADVISORY_LOCK_ID = 0x564C47514F544131

_FILE_PUBLIC_COLUMNS = (
    "id, owner_id, mime_type, original_size_bytes, encrypted_size_bytes, "
    "object_key, file_hash, created_at"
)

_ACQUIRE_GLOBAL_QUOTA_LOCK_SQL = "SELECT pg_advisory_xact_lock(%s)"

_RESERVE_USER_QUOTA_SQL = """
    UPDATE users
    SET storage_used_bytes = storage_used_bytes + %s
    WHERE id = %s
      AND storage_used_bytes + %s <= storage_quota_bytes
    RETURNING storage_used_bytes
"""

_SELECT_GLOBAL_ENCRYPTED_BYTES_SQL = """
    SELECT COALESCE(SUM(encrypted_size_bytes), 0)
    FROM files
"""

_INSERT_FILE_SQL = f"""
    INSERT INTO files (
        id,
        owner_id,
        encrypted_filename,
        encrypted_filename_nonce,
        mime_type,
        original_size_bytes,
        encrypted_size_bytes,
        object_key,
        file_hash
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
    RETURNING {_FILE_PUBLIC_COLUMNS}
"""

_INSERT_OWNER_FILE_ACCESS_SQL = """
    INSERT INTO file_access (
        file_id,
        user_id,
        wrapped_dek,
        key_version,
        status
    )
    VALUES (%s, %s, %s, %s, 'active')
    RETURNING id
"""

_INSERT_OWNER_ACCESS_POLICY_SQL = """
    INSERT INTO access_policies (
        file_id,
        user_id,
        permission,
        status
    )
    VALUES (%s, %s, 'owner', 'active')
    RETURNING id
"""

_SELECT_ACCESSIBLE_FILES_SQL = """
    SELECT
        id,
        owner_id,
        original_size_bytes,
        encrypted_size_bytes,
        created_at,
        permission
    FROM (
        SELECT DISTINCT ON (f.id)
            f.id,
            f.owner_id,
            f.original_size_bytes,
            f.encrypted_size_bytes,
            f.created_at,
            ap.permission
        FROM files AS f
        INNER JOIN file_access AS fa
            ON fa.file_id = f.id
           AND fa.user_id = %s
           AND fa.status = 'active'
           AND fa.revoked_at IS NULL
        INNER JOIN access_policies AS ap
            ON ap.file_id = f.id
           AND ap.user_id = %s
           AND ap.status = 'active'
           AND ap.permission IN ('owner', 'download')
        ORDER BY
            f.id,
            CASE WHEN ap.permission = 'owner' THEN 0 ELSE 1 END
    ) AS accessible
    ORDER BY created_at DESC
"""

_SELECT_AUTHORIZED_DOWNLOAD_RECORD_SQL = """
    SELECT
        f.id,
        f.owner_id,
        f.encrypted_filename,
        f.encrypted_filename_nonce,
        f.mime_type,
        f.original_size_bytes,
        f.encrypted_size_bytes,
        f.object_key,
        f.file_hash,
        f.created_at,
        fa.wrapped_dek,
        fa.key_version,
        ap.permission
    FROM files AS f
    INNER JOIN file_access AS fa
        ON fa.file_id = f.id
       AND fa.user_id = %s
       AND fa.status = 'active'
       AND fa.revoked_at IS NULL
    INNER JOIN access_policies AS ap
        ON ap.file_id = f.id
       AND ap.user_id = %s
       AND ap.status = 'active'
       AND ap.permission IN ('owner', 'download')
    WHERE f.id = %s
    ORDER BY CASE WHEN ap.permission = 'owner' THEN 0 ELSE 1 END
    LIMIT 1
"""

_SELECT_OWNER_SHARE_RECORD_SQL = """
    SELECT
        f.id,
        f.owner_id,
        fa.wrapped_dek,
        fa.key_version
    FROM files AS f
    INNER JOIN file_access AS fa
        ON fa.file_id = f.id
       AND fa.user_id = %s
       AND fa.status = 'active'
       AND fa.revoked_at IS NULL
    INNER JOIN access_policies AS ap
        ON ap.file_id = f.id
       AND ap.user_id = %s
       AND ap.status = 'active'
       AND ap.permission = 'owner'
    WHERE f.id = %s
      AND f.owner_id = %s
    LIMIT 1
"""

# Lock the file, active owner grant, and active owner policy for the duration
# of the share transaction so concurrent deletions, revocations, or ownership
# changes cannot race recipient grant creation.
_LOCK_AND_VERIFY_OWNER_SHARE_SQL = """
    SELECT
        f.id,
        f.owner_id,
        fa.key_version
    FROM files AS f
    INNER JOIN file_access AS fa
        ON fa.file_id = f.id
       AND fa.user_id = %s
       AND fa.status = 'active'
       AND fa.revoked_at IS NULL
    INNER JOIN access_policies AS ap
        ON ap.file_id = f.id
       AND ap.user_id = %s
       AND ap.status = 'active'
       AND ap.permission = 'owner'
    WHERE f.id = %s
      AND f.owner_id = %s
    FOR SHARE OF f, fa, ap
"""

_INSERT_RECIPIENT_FILE_ACCESS_SQL = """
    INSERT INTO file_access (
        file_id,
        user_id,
        wrapped_dek,
        key_version,
        status
    )
    VALUES (%s, %s, %s, %s, 'active')
    RETURNING id, granted_at
"""

_INSERT_RECIPIENT_DOWNLOAD_POLICY_SQL = """
    INSERT INTO access_policies (
        file_id,
        user_id,
        permission,
        status
    )
    VALUES (%s, %s, 'download', 'active')
    RETURNING id
"""

_SELECT_OWNER_REVOCATION_FILE_SQL = """
    SELECT
        f.id,
        f.owner_id,
        f.encrypted_filename,
        f.encrypted_filename_nonce,
        f.original_size_bytes,
        f.encrypted_size_bytes,
        f.object_key,
        f.file_hash,
        fa.wrapped_dek,
        fa.key_version
    FROM files AS f
    INNER JOIN file_access AS fa
        ON fa.file_id = f.id
       AND fa.user_id = %s
       AND fa.status = 'active'
       AND fa.revoked_at IS NULL
    INNER JOIN access_policies AS ap
        ON ap.file_id = f.id
       AND ap.user_id = %s
       AND ap.status = 'active'
       AND ap.permission = 'owner'
    WHERE f.id = %s
      AND f.owner_id = %s
    LIMIT 1
"""

_SELECT_FILE_ACTIVE_GRANTS_WITH_KEYS_SQL = """
    SELECT
        fa.user_id,
        u.rsa_public_key,
        fa.key_version
    FROM file_access AS fa
    INNER JOIN users AS u
        ON u.id = fa.user_id
    WHERE fa.file_id = %s
      AND fa.status = 'active'
      AND fa.revoked_at IS NULL
    ORDER BY fa.id
"""

_SELECT_RECIPIENT_GRANT_STATUS_SQL = """
    SELECT fa.status
    FROM file_access AS fa
    WHERE fa.file_id = %s
      AND fa.user_id = %s
    ORDER BY
        CASE WHEN fa.status = 'active' AND fa.revoked_at IS NULL THEN 0 ELSE 1 END,
        fa.granted_at DESC
    LIMIT 1
"""

_LOCK_FILE_FOR_ROTATION_SQL = """
    SELECT
        f.id,
        f.owner_id,
        f.object_key,
        f.file_hash,
        f.encrypted_size_bytes
    FROM files AS f
    WHERE f.id = %s
      AND f.owner_id = %s
    FOR UPDATE
"""

_LOCK_ACTIVE_FILE_ACCESS_SQL = """
    SELECT
        fa.id,
        fa.user_id,
        fa.key_version
    FROM file_access AS fa
    WHERE fa.file_id = %s
      AND fa.status = 'active'
      AND fa.revoked_at IS NULL
    ORDER BY fa.id
    FOR UPDATE
"""

_LOCK_ACTIVE_ACCESS_POLICIES_SQL = """
    SELECT
        ap.id,
        ap.user_id,
        ap.permission
    FROM access_policies AS ap
    WHERE ap.file_id = %s
      AND ap.status = 'active'
    ORDER BY ap.id
    FOR UPDATE
"""

_UPDATE_ROTATED_FILE_SQL = """
    UPDATE files
    SET encrypted_filename = %s,
        encrypted_filename_nonce = %s,
        object_key = %s,
        file_hash = %s
    WHERE id = %s
      AND owner_id = %s
      AND object_key = %s
      AND file_hash = %s
    RETURNING id
"""

_REVOKE_RECIPIENT_FILE_ACCESS_SQL = """
    UPDATE file_access
    SET status = 'revoked',
        revoked_at = GREATEST(NOW(), granted_at)
    WHERE file_id = %s
      AND user_id = %s
      AND status = 'active'
      AND revoked_at IS NULL
    RETURNING id
"""

_REVOKE_RECIPIENT_ACCESS_POLICIES_SQL = """
    UPDATE access_policies
    SET status = 'revoked'
    WHERE file_id = %s
      AND user_id = %s
      AND status = 'active'
      AND permission <> 'owner'
    RETURNING id
"""

_UPDATE_ACTIVE_WRAPPED_DEK_SQL = """
    UPDATE file_access
    SET wrapped_dek = %s,
        key_version = %s
    WHERE file_id = %s
      AND user_id = %s
      AND status = 'active'
      AND revoked_at IS NULL
      AND key_version = %s
    RETURNING id
"""


class FileRepositoryError(Exception):
    """Safe, generic error raised for file metadata database failures."""


class QuotaExceededError(FileRepositoryError):
    """Raised when an upload would exceed the user's storage quota."""


class GlobalQuotaExceededError(FileRepositoryError):
    """Raised when an upload would exceed the global storage soft limit."""


class ShareAlreadyExistsError(FileRepositoryError):
    """Raised when an active share grant or download policy already exists."""


class ConcurrentFileModificationError(FileRepositoryError):
    """Raised when file metadata or active access grants changed during rotation."""


class GrantAlreadyRevokedError(FileRepositoryError):
    """Raised when a recipient's grant for a file is already revoked."""


class GrantNotFoundError(FileRepositoryError):
    """Raised when the target recipient has no active grant on the file."""


@dataclass(frozen=True)
class FileRecord:
    """Non-sensitive metadata representation of a stored ``files`` row."""

    id: UUID
    owner_id: UUID
    mime_type: str
    original_size_bytes: int
    encrypted_size_bytes: int
    object_key: str
    file_hash: str
    created_at: datetime


@dataclass(frozen=True)
class AccessibleFileRecord:
    """Non-sensitive file metadata safe to display on the authenticated dashboard."""

    id: UUID
    owner_id: UUID
    original_size_bytes: int
    encrypted_size_bytes: int
    created_at: datetime
    permission: str
    is_owner: bool


@dataclass(frozen=True)
class AuthorizedDownloadRecord:
    """Restricted download record holding encrypted metadata and wrapped DEK.

    Used strictly inside ``app.files.download`` after verifying active
    ``file_access`` and ``access_policies`` rows for the requesting user.
    """

    id: UUID
    owner_id: UUID
    encrypted_filename: bytes
    encrypted_filename_nonce: bytes
    mime_type: str
    original_size_bytes: int
    encrypted_size_bytes: int
    object_key: str
    file_hash: str
    created_at: datetime
    wrapped_dek: bytes
    key_version: int
    permission: str

    def __repr__(self) -> str:
        """Redact wrapped DEK, encrypted filename, and storage object key."""
        return (
            f"AuthorizedDownloadRecord(id={self.id!r}, owner_id={self.owner_id!r}, "
            f"encrypted_filename=<{len(self.encrypted_filename)} bytes>, "
            f"encrypted_filename_nonce=<{len(self.encrypted_filename_nonce)} bytes>, "
            f"mime_type={self.mime_type!r}, "
            f"original_size_bytes={self.original_size_bytes}, "
            f"encrypted_size_bytes={self.encrypted_size_bytes}, "
            f"object_key=<REDACTED>, file_hash={self.file_hash!r}, "
            f"wrapped_dek=<REDACTED>, key_version={self.key_version}, "
            f"permission={self.permission!r})"
        )


@dataclass(frozen=True)
class OwnerShareRecord:
    """Restricted owner record holding wrapped DEK and key version for sharing.

    Returned only when the requesting user owns ``files.id`` and holds active
    ``file_access`` and ``'owner'`` ``access_policies`` rows.
    """

    file_id: UUID
    owner_id: UUID
    wrapped_dek: bytes
    key_version: int

    def __repr__(self) -> str:
        """Redact wrapped DEK bytes from logs and tracebacks."""
        return (
            f"OwnerShareRecord(file_id={self.file_id!r}, "
            f"owner_id={self.owner_id!r}, "
            "wrapped_dek=<REDACTED>, "
            f"key_version={self.key_version})"
        )


@dataclass(frozen=True)
class ShareRecord:
    """Non-sensitive summary returned after creating a recipient file share."""

    file_access_id: UUID
    access_policy_id: UUID
    file_id: UUID
    recipient_user_id: UUID
    permission: str
    key_version: int
    granted_at: datetime


@dataclass(frozen=True)
class ActiveGrantRecipient:
    """Active user eligible to receive a re-wrapped DEK during key rotation."""

    user_id: UUID
    rsa_public_key: str
    key_version: int

    def __repr__(self) -> str:
        return (
            f"ActiveGrantRecipient(user_id=<REDACTED>, "
            f"rsa_public_key=<{len(self.rsa_public_key)} chars>, "
            f"key_version={self.key_version})"
        )


@dataclass(frozen=True)
class OwnerRevocationContext:
    """Restricted snapshot used to re-encrypt a file and revoke one recipient."""

    file_id: UUID
    owner_id: UUID
    encrypted_filename: bytes
    encrypted_filename_nonce: bytes
    original_size_bytes: int
    encrypted_size_bytes: int
    object_key: str
    file_hash: str
    owner_wrapped_dek: bytes
    key_version: int
    active_grants: tuple[ActiveGrantRecipient, ...]

    def __repr__(self) -> str:
        """Redact encrypted metadata, object keys, wrapped DEKs, and grant IDs."""
        return (
            f"OwnerRevocationContext(file_id={self.file_id!r}, "
            f"owner_id={self.owner_id!r}, "
            f"encrypted_filename=<{len(self.encrypted_filename)} bytes>, "
            f"encrypted_filename_nonce=<{len(self.encrypted_filename_nonce)} bytes>, "
            f"original_size_bytes={self.original_size_bytes}, "
            f"encrypted_size_bytes={self.encrypted_size_bytes}, "
            "object_key=<REDACTED>, "
            f"file_hash={self.file_hash!r}, "
            "owner_wrapped_dek=<REDACTED>, "
            f"key_version={self.key_version}, "
            f"active_grants=<{len(self.active_grants)} entries>)"
        )


@dataclass(frozen=True)
class RevocationCommitRecord:
    """Non-sensitive summary returned after DEK rotation and revocation commit."""

    file_id: UUID
    new_key_version: int
    rotated_recipient_count: int
    old_object_key: str
    new_object_key: str

    def __repr__(self) -> str:
        """Redact storage object keys from logs and tracebacks."""
        return (
            f"RevocationCommitRecord(file_id={self.file_id!r}, "
            f"new_key_version={self.new_key_version}, "
            f"rotated_recipient_count={self.rotated_recipient_count}, "
            "old_object_key=<REDACTED>, new_object_key=<REDACTED>)"
        )


@contextmanager
def _acquire_connection(
    conn: psycopg.Connection | None,
) -> Iterator[psycopg.Connection]:
    """Reuse a caller-provided connection without closing it, else manage one."""
    if conn is not None:
        yield conn
        return

    with db_connection() as managed_conn:
        yield managed_conn


def _normalize_uuid(value: UUID | str, label: str) -> UUID:
    if isinstance(value, UUID):
        return value
    if isinstance(value, str):
        try:
            return UUID(value)
        except ValueError:
            raise ValueError(f"Invalid {label} format.") from None
    raise ValueError(f"Invalid {label} format.")


def _row_to_file_record(row: tuple) -> FileRecord:
    return FileRecord(
        id=row[0],
        owner_id=row[1],
        mime_type=row[2],
        original_size_bytes=row[3],
        encrypted_size_bytes=row[4],
        object_key=row[5],
        file_hash=row[6],
        created_at=row[7],
    )


def create_file_with_owner_access(
    *,
    file_id: UUID | str,
    owner_id: UUID | str,
    encrypted_filename: bytes,
    encrypted_filename_nonce: bytes,
    original_size_bytes: int,
    encrypted_size_bytes: int,
    object_key: str,
    file_hash: str,
    wrapped_dek: bytes,
    global_quota_bytes: int,
    mime_type: str = OPAQUE_MIME_TYPE,
    conn: psycopg.Connection | None = None,
) -> FileRecord:
    """Atomically reserve quota and persist file metadata, wrapped DEK, and owner policy.

    All steps run inside a single ``active_conn.transaction()`` block:
      1. Acquire PostgreSQL transaction-level advisory lock
         (``pg_advisory_xact_lock``) so concurrent uploads serialize their
         global quota check and insert. The lock is held automatically until
         the transaction commits or rolls back.
      2. Check global soft cap against ``SUM(encrypted_size_bytes)``.
      3. Atomically increment ``users.storage_used_bytes`` iff within quota.
      4. Insert into ``files``.
      5. Insert owner row into ``file_access`` and ``'owner'`` into ``access_policies``.

    Raises:
        ValueError: On invalid parameters before touching PostgreSQL.
        GlobalQuotaExceededError: If the global soft cap would be exceeded.
        QuotaExceededError: If the user's storage quota would be exceeded.
        FileRepositoryError: On database or connection failure.
    """
    fid = _normalize_uuid(file_id, "file ID")
    oid = _normalize_uuid(owner_id, "owner ID")

    if not isinstance(encrypted_filename, bytes) or len(encrypted_filename) < 16:
        raise ValueError("Invalid encrypted filename.")
    if not isinstance(encrypted_filename_nonce, bytes) or len(encrypted_filename_nonce) != 12:
        raise ValueError("Invalid encrypted filename nonce.")
    if not isinstance(wrapped_dek, bytes) or len(wrapped_dek) == 0:
        raise ValueError("Invalid wrapped DEK.")
    if (
        isinstance(original_size_bytes, bool)
        or not isinstance(original_size_bytes, int)
        or not (0 <= original_size_bytes <= MAX_PLAINTEXT_SIZE_BYTES)
    ):
        raise ValueError("Invalid original file size.")
    if (
        isinstance(encrypted_size_bytes, bool)
        or not isinstance(encrypted_size_bytes, int)
        or encrypted_size_bytes < original_size_bytes
    ):
        raise ValueError("Invalid encrypted file size.")
    if (
        isinstance(global_quota_bytes, bool)
        or not isinstance(global_quota_bytes, int)
        or global_quota_bytes <= 0
    ):
        raise ValueError("Invalid global storage quota.")
    if not isinstance(object_key, str) or not (1 <= len(object_key) <= 512):
        raise ValueError("Invalid object storage key.")
    if not isinstance(file_hash, str) or not _SHA256_HEX_RE.fullmatch(file_hash):
        raise ValueError("Invalid file SHA-256 hash.")
    if not isinstance(mime_type, str) or not (1 <= len(mime_type) <= 255):
        raise ValueError("Invalid MIME type.")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.transaction():
                with active_conn.cursor() as cur:
                    # Serialize global quota check + insert across concurrent transactions.
                    cur.execute(
                        _ACQUIRE_GLOBAL_QUOTA_LOCK_SQL,
                        (GLOBAL_QUOTA_ADVISORY_LOCK_ID,),
                    )

                    cur.execute(_SELECT_GLOBAL_ENCRYPTED_BYTES_SQL)
                    global_row = cur.fetchone()
                    current_global = int(global_row[0]) if global_row is not None else 0
                    if current_global + encrypted_size_bytes > global_quota_bytes:
                        raise GlobalQuotaExceededError(
                            "Global storage capacity limit reached."
                        )

                    cur.execute(
                        _RESERVE_USER_QUOTA_SQL,
                        (encrypted_size_bytes, oid, encrypted_size_bytes),
                    )
                    if cur.fetchone() is None:
                        raise QuotaExceededError("Insufficient storage quota.")

                    cur.execute(
                        _INSERT_FILE_SQL,
                        (
                            fid,
                            oid,
                            encrypted_filename,
                            encrypted_filename_nonce,
                            mime_type,
                            original_size_bytes,
                            encrypted_size_bytes,
                            object_key,
                            file_hash,
                        ),
                    )
                    file_row = cur.fetchone()
                    if file_row is None:
                        raise FileRepositoryError("Unable to store file metadata.")

                    cur.execute(
                        _INSERT_OWNER_FILE_ACCESS_SQL,
                        (fid, oid, wrapped_dek, 1),
                    )
                    if cur.fetchone() is None:
                        raise FileRepositoryError("Unable to store file access grant.")

                    cur.execute(_INSERT_OWNER_ACCESS_POLICY_SQL, (fid, oid))
                    if cur.fetchone() is None:
                        raise FileRepositoryError("Unable to store file access policy.")

                    # Lock order: GLOBAL_QUOTA_ADVISORY_LOCK_ID -> AUDIT_LOG_ADVISORY_LOCK_ID.
                    log_event(
                        action="file.upload",
                        result="success",
                        actor_user_id=oid,
                        file_id=fid,
                        conn=active_conn,
                    )
    except (QuotaExceededError, GlobalQuotaExceededError, FileRepositoryError):
        raise
    except (
        pg_errors.UniqueViolation,
        pg_errors.ForeignKeyViolation,
        pg_errors.CheckViolation,
        pg_errors.NotNullViolation,
        pg_errors.DataError,
    ):
        raise FileRepositoryError("Invalid file metadata.") from None
    except (AuditRepositoryError, DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to store file metadata.") from None

    return _row_to_file_record(file_row)


def list_accessible_files(
    user_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> list[AccessibleFileRecord]:
    """List non-sensitive metadata for files the user may actively download.

    Requires BOTH an active ``file_access`` grant (``status = 'active'`` and
    ``revoked_at IS NULL``) AND an active ``access_policies`` row granting
    ``'owner'`` or ``'download'`` permission.
    """
    uid = _normalize_uuid(user_id, "user ID")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(_SELECT_ACCESSIBLE_FILES_SQL, (uid, uid))
                rows = cur.fetchall()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to retrieve accessible files.") from None

    return [
        AccessibleFileRecord(
            id=row[0],
            owner_id=row[1],
            original_size_bytes=row[2],
            encrypted_size_bytes=row[3],
            created_at=row[4],
            permission=row[5],
            is_owner=(row[1] == uid or row[5] == "owner"),
        )
        for row in rows
    ]


def get_authorized_download_record(
    file_id: UUID | str,
    user_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> AuthorizedDownloadRecord | None:
    """Return an authorized download record iff ``user_id`` may download ``file_id``.

    Returns ``None`` identically for nonexistent files, revoked/expired grants,
    and unauthorized users so callers never leak file existence.
    """
    fid = _normalize_uuid(file_id, "file ID")
    uid = _normalize_uuid(user_id, "user ID")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    _SELECT_AUTHORIZED_DOWNLOAD_RECORD_SQL,
                    (uid, uid, fid),
                )
                row = cur.fetchone()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to retrieve file download record.") from None

    if row is None:
        return None

    return AuthorizedDownloadRecord(
        id=row[0],
        owner_id=row[1],
        encrypted_filename=bytes(row[2]),
        encrypted_filename_nonce=bytes(row[3]),
        mime_type=row[4],
        original_size_bytes=row[5],
        encrypted_size_bytes=row[6],
        object_key=row[7],
        file_hash=row[8],
        created_at=row[9],
        wrapped_dek=bytes(row[10]),
        key_version=row[11],
        permission=row[12],
    )


def get_owner_share_record(
    file_id: UUID | str,
    owner_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> OwnerShareRecord | None:
    """Return the owner's wrapped DEK and key version iff active owner access exists.

    Requires ``files.owner_id == owner_id`` plus active rows in both
    ``file_access`` (``status = 'active' AND revoked_at IS NULL``) and
    ``access_policies`` (``permission = 'owner' AND status = 'active'``).
    Returns ``None`` identically for missing files, non-owners, and revoked
    owner records.
    """
    fid = _normalize_uuid(file_id, "file ID")
    oid = _normalize_uuid(owner_id, "owner ID")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    _SELECT_OWNER_SHARE_RECORD_SQL,
                    (oid, oid, fid, oid),
                )
                row = cur.fetchone()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to retrieve owner share record.") from None

    if row is None:
        return None

    return OwnerShareRecord(
        file_id=row[0],
        owner_id=row[1],
        wrapped_dek=bytes(row[2]),
        key_version=row[3],
    )


def create_file_share(
    *,
    file_id: UUID | str,
    owner_id: UUID | str,
    recipient_user_id: UUID | str,
    recipient_wrapped_dek: bytes,
    key_version: int | None = None,
    conn: psycopg.Connection | None = None,
) -> ShareRecord | None:
    """Atomically verify active ownership and grant recipient download access.

    Runs inside a single ``active_conn.transaction()`` block:
      1. Lock and re-verify ``files``, active owner ``file_access``, and active
         ``'owner'`` ``access_policies`` with ``FOR SHARE OF f, fa, ap``.
      2. Confirm the owner's ``key_version`` (and match ``key_version`` if supplied).
      3. Insert the recipient's active ``file_access`` row using the owner's
         existing ``key_version``.
      4. Insert the recipient's active ``'download'`` row in ``access_policies``.

    Returns ``None`` without inserting if the file does not exist or the user
    no longer holds active owner access.

    Raises:
        ValueError: On invalid IDs, self-sharing, invalid wrapped DEK, or invalid
            key_version before touching PostgreSQL.
        ShareAlreadyExistsError: If an active share grant or download policy
            already exists for ``(file_id, recipient_user_id)``.
        FileRepositoryError: On key-version mismatch, constraint error, or
            database/connection failure.
    """
    fid = _normalize_uuid(file_id, "file ID")
    oid = _normalize_uuid(owner_id, "owner ID")
    rid = _normalize_uuid(recipient_user_id, "recipient user ID")

    if rid == oid:
        raise ValueError("Cannot share a file with its owner.")
    if not isinstance(recipient_wrapped_dek, bytes) or len(recipient_wrapped_dek) == 0:
        raise ValueError("Invalid recipient wrapped DEK.")
    if key_version is not None and (
        isinstance(key_version, bool)
        or not isinstance(key_version, int)
        or key_version < 1
    ):
        raise ValueError("Invalid key version.")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.transaction():
                with active_conn.cursor() as cur:
                    cur.execute(
                        _LOCK_AND_VERIFY_OWNER_SHARE_SQL,
                        (oid, oid, fid, oid),
                    )
                    owner_row = cur.fetchone()
                    if owner_row is None:
                        return None

                    owner_key_version = owner_row[2]
                    if (
                        isinstance(owner_key_version, bool)
                        or not isinstance(owner_key_version, int)
                        or owner_key_version < 1
                    ):
                        raise FileRepositoryError("Invalid owner key version.")
                    if key_version is not None and key_version != owner_key_version:
                        raise FileRepositoryError(
                            "File key version changed. Please retry."
                        )

                    cur.execute(
                        _INSERT_RECIPIENT_FILE_ACCESS_SQL,
                        (fid, rid, recipient_wrapped_dek, owner_key_version),
                    )
                    access_row = cur.fetchone()
                    if access_row is None:
                        raise FileRepositoryError("Unable to store recipient file access.")

                    cur.execute(
                        _INSERT_RECIPIENT_DOWNLOAD_POLICY_SQL,
                        (fid, rid),
                    )
                    policy_row = cur.fetchone()
                    if policy_row is None:
                        raise FileRepositoryError("Unable to store recipient access policy.")

                    # Do not record recipient ID; schema has no target-user column.
                    log_event(
                        action="share.grant",
                        result="success",
                        actor_user_id=oid,
                        file_id=fid,
                        conn=active_conn,
                    )
    except (ShareAlreadyExistsError, FileRepositoryError):
        raise
    except pg_errors.UniqueViolation as exc:
        constraint = getattr(getattr(exc, "diag", None), "constraint_name", None)
        if constraint in {"uq_file_access_active_grant", "uq_access_policies_active"}:
            raise ShareAlreadyExistsError(
                "This file is already shared with that user."
            ) from None
        raise FileRepositoryError("Invalid file share metadata.") from None
    except (
        pg_errors.ForeignKeyViolation,
        pg_errors.CheckViolation,
        pg_errors.NotNullViolation,
        pg_errors.DataError,
    ):
        raise FileRepositoryError("Invalid file share metadata.") from None
    except (AuditRepositoryError, DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to create file share.") from None

    return ShareRecord(
        file_access_id=access_row[0],
        access_policy_id=policy_row[0],
        file_id=fid,
        recipient_user_id=rid,
        permission="download",
        key_version=owner_key_version,
        granted_at=access_row[1],
    )


def get_owner_revocation_context(
    file_id: UUID | str,
    owner_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> OwnerRevocationContext | None:
    """Return encrypted file state and active grant recipients for active owner.

    Returns ``None`` identically for missing files, non-owners, and revoked
    owner records so callers never leak file existence.
    """
    fid = _normalize_uuid(file_id, "file ID")
    oid = _normalize_uuid(owner_id, "owner ID")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(
                    _SELECT_OWNER_REVOCATION_FILE_SQL,
                    (oid, oid, fid, oid),
                )
                file_row = cur.fetchone()
                if file_row is None:
                    return None

                cur.execute(_SELECT_FILE_ACTIVE_GRANTS_WITH_KEYS_SQL, (fid,))
                grant_rows = cur.fetchall()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to retrieve file revocation context.") from None

    active_grants = tuple(
        ActiveGrantRecipient(
            user_id=row[0],
            rsa_public_key=row[1],
            key_version=row[2],
        )
        for row in grant_rows
    )

    return OwnerRevocationContext(
        file_id=file_row[0],
        owner_id=file_row[1],
        encrypted_filename=bytes(file_row[2]),
        encrypted_filename_nonce=bytes(file_row[3]),
        original_size_bytes=file_row[4],
        encrypted_size_bytes=file_row[5],
        object_key=file_row[6],
        file_hash=file_row[7],
        owner_wrapped_dek=bytes(file_row[8]),
        key_version=file_row[9],
        active_grants=active_grants,
    )


def get_recipient_grant_status(
    file_id: UUID | str,
    recipient_user_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> str | None:
    """Return latest ``file_access.status`` for ``(file_id, recipient_user_id)``."""
    fid = _normalize_uuid(file_id, "file ID")
    rid = _normalize_uuid(recipient_user_id, "recipient user ID")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(_SELECT_RECIPIENT_GRANT_STATUS_SQL, (fid, rid))
                row = cur.fetchone()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to retrieve recipient access status.") from None

    return row[0] if row is not None else None


def rotate_file_key_and_revoke_recipient(
    *,
    file_id: UUID | str,
    owner_id: UUID | str,
    revoked_user_id: UUID | str,
    expected_old_object_key: str,
    expected_old_file_hash: str,
    expected_old_key_version: int,
    new_object_key: str,
    new_file_hash: str,
    new_encrypted_filename: bytes,
    new_encrypted_filename_nonce: bytes,
    rewrapped_deks_by_user_id: dict[UUID, bytes],
    conn: psycopg.Connection | None = None,
) -> RevocationCommitRecord:
    """Atomically rotate a file's DEK metadata, revoke one recipient, and audit.

    Locks ``files``, active ``file_access``, and active ``access_policies`` rows
    with ``FOR UPDATE`` inside a single PostgreSQL transaction so concurrent
    shares, revocations, or rotations cannot race or leave stale wrapped DEKs.

    Raises:
        ValueError: On invalid arguments before touching PostgreSQL.
        ConcurrentFileModificationError: If file metadata, key version, or the
            exact set of active recipients changed since the snapshot was read.
        GrantAlreadyRevokedError: If the target recipient is already revoked.
        GrantNotFoundError: If the target recipient has no active grant.
        FileRepositoryError: On unauthorized ownership, audit failure, or DB error.
    """
    fid = _normalize_uuid(file_id, "file ID")
    oid = _normalize_uuid(owner_id, "owner ID")
    rid = _normalize_uuid(revoked_user_id, "recipient user ID")

    if rid == oid:
        raise ValueError("Cannot revoke the file owner's access.")
    if (
        not isinstance(expected_old_object_key, str)
        or not (1 <= len(expected_old_object_key) <= 512)
        or not isinstance(new_object_key, str)
        or not (1 <= len(new_object_key) <= 512)
        or new_object_key == expected_old_object_key
    ):
        raise ValueError("Invalid object storage keys for rotation.")
    if (
        not isinstance(expected_old_file_hash, str)
        or not _SHA256_HEX_RE.fullmatch(expected_old_file_hash)
        or not isinstance(new_file_hash, str)
        or not _SHA256_HEX_RE.fullmatch(new_file_hash)
    ):
        raise ValueError("Invalid file SHA-256 hash.")
    if (
        isinstance(expected_old_key_version, bool)
        or not isinstance(expected_old_key_version, int)
        or expected_old_key_version < 1
    ):
        raise ValueError("Invalid key version.")
    if not isinstance(new_encrypted_filename, bytes) or len(new_encrypted_filename) < 16:
        raise ValueError("Invalid encrypted filename.")
    if (
        not isinstance(new_encrypted_filename_nonce, bytes)
        or len(new_encrypted_filename_nonce) != 12
    ):
        raise ValueError("Invalid encrypted filename nonce.")
    if (
        not isinstance(rewrapped_deks_by_user_id, dict)
        or oid not in rewrapped_deks_by_user_id
        or rid in rewrapped_deks_by_user_id
    ):
        raise ValueError("Invalid re-wrapped DEK map.")
    for uid_key, wrapped_val in rewrapped_deks_by_user_id.items():
        if not isinstance(uid_key, UUID) or not isinstance(wrapped_val, bytes) or len(wrapped_val) == 0:
            raise ValueError("Invalid re-wrapped DEK entry.")

    new_key_version = expected_old_key_version + 1
    expected_active_user_ids = {rid} | set(rewrapped_deks_by_user_id.keys())

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.transaction():
                with active_conn.cursor() as cur:
                    # 1. Lock files row and verify snapshot has not drifted.
                    cur.execute(_LOCK_FILE_FOR_ROTATION_SQL, (fid, oid))
                    locked_file = cur.fetchone()
                    if locked_file is None:
                        raise FileRepositoryError("File not found or not owned by user.")
                    if (
                        locked_file[2] != expected_old_object_key
                        or locked_file[3] != expected_old_file_hash
                    ):
                        raise ConcurrentFileModificationError(
                            "File changed during revocation. Please retry."
                        )

                    # 2. Lock all active file_access rows in stable order.
                    cur.execute(_LOCK_ACTIVE_FILE_ACCESS_SQL, (fid,))
                    locked_grants = cur.fetchall()
                    active_user_ids = {row[1] for row in locked_grants}

                    if rid not in active_user_ids:
                        cur.execute(_SELECT_RECIPIENT_GRANT_STATUS_SQL, (fid, rid))
                        status_row = cur.fetchone()
                        if status_row is not None and status_row[0] == "revoked":
                            raise GrantAlreadyRevokedError(
                                "Access for that recipient has already been revoked."
                            )
                        raise GrantNotFoundError(
                            "Recipient does not currently have active access."
                        )

                    if oid not in active_user_ids:
                        raise FileRepositoryError("Active owner grant not found.")
                    if active_user_ids != expected_active_user_ids:
                        raise ConcurrentFileModificationError(
                            "Active recipients changed during revocation. Please retry."
                        )
                    if any(row[2] != expected_old_key_version for row in locked_grants):
                        raise ConcurrentFileModificationError(
                            "File key version changed during revocation. Please retry."
                        )

                    # 3. Lock active access_policies rows and verify ownership & target policy.
                    cur.execute(_LOCK_ACTIVE_ACCESS_POLICIES_SQL, (fid,))
                    locked_policies = cur.fetchall()
                    has_owner_policy = any(
                        row[1] == oid and row[2] == "owner" for row in locked_policies
                    )
                    has_target_non_owner_policy = any(
                        row[1] == rid and row[2] != "owner" for row in locked_policies
                    )
                    if not has_owner_policy:
                        raise FileRepositoryError("Active owner policy not found.")
                    if not has_target_non_owner_policy:
                        raise ConcurrentFileModificationError(
                            "Recipient policy changed during revocation. Please retry."
                        )

                    # 4. Point files row to rotated object key, hash, and filename envelope.
                    cur.execute(
                        _UPDATE_ROTATED_FILE_SQL,
                        (
                            new_encrypted_filename,
                            new_encrypted_filename_nonce,
                            new_object_key,
                            new_file_hash,
                            fid,
                            oid,
                            expected_old_object_key,
                            expected_old_file_hash,
                        ),
                    )
                    if cur.fetchone() is None:
                        raise ConcurrentFileModificationError(
                            "File changed during revocation. Please retry."
                        )

                    # 5. Revoke target recipient's file_access and non-owner access_policies.
                    cur.execute(_REVOKE_RECIPIENT_FILE_ACCESS_SQL, (fid, rid))
                    if cur.fetchone() is None:
                        raise ConcurrentFileModificationError(
                            "Recipient grant changed during revocation. Please retry."
                        )
                    cur.execute(_REVOKE_RECIPIENT_ACCESS_POLICIES_SQL, (fid, rid))
                    if cur.fetchone() is None:
                        raise ConcurrentFileModificationError(
                            "Recipient policy changed during revocation. Please retry."
                        )

                    # 6. Update owner and every remaining active recipient to the new DEK.
                    for target_uid, wrapped_dek in rewrapped_deks_by_user_id.items():
                        cur.execute(
                            _UPDATE_ACTIVE_WRAPPED_DEK_SQL,
                            (
                                wrapped_dek,
                                new_key_version,
                                fid,
                                target_uid,
                                expected_old_key_version,
                            ),
                        )
                        if cur.fetchone() is None:
                            raise ConcurrentFileModificationError(
                                "Active grant changed during revocation. Please retry."
                            )

                    # 7. Atomically record share.revoke without recipient PII.
                    log_event(
                        action="share.revoke",
                        result="success",
                        actor_user_id=oid,
                        file_id=fid,
                        conn=active_conn,
                    )
    except (
        ConcurrentFileModificationError,
        GrantAlreadyRevokedError,
        GrantNotFoundError,
        FileRepositoryError,
    ):
        raise
    except (
        pg_errors.UniqueViolation,
        pg_errors.ForeignKeyViolation,
        pg_errors.CheckViolation,
        pg_errors.NotNullViolation,
        pg_errors.DataError,
    ):
        raise FileRepositoryError("Invalid revocation metadata.") from None
    except (AuditRepositoryError, DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to complete access revocation.") from None

    return RevocationCommitRecord(
        file_id=fid,
        new_key_version=new_key_version,
        rotated_recipient_count=len(rewrapped_deks_by_user_id),
        old_object_key=expected_old_object_key,
        new_object_key=new_object_key,
    )
