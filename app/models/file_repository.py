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


class FileRepositoryError(Exception):
    """Safe, generic error raised for file metadata database failures."""


class QuotaExceededError(FileRepositoryError):
    """Raised when an upload would exceed the user's storage quota."""


class GlobalQuotaExceededError(FileRepositoryError):
    """Raised when an upload would exceed the global storage soft limit."""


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
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise FileRepositoryError("Unable to store file metadata.") from None

    return _row_to_file_record(file_row)
