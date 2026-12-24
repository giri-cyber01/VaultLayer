"""Secure PostgreSQL repository layer for VaultLayer ``users`` records.

Uses parameterized SQL exclusively against the existing ``users`` schema
defined in ``migrations/0001_initial_schema.sql``. Lookup and creation
functions return ``UserRecord`` objects containing ONLY non-sensitive account
fields — password hashes, encrypted private keys, salts, and recovery envelopes
are never selected or returned by this module.

Never log passwords, hashes, private keys, recovery material, or raw DB errors.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import psycopg
from psycopg import errors as pg_errors

from app.models.database import DatabaseConnectionError, db_connection


DEFAULT_STORAGE_QUOTA_BYTES = 26_214_400  # 25 MiB (matches schema default)
ALLOWED_ACCOUNT_STATUSES = frozenset(
    {"active", "suspended", "pending_verification", "deleted"}
)
MIN_ENVELOPE_BYTES = 29  # 1-byte version + 12-byte nonce + 16-byte GCM tag
MIN_SALT_BYTES = 16

# Explicit non-sensitive column list; never use SELECT * on users.
_PUBLIC_USER_COLUMNS = (
    "id, username, email, rsa_public_key, "
    "storage_used_bytes, storage_quota_bytes, account_status, created_at"
)

_INSERT_USER_SQL = f"""
    INSERT INTO users (
        username,
        email,
        password_hash,
        rsa_public_key,
        encrypted_private_key,
        private_key_salt,
        recovery_wrapped_private_key,
        recovery_salt,
        storage_used_bytes,
        storage_quota_bytes,
        account_status
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    RETURNING {_PUBLIC_USER_COLUMNS}
"""

_SELECT_USER_BY_ID_SQL = f"""
    SELECT {_PUBLIC_USER_COLUMNS}
    FROM users
    WHERE id = %s
"""

_SELECT_USER_BY_EMAIL_SQL = f"""
    SELECT {_PUBLIC_USER_COLUMNS}
    FROM users
    WHERE LOWER(email) = LOWER(%s)
"""

_SELECT_USER_BY_USERNAME_SQL = f"""
    SELECT {_PUBLIC_USER_COLUMNS}
    FROM users
    WHERE LOWER(username) = LOWER(%s)
"""


class UserRepositoryError(Exception):
    """Safe, generic error raised for user repository database failures."""


class UserAlreadyExistsError(UserRepositoryError):
    """Raised when username or email violates uniqueness constraints."""


@dataclass(frozen=True)
class UserRecord:
    """Non-sensitive representation of a VaultLayer user row."""

    id: UUID
    username: str
    email: str
    rsa_public_key: str
    storage_used_bytes: int
    storage_quota_bytes: int
    account_status: str
    created_at: datetime


def _row_to_user_record(row: tuple) -> UserRecord:
    """Map an explicit _PUBLIC_USER_COLUMNS result row to a UserRecord."""
    return UserRecord(
        id=row[0],
        username=row[1],
        email=row[2],
        rsa_public_key=row[3],
        storage_used_bytes=row[4],
        storage_quota_bytes=row[5],
        account_status=row[6],
        created_at=row[7],
    )


@contextmanager
def _acquire_connection(
    conn: psycopg.Connection | None,
) -> Iterator[tuple[psycopg.Connection, bool]]:
    """Yield ``(connection, owns_connection)``.

    When a caller passes an existing connection, it is reused without opening
    or closing it. Otherwise, a connection is acquired via ``db_connection()``
    and closed automatically on exit.
    """
    if conn is not None:
        yield conn, False
        return

    with db_connection() as managed_conn:
        yield managed_conn, True


def _require_nonempty_str(value: object, message: str) -> str:
    """Validate that value is a non-empty string after checking whitespace."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(message)
    return value


def _require_bytes_min_len(value: object, min_len: int, message: str) -> bytes:
    """Validate that value is bytes with at least ``min_len`` bytes."""
    if not isinstance(value, bytes) or len(value) < min_len:
        raise ValueError(message)
    return value


def _normalize_user_id(user_id: UUID | str) -> UUID:
    """Normalize and validate a user UUID before querying PostgreSQL."""
    if isinstance(user_id, UUID):
        return user_id
    if isinstance(user_id, str):
        try:
            return UUID(user_id)
        except ValueError:
            raise ValueError("Invalid user ID format.") from None
    raise ValueError("Invalid user ID format.")


def create_user(
    *,
    username: str,
    email: str,
    password_hash: str,
    rsa_public_key: str,
    encrypted_private_key: bytes,
    private_key_salt: bytes,
    recovery_wrapped_private_key: bytes,
    recovery_salt: bytes,
    storage_used_bytes: int = 0,
    storage_quota_bytes: int = DEFAULT_STORAGE_QUOTA_BYTES,
    account_status: str = "active",
    conn: psycopg.Connection | None = None,
) -> UserRecord:
    """Insert a new user record atomically and return its public ``UserRecord``.

    If ``conn`` is omitted, opens a connection via ``db_connection()``, commits
    on success (rolling back on error), and closes it cleanly. If ``conn`` is
    provided, executes inside a transaction/savepoint without closing it so
    callers can compose multi-table registration workflows safely.

    Raises:
        ValueError: If input types or basic schema invariants are invalid.
        UserAlreadyExistsError: If username or email already exists.
        UserRepositoryError: On database or connection failure.
    """
    clean_username = _require_nonempty_str(username, "Username must be a non-empty string.")
    clean_email = _require_nonempty_str(email, "Email must be a non-empty string.")
    clean_pw_hash = _require_nonempty_str(
        password_hash, "Password hash must be a non-empty string."
    )
    clean_pubkey = _require_nonempty_str(
        rsa_public_key, "RSA public key must be a non-empty string."
    )
    raw_enc_priv = _require_bytes_min_len(
        encrypted_private_key, MIN_ENVELOPE_BYTES, "Invalid encrypted private key."
    )
    raw_priv_salt = _require_bytes_min_len(
        private_key_salt, MIN_SALT_BYTES, "Invalid private key salt."
    )
    raw_rec_priv = _require_bytes_min_len(
        recovery_wrapped_private_key,
        MIN_ENVELOPE_BYTES,
        "Invalid recovery-wrapped private key.",
    )
    raw_rec_salt = _require_bytes_min_len(
        recovery_salt, MIN_SALT_BYTES, "Invalid recovery salt."
    )

    if isinstance(storage_used_bytes, bool) or not isinstance(storage_used_bytes, int):
        raise ValueError("storage_used_bytes must be an integer.")
    if isinstance(storage_quota_bytes, bool) or not isinstance(storage_quota_bytes, int):
        raise ValueError("storage_quota_bytes must be an integer.")
    if storage_used_bytes < 0 or storage_quota_bytes <= 0:
        raise ValueError("Invalid storage counter values.")
    if storage_used_bytes > storage_quota_bytes:
        raise ValueError("storage_used_bytes cannot exceed storage_quota_bytes.")
    if not isinstance(account_status, str) or account_status not in ALLOWED_ACCOUNT_STATUSES:
        raise ValueError("Invalid account status.")

    params = (
        clean_username,
        clean_email,
        clean_pw_hash,
        clean_pubkey,
        raw_enc_priv,
        raw_priv_salt,
        raw_rec_priv,
        raw_rec_salt,
        storage_used_bytes,
        storage_quota_bytes,
        account_status,
    )

    try:
        with _acquire_connection(conn) as (active_conn, _owns_conn):
            with active_conn.transaction():
                with active_conn.cursor() as cur:
                    cur.execute(_INSERT_USER_SQL, params)
                    row = cur.fetchone()
    except pg_errors.UniqueViolation:
        raise UserAlreadyExistsError(
            "A user with that username or email already exists."
        ) from None
    except (pg_errors.CheckViolation, pg_errors.NotNullViolation, pg_errors.DataError):
        raise UserRepositoryError("Invalid user data.") from None
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise UserRepositoryError("Unable to create user record.") from None

    if row is None:
        raise UserRepositoryError("Unable to create user record.")

    return _row_to_user_record(row)


def _fetch_single_user(
    sql: str,
    params: tuple,
    *,
    conn: psycopg.Connection | None = None,
) -> UserRecord | None:
    """Execute a parameterized single-row user lookup and return UserRecord or None."""
    try:
        with _acquire_connection(conn) as (active_conn, _owns_conn):
            with active_conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise UserRepositoryError("Unable to retrieve user record.") from None

    if row is None:
        return None
    return _row_to_user_record(row)


def get_user_by_id(
    user_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> UserRecord | None:
    """Retrieve a user's non-sensitive record by UUID, or None if not found."""
    normalized_id = _normalize_user_id(user_id)
    return _fetch_single_user(_SELECT_USER_BY_ID_SQL, (normalized_id,), conn=conn)


def get_user_by_email(
    email: str,
    *,
    conn: psycopg.Connection | None = None,
) -> UserRecord | None:
    """Retrieve a user's non-sensitive record by email (case-insensitive), or None."""
    clean_email = _require_nonempty_str(email, "Email must be a non-empty string.")
    return _fetch_single_user(_SELECT_USER_BY_EMAIL_SQL, (clean_email,), conn=conn)


def get_user_by_username(
    username: str,
    *,
    conn: psycopg.Connection | None = None,
) -> UserRecord | None:
    """Retrieve a user's non-sensitive record by username (case-insensitive), or None."""
    clean_username = _require_nonempty_str(
        username, "Username must be a non-empty string."
    )
    return _fetch_single_user(
        _SELECT_USER_BY_USERNAME_SQL, (clean_username,), conn=conn
    )
