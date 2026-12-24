"""Secure PostgreSQL repository layer for VaultLayer ``recovery_codes``.

Matches the exact ``recovery_codes`` table and partial unique index
``uq_recovery_codes_one_unused_per_user`` in ``migrations/0001_initial_schema.sql``.

Stores encoded salted slow password-hash representations only — never plaintext
recovery credentials. Recovery verification belongs in the service layer (not
here). Do not expose ``RecoveryRecord`` objects through Flask routes or JSON.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import psycopg
from psycopg import errors as pg_errors

from app.crypto.passwords import parse_password_hash
from app.models.database import DatabaseConnectionError, db_connection


_RECOVERY_COLUMNS = "id, user_id, recovery_code_hash, created_at, used_at"

_INSERT_RECOVERY_SQL = f"""
    INSERT INTO recovery_codes (user_id, recovery_code_hash)
    VALUES (%s, %s)
    RETURNING {_RECOVERY_COLUMNS}
"""

_SELECT_ACTIVE_RECOVERY_SQL = f"""
    SELECT {_RECOVERY_COLUMNS}
    FROM recovery_codes
    WHERE user_id = %s AND used_at IS NULL
"""

_MARK_RECOVERY_USED_SQL = """
    UPDATE recovery_codes
    SET used_at = CURRENT_TIMESTAMP
    WHERE id = %s AND used_at IS NULL
    RETURNING id
"""


class RecoveryRepositoryError(Exception):
    """Safe, generic error raised for recovery-code database failures."""


class ActiveRecoveryRecordExistsError(RecoveryRepositoryError):
    """Raised when the user already has an active unused recovery record."""


class DuplicateRecoveryHashError(RecoveryRepositoryError):
    """Raised when the recovery hash conflicts with an existing record."""


@dataclass(frozen=True)
class RecoveryRecord:
    """Representation of a ``recovery_codes`` row (no plaintext credential)."""

    id: UUID
    user_id: UUID
    recovery_code_hash: str
    created_at: datetime
    used_at: datetime | None

    def __repr__(self) -> str:
        """Redact the stored recovery hash from logs and tracebacks."""
        return (
            f"RecoveryRecord(id={self.id!r}, user_id={self.user_id!r}, "
            f"recovery_code_hash=<REDACTED>, created_at={self.created_at!r}, "
            f"used_at={self.used_at!r})"
        )


def _row_to_recovery_record(row: tuple) -> RecoveryRecord:
    """Map an explicit _RECOVERY_COLUMNS tuple to a RecoveryRecord."""
    return RecoveryRecord(
        id=row[0],
        user_id=row[1],
        recovery_code_hash=row[2],
        created_at=row[3],
        used_at=row[4],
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
    """Validate and normalize a UUID before executing any database query."""
    if isinstance(value, UUID):
        return value
    if isinstance(value, str):
        try:
            return UUID(value)
        except ValueError:
            raise ValueError(f"Invalid {label} format.") from None
    raise ValueError(f"Invalid {label} format.")


def _validate_encoded_hash(recovery_code_hash: object) -> str:
    """Validate recovery_code_hash against VaultLayer's exact scrypt format.

    Reuses ``app.crypto.passwords.parse_password_hash`` so format, parameter,
    canonical Base64URL, salt, digest, and length requirements stay in sync
    without importing or calling ``verify_password()``.
    """
    try:
        parse_password_hash(recovery_code_hash)  # type: ignore[arg-type]
    except ValueError:
        raise ValueError(
            "Recovery code hash must be a valid encoded VaultLayer scrypt hash."
        ) from None
    return recovery_code_hash  # type: ignore[return-value]


def create_recovery_record(
    user_id: UUID | str,
    recovery_code_hash: str,
    *,
    conn: psycopg.Connection | None = None,
) -> RecoveryRecord:
    """Insert a hashed recovery credential inside a transaction.

    Raises:
        ValueError: If ``user_id`` or ``recovery_code_hash`` is invalid.
        ActiveRecoveryRecordExistsError: If the user already has an unused
            recovery record or the hash duplicates an existing record.
        RecoveryRepositoryError: On other database or connection failures.
    """
    normalized_user_id = _normalize_uuid(user_id, "user ID")
    validated_hash = _validate_encoded_hash(recovery_code_hash)

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.transaction():
                with active_conn.cursor() as cur:
                    cur.execute(
                        _INSERT_RECOVERY_SQL, (normalized_user_id, validated_hash)
                    )
                    row = cur.fetchone()
    except pg_errors.UniqueViolation as exc:
        constraint_name = getattr(getattr(exc, "diag", None), "constraint_name", None)
        if constraint_name == "uq_recovery_codes_one_unused_per_user":
            raise ActiveRecoveryRecordExistsError(
                "An active recovery record already exists for this user."
            ) from None
        if constraint_name == "uq_recovery_codes_hash":
            raise DuplicateRecoveryHashError(
                "Unable to create recovery record due to a duplicate hash conflict."
            ) from None
        raise RecoveryRepositoryError(
            "Unable to create recovery record due to a uniqueness conflict."
        ) from None
    except (
        pg_errors.ForeignKeyViolation,
        pg_errors.CheckViolation,
        pg_errors.NotNullViolation,
        pg_errors.DataError,
    ):
        raise RecoveryRepositoryError("Invalid recovery record data.") from None
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise RecoveryRepositoryError("Unable to create recovery record.") from None

    if row is None:
        raise RecoveryRepositoryError("Unable to create recovery record.")

    return _row_to_recovery_record(row)


def get_active_recovery_record(
    user_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> RecoveryRecord | None:
    """Return the user's single active (unused) recovery record, or None."""
    normalized_user_id = _normalize_uuid(user_id, "user ID")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(_SELECT_ACTIVE_RECOVERY_SQL, (normalized_user_id,))
                row = cur.fetchone()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise RecoveryRepositoryError(
            "Unable to retrieve active recovery record."
        ) from None

    if row is None:
        return None
    return _row_to_recovery_record(row)


def mark_recovery_record_used(
    recovery_record_id: UUID | str,
    *,
    conn: psycopg.Connection | None = None,
) -> bool:
    """Atomically mark an unused recovery record as used.

    Uses a single conditional ``UPDATE ... WHERE id = %s AND used_at IS NULL
    RETURNING id`` inside a transaction so concurrent redemptions cannot both
    succeed.

    Returns:
        True if and only if exactly one unused record was marked used;
        False if the record does not exist or was already used.
    """
    normalized_id = _normalize_uuid(recovery_record_id, "recovery record ID")

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.transaction():
                with active_conn.cursor() as cur:
                    cur.execute(_MARK_RECOVERY_USED_SQL, (normalized_id,))
                    rows = cur.fetchall()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise RecoveryRepositoryError(
            "Unable to update recovery record status."
        ) from None

    return len(rows) == 1
