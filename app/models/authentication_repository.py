"""Restricted PostgreSQL data access for VaultLayer authentication workflows.

Kept strictly separate from ``app.models.user_repository.UserRecord`` so
credential fields are never returned by public user lookups. Recovery columns
(``recovery_wrapped_private_key`` and ``recovery_salt``) are intentionally
excluded because they are not required for login.

Do not expose ``AuthenticationRecord`` objects through Flask routes or JSON
responses, and never log their contents.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import UUID

import psycopg

from app.models.database import DatabaseConnectionError, db_connection


MAX_EMAIL_LENGTH = 254  # Matches chk_users_email_length in 0001_initial_schema.sql

_SELECT_AUTH_RECORD_BY_EMAIL_SQL = """
    SELECT
        id,
        username,
        email,
        password_hash,
        rsa_public_key,
        encrypted_private_key,
        private_key_salt,
        account_status
    FROM users
    WHERE LOWER(email) = LOWER(%s)
"""


class AuthenticationRepositoryError(Exception):
    """Safe, generic error raised for authentication data-access failures."""


@dataclass(frozen=True)
class AuthenticationRecord:
    """Restricted credential record used solely by authentication workflows."""

    id: UUID
    username: str
    email: str
    password_hash: str
    rsa_public_key: str
    encrypted_private_key: bytes
    private_key_salt: bytes
    account_status: str

    def __repr__(self) -> str:
        """Redact sensitive credential fields to prevent accidental leakage."""
        return (
            f"AuthenticationRecord(id={self.id!r}, username={self.username!r}, "
            f"email=<REDACTED>, password_hash=<REDACTED>, "
            f"rsa_public_key=<{len(self.rsa_public_key)} chars>, "
            f"encrypted_private_key=<{len(self.encrypted_private_key)} bytes>, "
            f"private_key_salt=<{len(self.private_key_salt)} bytes>, "
            f"account_status={self.account_status!r})"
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


def _validate_email_input(email: object) -> str:
    """Reject empty, non-string, or oversized emails before touching PostgreSQL."""
    if not isinstance(email, str):
        raise ValueError("Email must be a string.")
    if not email.strip():
        raise ValueError("Email must not be empty.")
    if len(email) > MAX_EMAIL_LENGTH:
        raise ValueError("Email exceeds maximum allowed length.")
    return email


def get_authentication_record_by_email(
    email: str,
    *,
    conn: psycopg.Connection | None = None,
) -> AuthenticationRecord | None:
    """Retrieve a restricted ``AuthenticationRecord`` by email (case-insensitive).

    Never selects recovery material, never uses ``SELECT *``, and never closes
    a caller-provided connection. Returns ``None`` when no matching user exists.

    Raises:
        ValueError: If ``email`` is empty, non-string, or exceeds 254 characters.
        AuthenticationRepositoryError: On database or connection failure.
    """
    validated_email = _validate_email_input(email)

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(_SELECT_AUTH_RECORD_BY_EMAIL_SQL, (validated_email,))
                row = cur.fetchone()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise AuthenticationRepositoryError(
            "Unable to retrieve authentication record."
        ) from None

    if row is None:
        return None

    return AuthenticationRecord(
        id=row[0],
        username=row[1],
        email=row[2],
        password_hash=row[3],
        rsa_public_key=row[4],
        encrypted_private_key=row[5],
        private_key_salt=row[6],
        account_status=row[7],
    )
