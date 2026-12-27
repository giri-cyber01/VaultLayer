"""Secure user registration service for VaultLayer.

Orchestrates existing approved modules without duplicating crypto or SQL:
    - ``app.crypto.passwords.hash_password`` (scrypt password & recovery hashes)
    - ``app.crypto.keys.generate_rsa_keypair`` (fixed RSA-2048 key pair)
    - ``app.crypto.private_key_protection.encrypt_private_key`` (password & recovery
      envelopes using independent random salts and nonces)
    - ``app.models.user_repository.create_user`` (parameterized DB insert)
    - ``app.models.recovery_repository.create_recovery_record`` (hashed recovery
      credential insert in the same PostgreSQL transaction)

Atomic transaction design:
    All cryptographic work runs in memory BEFORE acquiring a database
    connection so the transaction stays short. One connection and one outer
    ``active_conn.transaction()`` wrap both ``create_user`` and
    ``create_recovery_record`` (psycopg 3 automatically uses savepoints for
    nested transaction blocks). If either insert fails, the outer transaction
    rolls back so no account can be left without its recovery record.

Recovery credential note:
    A 256-bit high-entropy recovery credential is generated via
    ``secrets.token_urlsafe(32)`` (43 URL-safe ASCII characters) and returned
    EXACTLY ONCE inside ``RegistrationResult.recovery_credential``. Only its
    salted slow ``scrypt`` hash is stored in ``recovery_codes``. The user must
    save the plaintext credential securely; VaultLayer never persists, logs, or
    sends it externally, and cannot regenerate it on later logins.

Memory note:
    Because Python ``bytes`` and ``str`` objects are immutable, dropping local
    references with ``del`` does not guarantee secure erasure from heap memory.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import re
import secrets

import psycopg

from app.crypto.keys import generate_rsa_keypair
from app.crypto.passwords import MAX_PASSWORD_BYTES, hash_password
from app.crypto.private_key_protection import (
    FORMAT_VERSION,
    SCRYPT_SALT_BYTES,
    encrypt_private_key,
)
from app.models.audit_repository import AuditRepositoryError, log_event
from app.models.database import DatabaseConnectionError, db_connection
from app.models.recovery_repository import (
    ActiveRecoveryRecordExistsError,
    DuplicateRecoveryHashError,
    RecoveryRepositoryError,
    create_recovery_record,
)
from app.models.user_repository import (
    UserAlreadyExistsError,
    UserRecord,
    UserRepositoryError,
    create_user,
)


# Validation rules aligned with migrations/0001_initial_schema.sql.
_USERNAME_MIN_LEN = 3
_USERNAME_MAX_LEN = 32
_USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]+$")

_EMAIL_MIN_LEN = 3
_EMAIL_MAX_LEN = 254
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# 32 random bytes (256 bits) -> 43-char URL-safe Base64 string.
RECOVERY_CREDENTIAL_BYTES = 32


class RegistrationError(Exception):
    """Safe, generic error raised when user registration cannot be completed."""


class RegistrationValidationError(RegistrationError):
    """Raised when username, email, or password fails basic validation."""


class RegistrationConflictError(RegistrationError):
    """Raised when a user with the requested username or email already exists."""


@dataclass(frozen=True)
class RegistrationResult:
    """Result returned once after successful registration."""

    user: UserRecord
    recovery_credential: str

    def __repr__(self) -> str:
        """Redact the one-time recovery credential in logs and tracebacks."""
        return (
            f"RegistrationResult(user={self.user!r}, "
            "recovery_credential=<REDACTED>)"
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


def _validate_inputs(username: object, email: object, password: object) -> None:
    """Validate username, email, and password without silently altering them."""
    if not isinstance(username, str):
        raise RegistrationValidationError("Username must be a string.")
    if not (_USERNAME_MIN_LEN <= len(username) <= _USERNAME_MAX_LEN):
        raise RegistrationValidationError(
            f"Username must be between {_USERNAME_MIN_LEN} and {_USERNAME_MAX_LEN} characters."
        )
    if not _USERNAME_PATTERN.fullmatch(username):
        raise RegistrationValidationError(
            "Username may contain only letters, numbers, underscores, dots, and hyphens."
        )

    if not isinstance(email, str):
        raise RegistrationValidationError("Email must be a string.")
    if not (_EMAIL_MIN_LEN <= len(email) <= _EMAIL_MAX_LEN):
        raise RegistrationValidationError(
            f"Email must be between {_EMAIL_MIN_LEN} and {_EMAIL_MAX_LEN} characters."
        )
    if not _EMAIL_PATTERN.fullmatch(email):
        raise RegistrationValidationError("Email address format is invalid.")

    if not isinstance(password, str):
        raise RegistrationValidationError("Password must be a string.")
    if len(password) == 0:
        raise RegistrationValidationError("Password must not be empty.")
    try:
        password_bytes = password.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise RegistrationValidationError("Password encoding is invalid.") from None
    if len(password_bytes) > MAX_PASSWORD_BYTES:
        raise RegistrationValidationError(
            f"Password must not exceed {MAX_PASSWORD_BYTES} UTF-8 bytes."
        )


def _extract_envelope_salt(envelope: bytes) -> bytes:
    """Extract the 16-byte scrypt salt from a private_key_protection envelope.

    Matches ``app/crypto/private_key_protection.py`` v0x01 framing:
        byte 0               -> format version (0x01)
        bytes 1..1+salt_len  -> random scrypt salt (16 bytes)
    """
    salt_end = 1 + SCRYPT_SALT_BYTES
    if not isinstance(envelope, bytes) or len(envelope) < salt_end:
        raise RegistrationError("Unable to complete user registration.")
    if envelope[0] != FORMAT_VERSION:
        raise RegistrationError("Unable to complete user registration.")
    return envelope[1:salt_end]


def register_user(
    *,
    username: str,
    email: str,
    password: str,
    conn: psycopg.Connection | None = None,
) -> RegistrationResult:
    """Atomically create a user account and its hashed recovery record.

    If ``conn`` is omitted, acquires a single connection via ``db_connection()``
    and closes it after committing or rolling back the outer transaction. If
    ``conn`` is provided, reuses it inside an outer transaction/savepoint
    without closing it.

    Raises:
        RegistrationValidationError: On invalid username, email, or password.
        RegistrationConflictError: If username or email already exists.
        RegistrationError: On cryptographic, envelope, recovery, or DB failure.
    """
    _validate_inputs(username, email, password)

    private_key_pem: bytes | None = None
    password_hash: str | None = None
    encrypted_private_key: bytes | None = None
    recovery_wrapped_private_key: bytes | None = None
    recovery_credential: str | None = None
    recovery_code_hash: str | None = None

    try:
        # Phase 1: perform all cryptographic work in memory before opening DB.
        try:
            password_hash = hash_password(password)
            keypair = generate_rsa_keypair()
            private_key_pem = keypair.private_key_pem

            encrypted_private_key = encrypt_private_key(private_key_pem, password)
            private_key_salt = _extract_envelope_salt(encrypted_private_key)

            # High-entropy 256-bit recovery credential protected with its own
            # independent salt and nonce, and hashed for single-use verification.
            recovery_credential = secrets.token_urlsafe(RECOVERY_CREDENTIAL_BYTES)
            recovery_wrapped_private_key = encrypt_private_key(
                private_key_pem, recovery_credential
            )
            recovery_salt = _extract_envelope_salt(recovery_wrapped_private_key)
            recovery_code_hash = hash_password(recovery_credential)

            if private_key_salt == recovery_salt:
                raise RegistrationError("Unable to complete user registration.")

            public_key_str = keypair.public_key_pem.decode("ascii")
        except RegistrationError:
            raise
        except (TypeError, ValueError, UnicodeDecodeError, OSError, MemoryError):
            raise RegistrationError("Unable to complete user registration.") from None

        # Phase 2: insert user + hashed recovery record in ONE outer transaction.
        try:
            with _acquire_connection(conn) as active_conn:
                with active_conn.transaction():
                    user = create_user(
                        username=username,
                        email=email,
                        password_hash=password_hash,
                        rsa_public_key=public_key_str,
                        encrypted_private_key=encrypted_private_key,
                        private_key_salt=private_key_salt,
                        recovery_wrapped_private_key=recovery_wrapped_private_key,
                        recovery_salt=recovery_salt,
                        conn=active_conn,
                    )
                    create_recovery_record(
                        user.id,
                        recovery_code_hash,
                        conn=active_conn,
                    )
                    log_event(
                        action="auth.register",
                        result="success",
                        actor_user_id=user.id,
                        file_id=None,
                        conn=active_conn,
                    )
        except UserAlreadyExistsError:
            raise RegistrationConflictError(
                "An account with that username or email already exists."
            ) from None
        except (
            ActiveRecoveryRecordExistsError,
            DuplicateRecoveryHashError,
            RecoveryRepositoryError,
            UserRepositoryError,
            AuditRepositoryError,
            DatabaseConnectionError,
            psycopg.Error,
            ValueError,
            RuntimeError,
        ):
            raise RegistrationError("Unable to complete user registration.") from None

        return RegistrationResult(
            user=user,
            recovery_credential=recovery_credential,
        )
    finally:
        # Remove local references promptly (immutable bytes/str cannot be zeroed).
        del private_key_pem
        del password_hash
        del encrypted_private_key
        del recovery_wrapped_private_key
        del recovery_credential
        del recovery_code_hash
