"""Secure login and authentication service for VaultLayer.

Orchestrates existing approved modules without duplicating crypto or SQL:
    - ``app.models.authentication_repository.get_authentication_record_by_email``
    - ``app.crypto.passwords.verify_password`` (scrypt constant-time check)
    - ``app.crypto.private_key_protection.decrypt_private_key`` (AES-256-GCM)
    - ``app.crypto.keys.RSA_KEY_SIZE`` (fixed RSA-2048 correspondence check)

Important handling rules:
    - ``AuthenticationResult.private_key_pem`` is strictly for internal
      in-memory handoff to future cryptographic workflows. NEVER expose it in
      JSON responses, HTML templates, logs, tracebacks, or Flask sessions, and
      NEVER persist it to disk or the database.
    - Because Python ``bytes`` and ``str`` objects are immutable, dropping local
      references does not guarantee secure erasure from heap memory.
    - Rate limiting and CSRF protection belong in the Flask route layer.
"""

from dataclasses import dataclass
import secrets
from uuid import UUID

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import psycopg

from app.crypto.keys import RSA_KEY_SIZE
from app.crypto.passwords import MAX_PASSWORD_BYTES, hash_password, verify_password
from app.crypto.private_key_protection import (
    PrivateKeyDecryptionError,
    decrypt_private_key,
)
from app.models.authentication_repository import (
    MAX_EMAIL_LENGTH,
    AuthenticationRepositoryError,
    get_authentication_record_by_email,
)


GENERIC_AUTH_FAILURE_MESSAGE = "Invalid email or password."

# Lazily initialized per-process dummy hash so unknown-email requests perform
# comparable scrypt work without embedding a hardcoded hash literal in source.
_dummy_password_hash: str | None = None


class AuthenticationError(Exception):
    """Safe, generic error raised when authentication cannot be completed."""


class InvalidCredentialsError(AuthenticationError):
    """Raised on unknown email, wrong password, or inactive account."""


@dataclass(frozen=True)
class AuthenticatedUser:
    """Safe representation of an authenticated user (no credential material)."""

    id: UUID
    username: str
    email: str
    rsa_public_key: str
    account_status: str


@dataclass(frozen=True)
class AuthenticationResult:
    """Internal login result pairing a safe user object with decrypted key PEM."""

    user: AuthenticatedUser
    private_key_pem: bytes

    def __repr__(self) -> str:
        """Redact decrypted private-key material from logs and tracebacks."""
        return (
            f"AuthenticationResult(user={self.user!r}, "
            "private_key_pem=<REDACTED>)"
        )


def _get_dummy_password_hash() -> str:
    """Return a lazily generated scrypt hash used for unknown-email pacing."""
    global _dummy_password_hash
    if _dummy_password_hash is None:
        _dummy_password_hash = hash_password(secrets.token_urlsafe(32))
    return _dummy_password_hash


def _validate_login_inputs(email: object, password: object) -> None:
    """Validate login input types and basic length bounds without mutating them."""
    if not isinstance(email, str) or not email.strip() or len(email) > MAX_EMAIL_LENGTH:
        raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE)
    if not isinstance(password, str) or len(password) == 0:
        raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE)
    try:
        password_bytes = password.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE) from None
    if len(password_bytes) > MAX_PASSWORD_BYTES:
        raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE)


def _verify_keypair_correspondence(
    private_key_pem: bytes,
    stored_public_key_pem: str,
) -> None:
    """Verify the decrypted private key is RSA-2048 and matches the stored public key."""
    if not isinstance(stored_public_key_pem, str) or not stored_public_key_pem.strip():
        raise AuthenticationError("Unable to complete authentication.")

    try:
        private_key = serialization.load_pem_private_key(
            private_key_pem, password=None
        )
        public_key = serialization.load_pem_public_key(
            stored_public_key_pem.encode("ascii", errors="strict")
        )
    except (
        ValueError,
        TypeError,
        UnicodeEncodeError,
        UnsupportedAlgorithm,
        OSError,
        MemoryError,
    ):
        raise AuthenticationError("Unable to complete authentication.") from None

    if (
        not isinstance(private_key, rsa.RSAPrivateKey)
        or private_key.key_size != RSA_KEY_SIZE
        or not isinstance(public_key, rsa.RSAPublicKey)
        or public_key.key_size != RSA_KEY_SIZE
    ):
        raise AuthenticationError("Unable to complete authentication.")

    if private_key.public_key().public_numbers() != public_key.public_numbers():
        raise AuthenticationError("Unable to complete authentication.")


def authenticate_user(
    *,
    email: str,
    password: str,
    conn: psycopg.Connection | None = None,
) -> AuthenticationResult:
    """Authenticate a user with email and password and unlock their RSA private key.

    When ``conn`` is omitted, ``get_authentication_record_by_email()`` opens and
    closes its managed connection BEFORE expensive ``scrypt``/RSA work runs, so
    no database connection or transaction is held open during cryptography.
    When ``conn`` is provided, it is reused and NOT closed.

    Raises:
        InvalidCredentialsError: On invalid inputs, unknown email, wrong
            password, or non-active account status (generic message only).
        AuthenticationError: On database failure, corrupted stored envelope,
            or RSA public/private key mismatch.
    """
    _validate_login_inputs(email, password)

    try:
        record = get_authentication_record_by_email(email, conn=conn)
    except AuthenticationRepositoryError:
        raise AuthenticationError("Unable to complete authentication.") from None
    except ValueError:
        raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE) from None

    if record is None:
        # Spend comparable scrypt work to reduce simple timing enumeration.
        verify_password(password, _get_dummy_password_hash())
        raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE)

    password_valid = verify_password(password, record.password_hash)
    if not password_valid or record.account_status != "active":
        raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE)

    private_key_pem: bytes | None = None
    try:
        try:
            private_key_pem = decrypt_private_key(
                record.encrypted_private_key, password
            )
        except PrivateKeyDecryptionError:
            raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE) from None
        except (TypeError, ValueError, OSError, MemoryError):
            raise AuthenticationError("Unable to complete authentication.") from None

        _verify_keypair_correspondence(private_key_pem, record.rsa_public_key)

        user = AuthenticatedUser(
            id=record.id,
            username=record.username,
            email=record.email,
            rsa_public_key=record.rsa_public_key,
            account_status=record.account_status,
        )
        return AuthenticationResult(user=user, private_key_pem=private_key_pem)
    finally:
        del private_key_pem
