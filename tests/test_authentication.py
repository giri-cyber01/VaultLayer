"""Offline unit tests for VaultLayer's secure login and authentication service.

Uses real in-memory crypto helpers with mocked repository calls and fake
connections so no real user data is accessed or modified in Neon PostgreSQL.
"""

from contextlib import contextmanager
from dataclasses import fields
import unittest
from unittest.mock import patch
from uuid import uuid4

from app.auth.authentication import (
    GENERIC_AUTH_FAILURE_MESSAGE,
    AuthenticatedUser,
    AuthenticationError,
    AuthenticationResult,
    InvalidCredentialsError,
    authenticate_user,
)
from app.crypto.keys import generate_rsa_keypair
from app.crypto.passwords import MAX_PASSWORD_BYTES, hash_password
from app.crypto.private_key_protection import (
    SCRYPT_SALT_BYTES,
    encrypt_private_key,
)
from app.models.authentication_repository import (
    MAX_EMAIL_LENGTH,
    AuthenticationRecord,
    AuthenticationRepositoryError,
)


class _FakeCursor:
    def __init__(self, row=None) -> None:
        self.row = row

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, _sql, _params=None) -> None:
        return None

    def fetchone(self):
        return self.row


class _FakeConnection:
    def __init__(self, row=None) -> None:
        self._row = row
        self.closed = False

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self._row)

    def close(self) -> None:
        self.closed = True


class AuthenticationServiceTests(unittest.TestCase):
    """Verify login flow, generic failures, key checks, and connection safety."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.user_id = uuid4()
        cls.username = "alice_01"
        cls.email = "alice@example.com"
        cls.password = "VaultLayer-Login!2026"
        cls.password_hash = hash_password(cls.password)
        cls.keypair = generate_rsa_keypair()
        cls.other_keypair = generate_rsa_keypair()
        cls.encrypted_priv = encrypt_private_key(
            cls.keypair.private_key_pem, cls.password
        )
        cls.priv_salt = cls.encrypted_priv[1 : 1 + SCRYPT_SALT_BYTES]

    def _make_record(self, **overrides) -> AuthenticationRecord:
        base = dict(
            id=self.user_id,
            username=self.username,
            email=self.email,
            password_hash=self.password_hash,
            rsa_public_key=self.keypair.public_key_pem.decode("ascii"),
            encrypted_private_key=self.encrypted_priv,
            private_key_salt=self.priv_salt,
            account_status="active",
        )
        base.update(overrides)
        return AuthenticationRecord(**base)

    def test_successful_login_returns_safe_user_and_matching_private_key(self) -> None:
        record = self._make_record()
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=record,
        ):
            result = authenticate_user(email=self.email, password=self.password)

        self.assertIsInstance(result, AuthenticationResult)
        self.assertIsInstance(result.user, AuthenticatedUser)
        self.assertEqual(result.user.id, self.user_id)
        self.assertEqual(result.user.username, self.username)
        self.assertEqual(result.user.email, self.email)
        self.assertEqual(result.user.account_status, "active")
        self.assertEqual(result.private_key_pem, self.keypair.private_key_pem)

    def test_unknown_email_returns_generic_invalid_credentials(self) -> None:
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=None,
        ):
            with self.assertRaises(InvalidCredentialsError) as ctx:
                authenticate_user(email="nobody@example.com", password=self.password)
        self.assertEqual(str(ctx.exception), GENERIC_AUTH_FAILURE_MESSAGE)
        self.assertNotIn("nobody@example.com", str(ctx.exception))

    def test_incorrect_password_returns_generic_invalid_credentials(self) -> None:
        record = self._make_record()
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=record,
        ):
            with self.assertRaises(InvalidCredentialsError) as ctx:
                authenticate_user(email=self.email, password="wrong-password")
        self.assertEqual(str(ctx.exception), GENERIC_AUTH_FAILURE_MESSAGE)

    def test_inactive_account_rejected_with_generic_message(self) -> None:
        for status in ("suspended", "pending_verification", "deleted"):
            with self.subTest(status=status):
                record = self._make_record(account_status=status)
                with patch(
                    "app.auth.authentication.get_authentication_record_by_email",
                    return_value=record,
                ):
                    with self.assertRaises(InvalidCredentialsError) as ctx:
                        authenticate_user(email=self.email, password=self.password)
                self.assertEqual(str(ctx.exception), GENERIC_AUTH_FAILURE_MESSAGE)
                self.assertNotIn(status, str(ctx.exception))

    def test_malformed_stored_password_hash_rejected_generically(self) -> None:
        record = self._make_record(password_hash="not-a-valid-scrypt-hash")
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=record,
        ):
            with self.assertRaises(InvalidCredentialsError) as ctx:
                authenticate_user(email=self.email, password=self.password)
        self.assertEqual(str(ctx.exception), GENERIC_AUTH_FAILURE_MESSAGE)

    def test_corrupted_encrypted_private_key_envelope_rejected(self) -> None:
        # Tampered ciphertext -> InvalidCredentialsError (subclass of AuthenticationError)
        tampered = bytearray(self.encrypted_priv)
        tampered[-1] ^= 0x01
        record_tampered = self._make_record(encrypted_private_key=bytes(tampered))
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=record_tampered,
        ):
            with self.assertRaises(InvalidCredentialsError) as ctx:
                authenticate_user(email=self.email, password=self.password)
        self.assertIsNone(ctx.exception.__cause__)

        # Truncated/invalid version -> AuthenticationError
        record_bad_ver = self._make_record(encrypted_private_key=b"\x02" + b"\x00" * 50)
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=record_bad_ver,
        ):
            with self.assertRaises(AuthenticationError) as ctx:
                authenticate_user(email=self.email, password=self.password)
        self.assertIsNone(ctx.exception.__cause__)

    def test_incorrect_private_key_password_rejected(self) -> None:
        # Private key wrapped with a different password than the auth hash.
        different_pw_env = encrypt_private_key(
            self.keypair.private_key_pem, "Different-Key-Password!2026"
        )
        record = self._make_record(
            encrypted_private_key=different_pw_env,
            private_key_salt=different_pw_env[1 : 1 + SCRYPT_SALT_BYTES],
        )
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=record,
        ):
            with self.assertRaises(InvalidCredentialsError) as ctx:
                authenticate_user(email=self.email, password=self.password)
        self.assertEqual(str(ctx.exception), GENERIC_AUTH_FAILURE_MESSAGE)
        self.assertIsNone(ctx.exception.__cause__)

    def test_public_private_rsa_key_mismatch_rejected(self) -> None:
        record = self._make_record(
            rsa_public_key=self.other_keypair.public_key_pem.decode("ascii")
        )
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=record,
        ):
            with self.assertRaises(AuthenticationError) as ctx:
                authenticate_user(email=self.email, password=self.password)
        self.assertNotIsInstance(ctx.exception, InvalidCredentialsError)
        self.assertNotIn("BEGIN PRIVATE KEY", str(ctx.exception))

    def test_invalid_input_types_and_bounds_rejected_before_db(self) -> None:
        with patch(
            "app.auth.authentication.get_authentication_record_by_email"
        ) as mock_lookup:
            for bad_email, bad_pw in (
                ("", self.password),
                ("   ", self.password),
                (None, self.password),
                (123, self.password),
                ("a" * (MAX_EMAIL_LENGTH + 1), self.password),
                (self.email, ""),
                (self.email, None),
                (self.email, b"bytes-pw"),
                (self.email, "x" * (MAX_PASSWORD_BYTES + 1)),
            ):
                with self.subTest(email=repr(bad_email), pw=type(bad_pw).__name__):
                    with self.assertRaises(InvalidCredentialsError):
                        authenticate_user(
                            email=bad_email,  # type: ignore[arg-type]
                            password=bad_pw,  # type: ignore[arg-type]
                        )
            mock_lookup.assert_not_called()

    def test_result_repr_redacts_private_key_and_user_excludes_secrets(self) -> None:
        record = self._make_record()
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            return_value=record,
        ):
            result = authenticate_user(email=self.email, password=self.password)

        user_fields = {f.name for f in fields(AuthenticatedUser)}
        for forbidden in (
            "password",
            "password_hash",
            "encrypted_private_key",
            "private_key_salt",
            "private_key_pem",
            "recovery_credential",
            "recovery_code_hash",
            "recovery_wrapped_private_key",
            "recovery_salt",
        ):
            self.assertNotIn(forbidden, user_fields)

        result_fields = {f.name for f in fields(AuthenticationResult)}
        self.assertEqual(result_fields, {"user", "private_key_pem"})

        rendered = repr(result)
        self.assertIn("<REDACTED>", rendered)
        self.assertNotIn("BEGIN PRIVATE KEY", rendered)
        self.assertNotIn(self.password, rendered)
        self.assertNotIn(self.password_hash, rendered)

    def test_database_error_sanitized(self) -> None:
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            side_effect=AuthenticationRepositoryError("dsn=postgresql://secret@host"),
        ):
            with self.assertRaises(AuthenticationError) as ctx:
                authenticate_user(email=self.email, password=self.password)
        self.assertNotIsInstance(ctx.exception, InvalidCredentialsError)
        self.assertNotIn("postgresql://", str(ctx.exception))
        self.assertNotIn("secret", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_caller_provided_connection_reused_and_not_closed(self) -> None:
        row = (
            self.user_id,
            self.username,
            self.email,
            self.password_hash,
            self.keypair.public_key_pem.decode("ascii"),
            self.encrypted_priv,
            self.priv_salt,
            "active",
        )
        caller_conn = _FakeConnection(row=row)
        with patch("app.models.authentication_repository.db_connection") as mock_open:
            result = authenticate_user(
                email=self.email, password=self.password, conn=caller_conn
            )
        mock_open.assert_not_called()
        self.assertEqual(result.user.id, self.user_id)
        self.assertFalse(caller_conn.closed)

    def test_managed_connection_closed_before_scrypt_verification(self) -> None:
        row = (
            self.user_id,
            self.username,
            self.email,
            self.password_hash,
            self.keypair.public_key_pem.decode("ascii"),
            self.encrypted_priv,
            self.priv_salt,
            "active",
        )
        managed_conn = _FakeConnection(row=row)

        @contextmanager
        def _fake_db_connection():
            try:
                yield managed_conn
            finally:
                managed_conn.close()

        closed_during_verify: list[bool] = []
        from app.crypto import passwords as pw_mod

        def _spy_verify(pw: str, encoded: str) -> bool:
            closed_during_verify.append(managed_conn.closed)
            return pw_mod.verify_password(pw, encoded)

        with (
            patch(
                "app.models.authentication_repository.db_connection",
                side_effect=_fake_db_connection,
            ),
            patch("app.auth.authentication.verify_password", side_effect=_spy_verify),
        ):
            result = authenticate_user(email=self.email, password=self.password)

        self.assertEqual(closed_during_verify, [True])
        self.assertTrue(managed_conn.closed)
        self.assertEqual(result.user.id, self.user_id)

    def test_unexpected_programming_error_not_converted(self) -> None:
        with patch(
            "app.auth.authentication.get_authentication_record_by_email",
            side_effect=KeyError("unexpected bug"),
        ):
            with self.assertRaises(KeyError):
                authenticate_user(email=self.email, password=self.password)


if __name__ == "__main__":
    unittest.main()
