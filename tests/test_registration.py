"""Offline unit tests for VaultLayer's atomic user registration service.

Uses real cryptographic helpers in memory together with fake connections and
mocked repository calls so no real user or recovery records are ever written to
Neon PostgreSQL during testing.
"""

from contextlib import contextmanager
from dataclasses import fields
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg

from app.auth.registration import (
    RegistrationConflictError,
    RegistrationError,
    RegistrationResult,
    RegistrationValidationError,
    register_user,
)
from app.crypto.passwords import MAX_PASSWORD_BYTES, parse_password_hash, verify_password
from app.crypto.private_key_protection import (
    FORMAT_VERSION,
    SCRYPT_SALT_BYTES,
    decrypt_private_key,
)
from app.models.audit_repository import AuditRepositoryError
from app.models.database import DatabaseConnectionError
from app.models.recovery_repository import (
    ActiveRecoveryRecordExistsError,
    DuplicateRecoveryHashError,
    RecoveryRecord,
    RecoveryRepositoryError,
)
from app.models.user_repository import (
    DEFAULT_STORAGE_QUOTA_BYTES,
    UserAlreadyExistsError,
    UserRecord,
    UserRepositoryError,
)


class _FakeConnection:
    """Tracks outer transaction depth, commit/rollback outcomes, and close."""

    def __init__(self) -> None:
        self.closed = False
        self.tx_depth = 0
        self.max_tx_depth = 0
        self.outer_commits = 0
        self.outer_rollbacks = 0
        self.total_tx_entries = 0

    @contextmanager
    def transaction(self):
        self.total_tx_entries += 1
        self.tx_depth += 1
        self.max_tx_depth = max(self.max_tx_depth, self.tx_depth)
        is_outer = self.tx_depth == 1
        try:
            yield
        except Exception:
            if is_outer:
                self.outer_rollbacks += 1
            raise
        else:
            if is_outer:
                self.outer_commits += 1
        finally:
            self.tx_depth -= 1

    def close(self) -> None:
        self.closed = True


class RegistrationServiceTests(unittest.TestCase):
    """Verify atomic user + hashed recovery registration, crypto, and safety."""

    def setUp(self) -> None:
        self.username = "alice_01"
        self.email = "Alice@Example.com"
        self.password = "VaultLayer-Register!2026"
        self.user_id = uuid4()
        self.recovery_id = uuid4()
        self.created_at = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)

    def _patch_managed_conn(self, fake_conn: _FakeConnection):
        @contextmanager
        def _fake_db_connection():
            try:
                yield fake_conn
            finally:
                fake_conn.close()

        return patch(
            "app.auth.registration.db_connection",
            side_effect=_fake_db_connection,
        )

    def _fake_create_user(self, captured: dict):
        def _impl(**kwargs) -> UserRecord:
            captured["user_kwargs"] = kwargs
            # Simulate nested savepoint inside active outer transaction.
            with kwargs["conn"].transaction():
                return UserRecord(
                    id=self.user_id,
                    username=kwargs["username"],
                    email=kwargs["email"],
                    rsa_public_key=kwargs["rsa_public_key"],
                    storage_used_bytes=0,
                    storage_quota_bytes=DEFAULT_STORAGE_QUOTA_BYTES,
                    account_status="active",
                    created_at=self.created_at,
                )

        return _impl

    def _fake_create_recovery(self, captured: dict):
        def _impl(user_id, recovery_code_hash, *, conn=None) -> RecoveryRecord:
            captured["recovery_args"] = {
                "user_id": user_id,
                "recovery_code_hash": recovery_code_hash,
                "conn": conn,
            }
            with conn.transaction():
                return RecoveryRecord(
                    id=self.recovery_id,
                    user_id=user_id,
                    recovery_code_hash=recovery_code_hash,
                    created_at=self.created_at,
                    used_at=None,
                )

        return _impl

    def test_successful_atomic_registration_hashes_recovery_and_shares_conn(self) -> None:
        captured: dict = {}
        fake_conn = _FakeConnection()

        with (
            self._patch_managed_conn(fake_conn),
            patch(
                "app.auth.registration.create_user",
                side_effect=self._fake_create_user(captured),
            ) as mock_user,
            patch(
                "app.auth.registration.create_recovery_record",
                side_effect=self._fake_create_recovery(captured),
            ) as mock_rec,
            patch("app.auth.registration.log_event") as mock_audit,
        ):
            result = register_user(
                username=self.username,
                email=self.email,
                password=self.password,
            )

        mock_user.assert_called_once()
        mock_rec.assert_called_once()
        mock_audit.assert_called_once_with(
            action="auth.register",
            result="success",
            actor_user_id=self.user_id,
            file_id=None,
            conn=fake_conn,
        )

        # Both repositories shared the EXACT same connection inside one outer tx.
        user_kwargs = captured["user_kwargs"]
        rec_args = captured["recovery_args"]
        self.assertIs(user_kwargs["conn"], fake_conn)
        self.assertIs(rec_args["conn"], fake_conn)
        self.assertEqual(rec_args["user_id"], self.user_id)
        self.assertEqual(fake_conn.max_tx_depth, 2)  # outer tx + nested savepoint
        self.assertEqual(fake_conn.outer_commits, 1)
        self.assertEqual(fake_conn.outer_rollbacks, 0)
        self.assertTrue(fake_conn.closed)

        # Result contains only non-sensitive UserRecord and one-time recovery credential.
        self.assertIsInstance(result, RegistrationResult)
        self.assertIsInstance(result.user, UserRecord)
        self.assertEqual(result.user.username, self.username)
        self.assertEqual(result.user.email, self.email)  # no silent lowercasing
        self.assertGreaterEqual(len(result.recovery_credential), 43)
        self.assertFalse(hasattr(result.user, "recovery_code_hash"))
        self.assertFalse(hasattr(result.user, "password_hash"))

        # Recovery credential is hashed before persistence (never plaintext).
        stored_rec_hash = rec_args["recovery_code_hash"]
        self.assertNotEqual(stored_rec_hash, result.recovery_credential)
        self.assertNotIn(result.recovery_credential, stored_rec_hash)
        parse_password_hash(stored_rec_hash)
        self.assertTrue(verify_password(result.recovery_credential, stored_rec_hash))

        # Password hash verifies and no plaintext secrets reach create_user.
        self.assertTrue(verify_password(self.password, user_kwargs["password_hash"]))
        enc_priv = user_kwargs["encrypted_private_key"]
        priv_salt = user_kwargs["private_key_salt"]
        rec_priv = user_kwargs["recovery_wrapped_private_key"]
        rec_salt = user_kwargs["recovery_salt"]

        self.assertEqual(enc_priv[0], FORMAT_VERSION)
        self.assertEqual(rec_priv[0], FORMAT_VERSION)
        self.assertEqual(priv_salt, enc_priv[1 : 1 + SCRYPT_SALT_BYTES])
        self.assertEqual(rec_salt, rec_priv[1 : 1 + SCRYPT_SALT_BYTES])
        self.assertNotEqual(priv_salt, rec_salt)
        self.assertEqual(
            decrypt_private_key(enc_priv, self.password),
            decrypt_private_key(rec_priv, result.recovery_credential),
        )
        for key, value in user_kwargs.items():
            if isinstance(value, str):
                self.assertNotIn(result.recovery_credential, value, msg=key)
                self.assertNotIn("BEGIN PRIVATE KEY", value, msg=key)
                self.assertNotIn(self.password, value, msg=key)
            elif isinstance(value, bytes):
                self.assertNotIn(result.recovery_credential.encode("utf-8"), value, msg=key)
                self.assertNotIn(b"BEGIN PRIVATE KEY", value, msg=key)

    def test_caller_provided_connection_reused_and_not_closed(self) -> None:
        captured: dict = {}
        caller_conn = _FakeConnection()

        with (
            patch("app.auth.registration.db_connection") as mock_open,
            patch(
                "app.auth.registration.create_user",
                side_effect=self._fake_create_user(captured),
            ),
            patch(
                "app.auth.registration.create_recovery_record",
                side_effect=self._fake_create_recovery(captured),
            ),
            patch("app.auth.registration.log_event") as mock_audit,
        ):
            register_user(
                username=self.username,
                email=self.email,
                password=self.password,
                conn=caller_conn,
            )

        mock_open.assert_not_called()
        mock_audit.assert_called_once_with(
            action="auth.register",
            result="success",
            actor_user_id=self.user_id,
            file_id=None,
            conn=caller_conn,
        )
        self.assertIs(captured["user_kwargs"]["conn"], caller_conn)
        self.assertIs(captured["recovery_args"]["conn"], caller_conn)
        self.assertEqual(caller_conn.outer_commits, 1)
        self.assertFalse(caller_conn.closed)

    def test_recovery_insert_failure_rolls_back_outer_transaction(self) -> None:
        captured: dict = {}
        for exc in (
            ActiveRecoveryRecordExistsError("active exists"),
            DuplicateRecoveryHashError("dup hash"),
            RecoveryRepositoryError("raw db error secret"),
        ):
            with self.subTest(exc=type(exc).__name__):
                fake_conn = _FakeConnection()
                with (
                    self._patch_managed_conn(fake_conn),
                    patch(
                        "app.auth.registration.create_user",
                        side_effect=self._fake_create_user(captured),
                    ),
                    patch(
                        "app.auth.registration.create_recovery_record",
                        side_effect=exc,
                    ),
                    patch("app.auth.registration.log_event") as mock_audit,
                ):
                    with self.assertRaises(RegistrationError) as ctx:
                        register_user(
                            username=self.username,
                            email=self.email,
                            password=self.password,
                        )
                mock_audit.assert_not_called()
                self.assertNotIsInstance(ctx.exception, RegistrationConflictError)
                self.assertNotIn("secret", str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)
                self.assertEqual(fake_conn.outer_rollbacks, 1)
                self.assertEqual(fake_conn.outer_commits, 0)
                self.assertTrue(fake_conn.closed)

    def test_user_insert_failure_prevents_recovery_insert_and_rolls_back(self) -> None:
        fake_conn = _FakeConnection()
        with (
            self._patch_managed_conn(fake_conn),
            patch(
                "app.auth.registration.create_user",
                side_effect=UserAlreadyExistsError("duplicate alice@example.com"),
            ),
            patch("app.auth.registration.create_recovery_record") as mock_rec,
        ):
            with self.assertRaises(RegistrationConflictError) as ctx:
                register_user(
                    username=self.username,
                    email=self.email,
                    password=self.password,
                )

        mock_rec.assert_not_called()
        self.assertNotIn("alice@example.com", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(fake_conn.outer_rollbacks, 1)
        self.assertEqual(fake_conn.outer_commits, 0)
        self.assertTrue(fake_conn.closed)

    def test_database_connection_and_transaction_errors_sanitized(self) -> None:
        with (
            patch(
                "app.auth.registration.db_connection",
                side_effect=DatabaseConnectionError("postgresql://secret@host"),
            ),
            patch("app.auth.registration.create_user") as mock_user,
            patch("app.auth.registration.create_recovery_record") as mock_rec,
        ):
            with self.assertRaises(RegistrationError) as ctx:
                register_user(
                    username=self.username,
                    email=self.email,
                    password=self.password,
                )
        self.assertNotIn("postgresql://", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        mock_user.assert_not_called()
        mock_rec.assert_not_called()

        fake_conn = _FakeConnection()
        with (
            self._patch_managed_conn(fake_conn),
            patch(
                "app.auth.registration.create_user",
                side_effect=UserRepositoryError("dsn leak"),
            ),
            patch("app.auth.registration.create_recovery_record") as mock_rec,
        ):
            with self.assertRaises(RegistrationError) as ctx:
                register_user(
                    username=self.username,
                    email=self.email,
                    password=self.password,
                )
        mock_rec.assert_not_called()
        self.assertNotIn("dsn leak", str(ctx.exception))
        self.assertEqual(fake_conn.outer_rollbacks, 1)
        self.assertTrue(fake_conn.closed)

        fake_conn2 = _FakeConnection()
        with (
            self._patch_managed_conn(fake_conn2),
            patch(
                "app.auth.registration.create_user",
                side_effect=psycopg.OperationalError("raw pg failure"),
            ),
        ):
            with self.assertRaises(RegistrationError) as ctx:
                register_user(
                    username=self.username,
                    email=self.email,
                    password=self.password,
                )
        self.assertNotIn("raw pg failure", str(ctx.exception))
        self.assertEqual(fake_conn2.outer_rollbacks, 1)
        self.assertTrue(fake_conn2.closed)

    def test_invokes_hash_password_for_both_password_and_recovery(self) -> None:
        captured: dict = {}
        fake_conn = _FakeConnection()
        from app.crypto import passwords as pw_mod

        with (
            self._patch_managed_conn(fake_conn),
            patch("app.auth.registration.hash_password", wraps=pw_mod.hash_password) as spy_hash,
            patch(
                "app.auth.registration.create_user",
                side_effect=self._fake_create_user(captured),
            ),
            patch(
                "app.auth.registration.create_recovery_record",
                side_effect=self._fake_create_recovery(captured),
            ),
            patch("app.auth.registration.log_event"),
        ):
            result = register_user(
                username=self.username,
                email=self.email,
                password=self.password,
            )

        self.assertEqual(spy_hash.call_count, 2)
        self.assertEqual(spy_hash.call_args_list[0].args, (self.password,))
        self.assertEqual(spy_hash.call_args_list[1].args, (result.recovery_credential,))

    def test_registration_result_excludes_sensitive_fields_and_redacts_repr(self) -> None:
        captured: dict = {}
        fake_conn = _FakeConnection()
        with (
            self._patch_managed_conn(fake_conn),
            patch(
                "app.auth.registration.create_user",
                side_effect=self._fake_create_user(captured),
            ),
            patch(
                "app.auth.registration.create_recovery_record",
                side_effect=self._fake_create_recovery(captured),
            ),
            patch("app.auth.registration.log_event"),
        ):
            result = register_user(
                username=self.username,
                email=self.email,
                password=self.password,
            )

        self.assertEqual(
            {f.name for f in fields(RegistrationResult)}, {"user", "recovery_credential"}
        )
        rendered = repr(result)
        self.assertIn("<REDACTED>", rendered)
        self.assertNotIn(result.recovery_credential, rendered)
        self.assertNotIn(self.password, rendered)
        self.assertNotIn(captured["recovery_args"]["recovery_code_hash"], rendered)

    def test_invalid_inputs_rejected_before_crypto_or_db(self) -> None:
        with (
            patch("app.auth.registration.hash_password") as mock_hash,
            patch("app.auth.registration.generate_rsa_keypair") as mock_keys,
            patch("app.auth.registration.db_connection") as mock_db,
        ):
            for uname, mail, pw in (
                ("", self.email, self.password),
                ("ab", self.email, self.password),
                ("a" * 33, self.email, self.password),
                ("bad name!", self.email, self.password),
                (None, self.email, self.password),
                (self.username, "", self.password),
                (self.username, "not-an-email", self.password),
                (self.username, "a" * 250 + "@x.io", self.password),
                (self.username, None, self.password),
                (self.username, self.email, ""),
                (self.username, self.email, "x" * (MAX_PASSWORD_BYTES + 1)),
                (self.username, self.email, b"bytes-password"),
            ):
                with self.subTest(uname=repr(uname), mail=repr(mail)):
                    with self.assertRaises(RegistrationValidationError):
                        register_user(
                            username=uname,  # type: ignore[arg-type]
                            email=mail,  # type: ignore[arg-type]
                            password=pw,  # type: ignore[arg-type]
                        )

            mock_hash.assert_not_called()
            mock_keys.assert_not_called()
            mock_db.assert_not_called()

    def test_crypto_errors_and_unexpected_errors_handled_properly(self) -> None:
        marker = "PRIVATE-BACKEND-DETAIL"
        for target, exc in (
            ("app.auth.registration.hash_password", MemoryError(marker)),
            ("app.auth.registration.generate_rsa_keypair", OSError(marker)),
            ("app.auth.registration.encrypt_private_key", ValueError(marker)),
        ):
            with self.subTest(target=target, exc=type(exc).__name__):
                with (
                    patch(target, side_effect=exc),
                    patch("app.auth.registration.db_connection") as mock_db,
                ):
                    with self.assertRaises(RegistrationError) as ctx:
                        register_user(
                            username=self.username,
                            email=self.email,
                            password=self.password,
                        )
                    self.assertNotIn(marker, str(ctx.exception))
                    self.assertIsNone(ctx.exception.__cause__)
                    mock_db.assert_not_called()

        # Unexpected programming error must NOT be masked as conflict/registration error.
        with patch("app.auth.registration.create_user", side_effect=KeyError("bug")):
            fake_conn = _FakeConnection()
            with self._patch_managed_conn(fake_conn):
                with self.assertRaises(KeyError):
                    register_user(
                        username=self.username,
                        email=self.email,
                        password=self.password,
                    )
            self.assertEqual(fake_conn.outer_rollbacks, 1)
            self.assertTrue(fake_conn.closed)

    def test_audit_log_failure_rolls_back_registration_transaction(self) -> None:
        captured: dict = {}
        fake_conn = _FakeConnection()
        with (
            self._patch_managed_conn(fake_conn),
            patch(
                "app.auth.registration.create_user",
                side_effect=self._fake_create_user(captured),
            ),
            patch(
                "app.auth.registration.create_recovery_record",
                side_effect=self._fake_create_recovery(captured),
            ),
            patch(
                "app.auth.registration.log_event",
                side_effect=AuditRepositoryError("raw audit db secret"),
            ),
        ):
            with self.assertRaises(RegistrationError) as ctx:
                register_user(
                    username=self.username,
                    email=self.email,
                    password=self.password,
                )

        self.assertNotIn("raw audit db secret", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(fake_conn.outer_rollbacks, 1)
        self.assertEqual(fake_conn.outer_commits, 0)
        self.assertTrue(fake_conn.closed)


if __name__ == "__main__":
    unittest.main()
