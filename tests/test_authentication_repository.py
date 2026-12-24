"""Offline unit tests for VaultLayer's restricted authentication data access.

Uses lightweight fake psycopg connections/cursors so no real user data is ever
accessed or modified in Neon PostgreSQL during testing.
"""

from contextlib import contextmanager
from dataclasses import fields
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg

from app.models.authentication_repository import (
    MAX_EMAIL_LENGTH,
    AuthenticationRecord,
    AuthenticationRepositoryError,
    get_authentication_record_by_email,
)
from app.models.database import DatabaseConnectionError
from app.models.user_repository import UserRecord


EXPECTED_AUTH_FIELDS = (
    "id",
    "username",
    "email",
    "password_hash",
    "rsa_public_key",
    "encrypted_private_key",
    "private_key_salt",
    "account_status",
)
RECOVERY_COLUMNS = ("recovery_wrapped_private_key", "recovery_salt")


class _FakeCursor:
    def __init__(self, row=None, error=None) -> None:
        self.row = row
        self.error = error
        self.executed: list[tuple[str, tuple]] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None) -> None:
        self.executed.append((sql, params))
        if self.error is not None:
            raise self.error

    def fetchone(self):
        return self.row


class _FakeConnection:
    def __init__(self, cursor: _FakeCursor) -> None:
        self._cursor = cursor
        self.closed = False

    def cursor(self) -> _FakeCursor:
        return self._cursor

    def close(self) -> None:
        self.closed = True


class AuthenticationRepositoryTests(unittest.TestCase):
    """Verify restricted auth queries, separation from UserRecord, and safety."""

    def setUp(self) -> None:
        self.user_id = uuid4()
        self.password_hash = "$scrypt$n=16384,r=8,p=1,dklen=32$testsalt$testhash"
        self.encrypted_priv = b"\x01" + b"\x02" * 60
        self.priv_salt = b"\x02" * 16
        self.sample_row = (
            self.user_id,
            "alice_01",
            "alice@example.com",
            self.password_hash,
            "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n",
            self.encrypted_priv,
            self.priv_salt,
            "active",
        )

    def _patch_managed_conn(self, fake_conn: _FakeConnection):
        @contextmanager
        def _fake_db_connection():
            try:
                yield fake_conn
            finally:
                fake_conn.close()

        return patch(
            "app.models.authentication_repository.db_connection",
            side_effect=_fake_db_connection,
        )

    def test_successful_retrieval_and_case_insensitive_lookup(self) -> None:
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)

        with self._patch_managed_conn(conn):
            record = get_authentication_record_by_email("Alice@Example.COM")

        self.assertIsInstance(record, AuthenticationRecord)
        self.assertEqual(record.id, self.user_id)
        self.assertEqual(record.username, "alice_01")
        self.assertEqual(record.email, "alice@example.com")
        self.assertEqual(record.password_hash, self.password_hash)
        self.assertEqual(record.encrypted_private_key, self.encrypted_priv)
        self.assertEqual(record.private_key_salt, self.priv_salt)
        self.assertEqual(record.account_status, "active")
        self.assertTrue(conn.closed)

        sql, params = cursor.executed[0]
        self.assertIn("LOWER(email) = LOWER(%s)", sql)
        self.assertEqual(params, ("Alice@Example.COM",))
        self.assertNotIn("Alice@Example.COM", sql)

    def test_exact_selected_columns_no_select_star_no_recovery_fields(self) -> None:
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)

        with self._patch_managed_conn(conn):
            get_authentication_record_by_email("alice@example.com")

        sql, _params = cursor.executed[0]
        self.assertNotIn("*", sql)

        select_part = sql.split("FROM", 1)[0].replace("SELECT", "", 1)
        selected_cols = tuple(c.strip() for c in select_part.split(","))
        self.assertEqual(selected_cols, EXPECTED_AUTH_FIELDS)

        for rec_col in RECOVERY_COLUMNS:
            self.assertNotIn(rec_col, sql)

    def test_user_not_found_returns_none(self) -> None:
        cursor = _FakeCursor(row=None)
        conn = _FakeConnection(cursor)

        with self._patch_managed_conn(conn):
            self.assertIsNone(get_authentication_record_by_email("nobody@example.com"))
        self.assertTrue(conn.closed)

    def test_caller_provided_connection_is_reused_and_not_closed(self) -> None:
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)

        with patch("app.models.authentication_repository.db_connection") as mock_open:
            record = get_authentication_record_by_email(
                "alice@example.com", conn=conn
            )

        mock_open.assert_not_called()
        self.assertIsInstance(record, AuthenticationRecord)
        self.assertFalse(conn.closed)

    def test_database_and_connection_errors_are_sanitized(self) -> None:
        cursor = _FakeCursor(
            error=psycopg.OperationalError(f"leaked {self.password_hash}")
        )
        conn = _FakeConnection(cursor)
        with self._patch_managed_conn(conn):
            with self.assertRaises(AuthenticationRepositoryError) as ctx:
                get_authentication_record_by_email("alice@example.com")
        self.assertNotIn(self.password_hash, str(ctx.exception))
        self.assertNotIn("alice@example.com", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(conn.closed)

        with patch(
            "app.models.authentication_repository.db_connection",
            side_effect=DatabaseConnectionError("secret dsn detail"),
        ):
            with self.assertRaises(AuthenticationRepositoryError) as ctx:
                get_authentication_record_by_email("alice@example.com")
        self.assertNotIn("secret dsn detail", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_invalid_email_rejected_before_opening_connection(self) -> None:
        with patch("app.models.authentication_repository.db_connection") as mock_open:
            for bad_email in ("", "   ", None, 123, "a" * (MAX_EMAIL_LENGTH + 1)):
                with self.subTest(bad_email=repr(bad_email)):
                    with self.assertRaises(ValueError):
                        get_authentication_record_by_email(bad_email)  # type: ignore[arg-type]
            mock_open.assert_not_called()

    def test_sql_injection_payload_stays_parameterized(self) -> None:
        payload = "' OR 1=1; DROP TABLE users; --"
        cursor = _FakeCursor(row=None)
        conn = _FakeConnection(cursor)

        with self._patch_managed_conn(conn):
            self.assertIsNone(get_authentication_record_by_email(payload))

        sql, params = cursor.executed[0]
        self.assertNotIn("DROP TABLE", sql)
        self.assertNotIn("OR 1=1", sql)
        self.assertEqual(params, (payload,))

    def test_separation_from_public_user_record_and_repr_redaction(self) -> None:
        auth_fields = tuple(f.name for f in fields(AuthenticationRecord))
        public_fields = {f.name for f in fields(UserRecord)}

        self.assertEqual(auth_fields, EXPECTED_AUTH_FIELDS)
        for rec_col in RECOVERY_COLUMNS:
            self.assertNotIn(rec_col, auth_fields)
            self.assertNotIn(rec_col, public_fields)

        # Sensitive auth fields exist ONLY on AuthenticationRecord, never on UserRecord.
        for sensitive in ("password_hash", "encrypted_private_key", "private_key_salt"):
            self.assertIn(sensitive, auth_fields)
            self.assertNotIn(sensitive, public_fields)

        record = AuthenticationRecord(*self.sample_row)
        rendered = repr(record)
        self.assertIn("<REDACTED>", rendered)
        self.assertNotIn(self.password_hash, rendered)
        self.assertNotIn("alice@example.com", rendered)
        self.assertNotIn(self.encrypted_priv.hex(), rendered)
        self.assertNotIn(self.priv_salt.hex(), rendered)


if __name__ == "__main__":
    unittest.main()
