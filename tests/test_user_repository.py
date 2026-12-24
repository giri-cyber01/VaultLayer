"""Offline unit tests for VaultLayer's PostgreSQL user repository layer.

Uses lightweight fake psycopg connections/cursors so no real user data is ever
inserted, updated, or deleted in Neon PostgreSQL during testing.
"""

from contextlib import contextmanager
from dataclasses import fields
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

import psycopg
from psycopg import errors as pg_errors

from app.models.database import DatabaseConnectionError
from app.models.user_repository import (
    DEFAULT_STORAGE_QUOTA_BYTES,
    UserAlreadyExistsError,
    UserRecord,
    UserRepositoryError,
    create_user,
    get_user_by_email,
    get_user_by_id,
    get_user_by_username,
)


SENSITIVE_COLUMNS = (
    "password_hash",
    "encrypted_private_key",
    "private_key_salt",
    "recovery_wrapped_private_key",
    "recovery_salt",
)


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
        self.transaction_entered = 0
        self.transaction_committed = 0
        self.transaction_rolled_back = 0

    def cursor(self) -> _FakeCursor:
        return self._cursor

    @contextmanager
    def transaction(self):
        self.transaction_entered += 1
        try:
            yield
        except Exception:
            self.transaction_rolled_back += 1
            raise
        else:
            self.transaction_committed += 1

    def close(self) -> None:
        self.closed = True


class UserRepositoryTests(unittest.TestCase):
    """Verify parameterized SQL, error sanitization, transactions, and privacy."""

    def setUp(self) -> None:
        self.user_id = uuid4()
        self.created_at = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
        self.sample_row = (
            self.user_id,
            "alice_01",
            "alice@example.com",
            "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n",
            0,
            DEFAULT_STORAGE_QUOTA_BYTES,
            "active",
            self.created_at,
        )
        self.create_kwargs = dict(
            username="alice_01",
            email="alice@example.com",
            password_hash="$scrypt$n=16384,r=8,p=1,dklen=32$salt$hash",
            rsa_public_key="-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n",
            encrypted_private_key=b"\x01" + b"\x02" * 60,
            private_key_salt=b"\x02" * 16,
            recovery_wrapped_private_key=b"\x01" + b"\x03" * 60,
            recovery_salt=b"\x03" * 16,
        )

    def _patch_managed_conn(self, fake_conn: _FakeConnection):
        @contextmanager
        def _fake_db_connection():
            try:
                yield fake_conn
            finally:
                fake_conn.close()

        return patch(
            "app.models.user_repository.db_connection",
            side_effect=_fake_db_connection,
        )

    def test_create_user_succeeds_with_managed_connection_and_transaction(self) -> None:
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)

        with self._patch_managed_conn(conn):
            user = create_user(**self.create_kwargs)

        self.assertIsInstance(user, UserRecord)
        self.assertEqual(user.id, self.user_id)
        self.assertEqual(user.username, "alice_01")
        self.assertEqual(user.email, "alice@example.com")
        self.assertEqual(user.storage_used_bytes, 0)
        self.assertEqual(user.storage_quota_bytes, DEFAULT_STORAGE_QUOTA_BYTES)
        self.assertEqual(user.account_status, "active")
        self.assertEqual(user.created_at, self.created_at)

        self.assertEqual(conn.transaction_entered, 1)
        self.assertEqual(conn.transaction_committed, 1)
        self.assertEqual(conn.transaction_rolled_back, 0)
        self.assertTrue(conn.closed)

        # Verify parameterized INSERT with exact 11 placeholders and safe RETURNING.
        sql, params = cursor.executed[0]
        self.assertIn("INSERT INTO users", sql)
        self.assertEqual(sql.count("%s"), 11)
        self.assertEqual(len(params), 11)
        self.assertNotIn("alice_01", sql)
        self.assertNotIn(self.create_kwargs["password_hash"], sql)
        returning_clause = sql.split("RETURNING", 1)[1]
        for col in SENSITIVE_COLUMNS:
            self.assertNotIn(col, returning_clause)

    def test_create_user_reuses_caller_connection_without_closing(self) -> None:
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)

        with patch("app.models.user_repository.db_connection") as mock_open:
            user = create_user(**self.create_kwargs, conn=conn)

        mock_open.assert_not_called()
        self.assertEqual(user.id, self.user_id)
        self.assertEqual(conn.transaction_committed, 1)
        self.assertFalse(conn.closed)

    def test_create_user_rolls_back_and_sanitizes_errors(self) -> None:
        # Unique violation -> UserAlreadyExistsError
        cursor_dup = _FakeCursor(
            error=pg_errors.UniqueViolation("duplicate key alice@example.com")
        )
        conn_dup = _FakeConnection(cursor_dup)
        with self._patch_managed_conn(conn_dup):
            with self.assertRaises(UserAlreadyExistsError) as ctx:
                create_user(**self.create_kwargs)
        self.assertNotIn("alice@example.com", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(conn_dup.transaction_rolled_back, 1)
        self.assertEqual(conn_dup.transaction_committed, 0)
        self.assertTrue(conn_dup.closed)

        # Check violation -> UserRepositoryError
        cursor_chk = _FakeCursor(error=pg_errors.CheckViolation("secret detail"))
        conn_chk = _FakeConnection(cursor_chk)
        with self._patch_managed_conn(conn_chk):
            with self.assertRaises(UserRepositoryError) as ctx:
                create_user(**self.create_kwargs)
        self.assertNotIn("secret detail", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(conn_chk.transaction_rolled_back, 1)
        self.assertTrue(conn_chk.closed)

        # Generic psycopg error -> UserRepositoryError
        cursor_err = _FakeCursor(error=psycopg.OperationalError("raw dsn leak"))
        conn_err = _FakeConnection(cursor_err)
        with self._patch_managed_conn(conn_err):
            with self.assertRaises(UserRepositoryError) as ctx:
                create_user(**self.create_kwargs)
        self.assertNotIn("raw dsn leak", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(conn_err.transaction_rolled_back, 1)
        self.assertTrue(conn_err.closed)

    def test_get_user_by_id_email_and_username(self) -> None:
        # By UUID object and string
        for lookup_id in (self.user_id, str(self.user_id)):
            cursor = _FakeCursor(row=self.sample_row)
            conn = _FakeConnection(cursor)
            with self._patch_managed_conn(conn):
                user = get_user_by_id(lookup_id)
            self.assertIsInstance(user, UserRecord)
            self.assertEqual(user.id, self.user_id)
            sql, params = cursor.executed[0]
            self.assertEqual(params, (self.user_id,))
            self.assertIn("WHERE id = %s", sql)
            self.assertNotIn(str(self.user_id), sql)
            self.assertNotIn("*", sql)
            for col in SENSITIVE_COLUMNS:
                self.assertNotIn(col, sql)
            self.assertTrue(conn.closed)

        # By email (case-insensitive, parameterized)
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)
        with self._patch_managed_conn(conn):
            user = get_user_by_email("Alice@Example.com")
        self.assertEqual(user.email, "alice@example.com")
        sql, params = cursor.executed[0]
        self.assertIn("LOWER(email) = LOWER(%s)", sql)
        self.assertEqual(params, ("Alice@Example.com",))
        self.assertNotIn("Alice@Example.com", sql)
        for col in SENSITIVE_COLUMNS:
            self.assertNotIn(col, sql)
        self.assertTrue(conn.closed)

        # By username (case-insensitive, parameterized)
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)
        with self._patch_managed_conn(conn):
            user = get_user_by_username("ALICE_01")
        self.assertEqual(user.username, "alice_01")
        sql, params = cursor.executed[0]
        self.assertIn("LOWER(username) = LOWER(%s)", sql)
        self.assertEqual(params, ("ALICE_01",))
        self.assertNotIn("ALICE_01", sql)
        for col in SENSITIVE_COLUMNS:
            self.assertNotIn(col, sql)
        self.assertTrue(conn.closed)

    def test_lookups_return_none_when_user_not_found(self) -> None:
        for fn, arg in (
            (get_user_by_id, uuid4()),
            (get_user_by_email, "missing@example.com"),
            (get_user_by_username, "missing_user"),
        ):
            with self.subTest(fn=fn.__name__):
                cursor = _FakeCursor(row=None)
                conn = _FakeConnection(cursor)
                with self._patch_managed_conn(conn):
                    self.assertIsNone(fn(arg))
                self.assertTrue(conn.closed)

    def test_user_record_excludes_all_sensitive_fields(self) -> None:
        field_names = {f.name for f in fields(UserRecord)}
        for col in SENSITIVE_COLUMNS:
            self.assertNotIn(col, field_names)

        user = UserRecord(*self.sample_row)
        rendered = repr(user)
        for col in SENSITIVE_COLUMNS:
            self.assertNotIn(col, rendered)

    def test_connection_and_lookup_errors_are_sanitized(self) -> None:
        with patch(
            "app.models.user_repository.db_connection",
            side_effect=DatabaseConnectionError("sensitive host info"),
        ):
            with self.assertRaises(UserRepositoryError) as ctx:
                get_user_by_email("alice@example.com")
            self.assertNotIn("sensitive host info", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

        cursor = _FakeCursor(error=psycopg.OperationalError("db internal trace"))
        conn = _FakeConnection(cursor)
        with self._patch_managed_conn(conn):
            with self.assertRaises(UserRepositoryError) as ctx:
                get_user_by_username("alice_01")
            self.assertNotIn("db internal trace", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(conn.closed)

    def test_invalid_inputs_rejected_before_opening_connection(self) -> None:
        with patch("app.models.user_repository.db_connection") as mock_open:
            with self.assertRaises(ValueError):
                get_user_by_id("not-a-uuid")
            with self.assertRaises(ValueError):
                get_user_by_id(123)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                get_user_by_email("")
            with self.assertRaises(ValueError):
                get_user_by_username("   ")
            with self.assertRaises(ValueError):
                create_user(**{**self.create_kwargs, "encrypted_private_key": b"short"})
            with self.assertRaises(ValueError):
                create_user(**{**self.create_kwargs, "private_key_salt": b"short"})
            with self.assertRaises(ValueError):
                create_user(**{**self.create_kwargs, "storage_used_bytes": -1})
            with self.assertRaises(ValueError):
                create_user(**{**self.create_kwargs, "storage_quota_bytes": 0})
            with self.assertRaises(ValueError):
                create_user(
                    **{
                        **self.create_kwargs,
                        "storage_used_bytes": DEFAULT_STORAGE_QUOTA_BYTES + 1,
                    }
                )
            with self.assertRaises(ValueError):
                create_user(**{**self.create_kwargs, "account_status": "admin"})
            mock_open.assert_not_called()

    def test_sql_injection_payload_stays_parameterized(self) -> None:
        payload = "' OR 1=1; DROP TABLE users; --"
        cursor = _FakeCursor(row=None)
        conn = _FakeConnection(cursor)
        with self._patch_managed_conn(conn):
            self.assertIsNone(get_user_by_username(payload))
        sql, params = cursor.executed[0]
        self.assertNotIn("DROP TABLE", sql)
        self.assertNotIn("OR 1=1", sql)
        self.assertEqual(params, (payload,))


if __name__ == "__main__":
    unittest.main()
