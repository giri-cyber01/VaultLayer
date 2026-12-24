"""Offline unit tests for VaultLayer's recovery_codes repository layer.

Uses lightweight fake psycopg connections/cursors so no real recovery records
are ever created, queried, or updated in Neon PostgreSQL during testing.
"""

from contextlib import contextmanager
from dataclasses import fields
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg
from psycopg import errors as pg_errors

from app.crypto.passwords import MAX_ENCODED_HASH_LENGTH, hash_password
from app.models.database import DatabaseConnectionError
from app.models.recovery_repository import (
    ActiveRecoveryRecordExistsError,
    DuplicateRecoveryHashError,
    RecoveryRecord,
    RecoveryRepositoryError,
    create_recovery_record,
    get_active_recovery_record,
    mark_recovery_record_used,
)


class _FakeCursor:
    def __init__(self, row=None, rows=None, error=None) -> None:
        self.row = row
        self.rows = rows if rows is not None else []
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

    def fetchall(self):
        return self.rows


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


class RecoveryRepositoryTests(unittest.TestCase):
    """Verify parameterized SQL, atomic conditional UPDATE, and safety guards."""

    def setUp(self) -> None:
        self.record_id = uuid4()
        self.user_id = uuid4()
        self.encoded_hash = hash_password("high-entropy-recovery-credential-for-test")
        self.created_at = datetime(2026, 12, 24, 11, 30, 0, tzinfo=timezone.utc)
        self.sample_row = (
            self.record_id,
            self.user_id,
            self.encoded_hash,
            self.created_at,
            None,
        )

    def _patch_managed_conn(self, fake_conn: _FakeConnection):
        @contextmanager
        def _fake_db_connection():
            try:
                yield fake_conn
            finally:
                fake_conn.close()

        return patch(
            "app.models.recovery_repository.db_connection",
            side_effect=_fake_db_connection,
        )

    def test_create_recovery_record_success(self) -> None:
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)

        with self._patch_managed_conn(conn):
            record = create_recovery_record(self.user_id, self.encoded_hash)

        self.assertIsInstance(record, RecoveryRecord)
        self.assertEqual(record.id, self.record_id)
        self.assertEqual(record.user_id, self.user_id)
        self.assertEqual(record.recovery_code_hash, self.encoded_hash)
        self.assertEqual(record.created_at, self.created_at)
        self.assertIsNone(record.used_at)

        sql, params = cursor.executed[0]
        self.assertIn("INSERT INTO recovery_codes", sql)
        self.assertNotIn("*", sql)
        self.assertEqual(sql.count("%s"), 2)
        self.assertEqual(params, (self.user_id, self.encoded_hash))
        self.assertNotIn(self.encoded_hash, sql)
        self.assertEqual(conn.transaction_committed, 1)
        self.assertTrue(conn.closed)

    def test_get_active_recovery_record_found_and_not_found(self) -> None:
        cursor = _FakeCursor(row=self.sample_row)
        conn = _FakeConnection(cursor)
        with self._patch_managed_conn(conn):
            record = get_active_recovery_record(str(self.user_id))

        self.assertIsInstance(record, RecoveryRecord)
        self.assertEqual(record.id, self.record_id)
        sql, params = cursor.executed[0]
        self.assertNotIn("*", sql)
        self.assertIn("WHERE user_id = %s AND used_at IS NULL", sql)
        self.assertEqual(params, (self.user_id,))
        self.assertNotIn(str(self.user_id), sql)
        self.assertTrue(conn.closed)

        cursor_empty = _FakeCursor(row=None)
        conn_empty = _FakeConnection(cursor_empty)
        with self._patch_managed_conn(conn_empty):
            self.assertIsNone(get_active_recovery_record(self.user_id))
        self.assertTrue(conn_empty.closed)

    def test_mark_recovery_record_used_atomic_success_and_replay(self) -> None:
        cursor_ok = _FakeCursor(rows=[(self.record_id,)])
        conn_ok = _FakeConnection(cursor_ok)
        with self._patch_managed_conn(conn_ok):
            updated = mark_recovery_record_used(self.record_id)

        self.assertTrue(updated)
        self.assertEqual(len(cursor_ok.executed), 1)
        sql, params = cursor_ok.executed[0]
        self.assertIn("UPDATE recovery_codes", sql)
        self.assertIn("SET used_at = CURRENT_TIMESTAMP", sql)
        self.assertIn("WHERE id = %s AND used_at IS NULL", sql)
        self.assertIn("RETURNING id", sql)
        self.assertNotIn("*", sql)
        self.assertEqual(params, (self.record_id,))
        self.assertEqual(conn_ok.transaction_committed, 1)
        self.assertTrue(conn_ok.closed)

        # Already-used or missing row returns False cleanly.
        cursor_used = _FakeCursor(rows=[])
        conn_used = _FakeConnection(cursor_used)
        with self._patch_managed_conn(conn_used):
            self.assertFalse(mark_recovery_record_used(self.record_id))
        self.assertTrue(conn_used.closed)

        # Unexpected multiple returned rows cannot report success.
        cursor_multi = _FakeCursor(rows=[(self.record_id,), (uuid4(),)])
        conn_multi = _FakeConnection(cursor_multi)
        with self._patch_managed_conn(conn_multi):
            self.assertFalse(mark_recovery_record_used(self.record_id))
        self.assertTrue(conn_multi.closed)

    def test_recovery_record_fields_and_repr_redaction(self) -> None:
        self.assertEqual(
            tuple(f.name for f in fields(RecoveryRecord)),
            ("id", "user_id", "recovery_code_hash", "created_at", "used_at"),
        )
        record = RecoveryRecord(*self.sample_row)
        rendered = repr(record)
        self.assertIn("<REDACTED>", rendered)
        self.assertNotIn(self.encoded_hash, rendered)
        parts = self.encoded_hash.split("$")
        self.assertNotIn(parts[3], rendered)
        self.assertNotIn(parts[4], rendered)

    def test_caller_provided_connection_reused_and_not_closed(self) -> None:
        with patch("app.models.recovery_repository.db_connection") as mock_open:
            c1 = _FakeConnection(_FakeCursor(row=self.sample_row))
            create_recovery_record(self.user_id, self.encoded_hash, conn=c1)
            self.assertFalse(c1.closed)

            c2 = _FakeConnection(_FakeCursor(row=self.sample_row))
            get_active_recovery_record(self.user_id, conn=c2)
            self.assertFalse(c2.closed)

            c3 = _FakeConnection(_FakeCursor(rows=[(self.record_id,)]))
            self.assertTrue(mark_recovery_record_used(self.record_id, conn=c3))
            self.assertFalse(c3.closed)

            mock_open.assert_not_called()

    def test_duplicate_active_record_and_database_errors_sanitized(self) -> None:
        class _FakeDiag:
            def __init__(self, constraint_name: str | None) -> None:
                self.constraint_name = constraint_name

        class _UniqueViolationWithDiag(pg_errors.UniqueViolation):
            def __init__(self, msg: str, constraint_name: str | None) -> None:
                super().__init__(msg)
                self._fake_diag = _FakeDiag(constraint_name)

            @property
            def diag(self):
                return self._fake_diag

        def _unique_violation(msg: str, constraint_name: str | None):
            return _UniqueViolationWithDiag(msg, constraint_name)

        # Case 1: uq_recovery_codes_one_unused_per_user -> ActiveRecoveryRecordExistsError
        conn_active = _FakeConnection(
            _FakeCursor(
                error=_unique_violation(
                    f"duplicate active {self.encoded_hash}",
                    "uq_recovery_codes_one_unused_per_user",
                )
            )
        )
        with self._patch_managed_conn(conn_active):
            with self.assertRaises(ActiveRecoveryRecordExistsError) as ctx:
                create_recovery_record(self.user_id, self.encoded_hash)
        self.assertNotIn(self.encoded_hash, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(conn_active.transaction_rolled_back, 1)
        self.assertTrue(conn_active.closed)

        # Case 2: uq_recovery_codes_hash -> DuplicateRecoveryHashError
        conn_hash = _FakeConnection(
            _FakeCursor(
                error=_unique_violation(
                    f"duplicate hash {self.encoded_hash}",
                    "uq_recovery_codes_hash",
                )
            )
        )
        with self._patch_managed_conn(conn_hash):
            with self.assertRaises(DuplicateRecoveryHashError) as ctx:
                create_recovery_record(self.user_id, self.encoded_hash)
        self.assertNotIn(self.encoded_hash, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(conn_hash.transaction_rolled_back, 1)
        self.assertTrue(conn_hash.closed)

        # Case 3: Unknown constraint name -> generic RecoveryRepositoryError
        conn_unknown = _FakeConnection(
            _FakeCursor(
                error=_unique_violation(f"duplicate other {self.encoded_hash}", None)
            )
        )
        with self._patch_managed_conn(conn_unknown):
            with self.assertRaises(RecoveryRepositoryError) as ctx:
                create_recovery_record(self.user_id, self.encoded_hash)
        self.assertNotIsInstance(ctx.exception, ActiveRecoveryRecordExistsError)
        self.assertNotIsInstance(ctx.exception, DuplicateRecoveryHashError)
        self.assertNotIn(self.encoded_hash, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(conn_unknown.closed)

        cursor_err = _FakeCursor(
            error=psycopg.OperationalError("raw dsn postgresql://secret@host")
        )
        conn_err = _FakeConnection(cursor_err)
        with self._patch_managed_conn(conn_err):
            with self.assertRaises(RecoveryRepositoryError) as ctx:
                get_active_recovery_record(self.user_id)
        self.assertNotIn("postgresql://", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(conn_err.closed)

        with patch(
            "app.models.recovery_repository.db_connection",
            side_effect=DatabaseConnectionError("secret connection info"),
        ):
            with self.assertRaises(RecoveryRepositoryError) as ctx:
                mark_recovery_record_used(self.record_id)
        self.assertNotIn("secret connection info", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_invalid_uuids_and_hashes_rejected_before_opening_connection(self) -> None:
        with patch("app.models.recovery_repository.db_connection") as mock_open:
            for bad_id in ("not-a-uuid", "", None, 123):
                with self.subTest(bad_id=repr(bad_id)):
                    with self.assertRaises(ValueError):
                        create_recovery_record(bad_id, self.encoded_hash)  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        get_active_recovery_record(bad_id)  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        mark_recovery_record_used(bad_id)  # type: ignore[arg-type]

            parts = self.encoded_hash.split("$")
            for bad_hash in (
                "",
                "   ",
                "plaintext-recovery-code",
                "$incomplete",
                "$scrypt$onlytwo",
                "$argon2id$v=19,m=65536,t=3,p=1$c29tZXNhbHQxMjM0NTY$aGFzaA",
                "$bcrypt$n=16384,r=8,p=1,dklen=32$" + parts[3] + "$" + parts[4],
                self.encoded_hash.replace("n=16384", "n=16385"),
                self.encoded_hash.replace("dklen=32", "dklen=16"),
                self.encoded_hash.replace("r=8", "r=abc"),
                "$".join(parts[:3] + ["not!valid!b64", parts[4]]),
                "$".join(parts[:3] + [parts[3], parts[4] + "=="]),
                "$".join(parts[:3] + ["c2hvcnQ", parts[4]]),  # salt < 16 bytes
                None,
                b"$scrypt$a$b$c",
                self.encoded_hash + ("A" * (MAX_ENCODED_HASH_LENGTH + 1)),
            ):
                with self.subTest(bad_hash=repr(bad_hash)):
                    with self.assertRaises(ValueError):
                        create_recovery_record(self.user_id, bad_hash)  # type: ignore[arg-type]

            mock_open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
