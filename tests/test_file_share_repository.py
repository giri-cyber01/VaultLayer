"""Offline unit tests for VaultLayer file-sharing repository functions.

Uses lightweight fake psycopg connections/cursors so no real records are ever
created, read, or modified in Neon PostgreSQL during testing.
"""

from contextlib import contextmanager
from dataclasses import fields
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg
from psycopg import errors as pg_errors

from app.models.audit_repository import AuditRepositoryError
from app.models.database import DatabaseConnectionError
from app.models.file_repository import (
    FileRepositoryError,
    OwnerShareRecord,
    ShareAlreadyExistsError,
    ShareRecord,
    create_file_share,
    get_owner_share_record,
)


class _FakeDiag:
    def __init__(self, constraint_name: str | None) -> None:
        self.constraint_name = constraint_name


class _UniqueViolationWithDiag(pg_errors.UniqueViolation):
    def __init__(self, message: str, constraint_name: str | None) -> None:
        super().__init__(message)
        self._diag = _FakeDiag(constraint_name)

    @property
    def diag(self):
        return self._diag


class _FakeShareCursor:
    def __init__(
        self,
        *,
        owner_row=None,
        access_row=None,
        policy_row=None,
        error_on_step: tuple[int, Exception] | None = None,
    ) -> None:
        self.owner_row = owner_row
        self.access_row = access_row
        self.policy_row = policy_row
        self.error_on_step = error_on_step
        self.executed: list[tuple[str, tuple | None]] = []
        self._last_row = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None) -> None:
        step = len(self.executed)
        self.executed.append((sql, params))
        if self.error_on_step is not None and step == self.error_on_step[0]:
            raise self.error_on_step[1]

        if "FROM files" in sql:
            self._last_row = self.owner_row
        elif "INSERT INTO file_access" in sql:
            self._last_row = self.access_row
        elif "INSERT INTO access_policies" in sql:
            self._last_row = self.policy_row
        else:
            self._last_row = None

    def fetchone(self):
        return self._last_row


class _FakeShareConnection:
    def __init__(self, cursor: _FakeShareCursor) -> None:
        self._cursor = cursor
        self.closed = False
        self.transaction_entered = 0
        self.committed = 0
        self.rolled_back = 0

    def cursor(self) -> _FakeShareCursor:
        return self._cursor

    @contextmanager
    def transaction(self):
        self.transaction_entered += 1
        try:
            yield
        except Exception:
            self.rolled_back += 1
            raise
        else:
            self.committed += 1

    def close(self) -> None:
        self.closed = True


class FileShareRepositoryTests(unittest.TestCase):
    """Verify ownership verification, row locking, key_version propagation, and rollbacks."""

    def setUp(self) -> None:
        self.file_id = uuid4()
        self.owner_id = uuid4()
        self.recipient_id = uuid4()
        self.file_access_id = uuid4()
        self.access_policy_id = uuid4()
        self.wrapped_dek = b"\xab" * 256
        self.recipient_wrapped_dek = b"\xcd" * 256
        self.granted_at = datetime(2026, 12, 24, 12, 30, 0, tzinfo=timezone.utc)

    def _patch_managed_conn(self, fake_conn: _FakeShareConnection):
        @contextmanager
        def _fake_db_connection():
            try:
                yield fake_conn
            finally:
                fake_conn.close()

        return patch(
            "app.models.file_repository.db_connection",
            side_effect=_fake_db_connection,
        )

    def test_get_owner_share_record_returns_wrapped_dek_and_redacts_repr(self) -> None:
        cursor = _FakeShareCursor(
            owner_row=(self.file_id, self.owner_id, self.wrapped_dek, 3)
        )
        conn = _FakeShareConnection(cursor)

        with self._patch_managed_conn(conn):
            record = get_owner_share_record(str(self.file_id), str(self.owner_id))

        self.assertIsInstance(record, OwnerShareRecord)
        self.assertEqual(record.file_id, self.file_id)
        self.assertEqual(record.owner_id, self.owner_id)
        self.assertEqual(record.wrapped_dek, self.wrapped_dek)
        self.assertEqual(record.key_version, 3)
        self.assertTrue(conn.closed)

        rendered = repr(record)
        self.assertIn("<REDACTED>", rendered)
        self.assertNotIn(self.wrapped_dek.hex(), rendered)

        sql, params = cursor.executed[0]
        self.assertEqual(params, (self.owner_id, self.owner_id, self.file_id, self.owner_id))
        self.assertNotIn("*", sql)
        self.assertIn("f.owner_id = %s", sql)
        self.assertIn("fa.status = 'active'", sql)
        self.assertIn("fa.revoked_at IS NULL", sql)
        self.assertIn("ap.status = 'active'", sql)
        self.assertIn("ap.permission = 'owner'", sql)

    def test_get_owner_share_record_missing_and_sanitized_errors(self) -> None:
        missing_conn = _FakeShareConnection(_FakeShareCursor(owner_row=None))
        self.assertIsNone(
            get_owner_share_record(self.file_id, self.owner_id, conn=missing_conn)
        )
        self.assertFalse(missing_conn.closed)

        err_conn = _FakeShareConnection(
            _FakeShareCursor(error_on_step=(0, psycopg.OperationalError("raw db secret")))
        )
        with self.assertRaises(FileRepositoryError) as ctx:
            get_owner_share_record(self.file_id, self.owner_id, conn=err_conn)
        self.assertNotIn("raw db secret", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

        with patch("app.models.file_repository.db_connection") as mock_open:
            with self.assertRaises(ValueError):
                get_owner_share_record("bad-uuid", self.owner_id)
            with self.assertRaises(ValueError):
                get_owner_share_record(self.file_id, "bad-uuid")
            mock_open.assert_not_called()

    def test_create_file_share_locks_owner_propagates_key_version_and_commits(self) -> None:
        cursor = _FakeShareCursor(
            owner_row=(self.file_id, self.owner_id, 4),
            access_row=(self.file_access_id, self.granted_at),
            policy_row=(self.access_policy_id,),
        )
        conn = _FakeShareConnection(cursor)

        with (
            self._patch_managed_conn(conn),
            patch("app.models.file_repository.log_event") as mock_audit,
        ):
            record = create_file_share(
                file_id=self.file_id,
                owner_id=self.owner_id,
                recipient_user_id=self.recipient_id,
                recipient_wrapped_dek=self.recipient_wrapped_dek,
                key_version=4,
            )

        mock_audit.assert_called_once_with(
            action="share.grant",
            result="success",
            actor_user_id=self.owner_id,
            file_id=self.file_id,
            conn=conn,
        )

        self.assertIsInstance(record, ShareRecord)
        self.assertEqual(record.file_access_id, self.file_access_id)
        self.assertEqual(record.access_policy_id, self.access_policy_id)
        self.assertEqual(record.file_id, self.file_id)
        self.assertEqual(record.recipient_user_id, self.recipient_id)
        self.assertEqual(record.permission, "download")
        self.assertEqual(record.key_version, 4)
        self.assertEqual(record.granted_at, self.granted_at)
        self.assertNotIn("wrapped_dek", {f.name for f in fields(ShareRecord)})
        self.assertEqual(conn.transaction_entered, 1)
        self.assertEqual(conn.committed, 1)
        self.assertEqual(conn.rolled_back, 0)
        self.assertTrue(conn.closed)

        self.assertEqual(len(cursor.executed), 3)
        lock_sql, lock_params = cursor.executed[0]
        fa_sql, fa_params = cursor.executed[1]
        ap_sql, ap_params = cursor.executed[2]

        self.assertIn("FOR SHARE OF f, fa, ap", lock_sql)
        self.assertIn("f.owner_id = %s", lock_sql)
        self.assertIn("fa.revoked_at IS NULL", lock_sql)
        self.assertIn("ap.permission = 'owner'", lock_sql)
        self.assertEqual(
            lock_params, (self.owner_id, self.owner_id, self.file_id, self.owner_id)
        )

        self.assertIn("INSERT INTO file_access", fa_sql)
        self.assertEqual(
            fa_params, (self.file_id, self.recipient_id, self.recipient_wrapped_dek, 4)
        )
        self.assertIn("INSERT INTO access_policies", ap_sql)
        self.assertIn("'download'", ap_sql)
        self.assertEqual(ap_params, (self.file_id, self.recipient_id))

        for sql, _params in cursor.executed:
            self.assertNotIn("*", sql)

    def test_create_file_share_propagates_db_key_version_when_omitted(self) -> None:
        cursor = _FakeShareCursor(
            owner_row=(self.file_id, self.owner_id, 7),
            access_row=(self.file_access_id, self.granted_at),
            policy_row=(self.access_policy_id,),
        )
        conn = _FakeShareConnection(cursor)

        with patch("app.models.file_repository.log_event") as mock_audit:
            record = create_file_share(
                file_id=self.file_id,
                owner_id=self.owner_id,
                recipient_user_id=self.recipient_id,
                recipient_wrapped_dek=self.recipient_wrapped_dek,
                conn=conn,
            )
        mock_audit.assert_called_once_with(
            action="share.grant",
            result="success",
            actor_user_id=self.owner_id,
            file_id=self.file_id,
            conn=conn,
        )
        self.assertEqual(record.key_version, 7)
        self.assertEqual(cursor.executed[1][1][3], 7)
        self.assertFalse(conn.closed)

    def test_create_file_share_returns_none_when_owner_check_fails(self) -> None:
        cursor = _FakeShareCursor(owner_row=None)
        conn = _FakeShareConnection(cursor)

        result = create_file_share(
            file_id=self.file_id,
            owner_id=self.owner_id,
            recipient_user_id=self.recipient_id,
            recipient_wrapped_dek=self.recipient_wrapped_dek,
            conn=conn,
        )
        self.assertIsNone(result)
        self.assertEqual(len(cursor.executed), 1)
        self.assertEqual(conn.rolled_back, 0)

    def test_create_file_share_rejects_mismatched_key_version_and_rolls_back(self) -> None:
        cursor = _FakeShareCursor(owner_row=(self.file_id, self.owner_id, 5))
        conn = _FakeShareConnection(cursor)

        with self.assertRaises(FileRepositoryError):
            create_file_share(
                file_id=self.file_id,
                owner_id=self.owner_id,
                recipient_user_id=self.recipient_id,
                recipient_wrapped_dek=self.recipient_wrapped_dek,
                key_version=4,
                conn=conn,
            )
        self.assertEqual(len(cursor.executed), 1)
        self.assertEqual(conn.rolled_back, 1)
        self.assertEqual(conn.committed, 0)

    def test_create_file_share_duplicate_and_policy_failure_roll_back(self) -> None:
        for constraint in ("uq_file_access_active_grant", "uq_access_policies_active"):
            with self.subTest(constraint=constraint):
                step = 1 if constraint == "uq_file_access_active_grant" else 2
                cursor = _FakeShareCursor(
                    owner_row=(self.file_id, self.owner_id, 1),
                    access_row=(self.file_access_id, self.granted_at),
                    error_on_step=(
                        step,
                        _UniqueViolationWithDiag("duplicate key secret", constraint),
                    ),
                )
                conn = _FakeShareConnection(cursor)
                with self.assertRaises(ShareAlreadyExistsError) as ctx:
                    create_file_share(
                        file_id=self.file_id,
                        owner_id=self.owner_id,
                        recipient_user_id=self.recipient_id,
                        recipient_wrapped_dek=self.recipient_wrapped_dek,
                        conn=conn,
                    )
                self.assertNotIn("duplicate key secret", str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)
                self.assertEqual(conn.rolled_back, 1)
                self.assertEqual(conn.committed, 0)

        # Unrelated or missing (None) UniqueViolation constraint names convert
        # to generic FileRepositoryError rather than ShareAlreadyExistsError.
        for unknown_constraint in ("uq_other_constraint", None):
            with self.subTest(unknown_constraint=unknown_constraint):
                other_uv = _FakeShareCursor(
                    owner_row=(self.file_id, self.owner_id, 1),
                    access_row=(self.file_access_id, self.granted_at),
                    error_on_step=(
                        2,
                        _UniqueViolationWithDiag("other secret", unknown_constraint),
                    ),
                )
                other_conn = _FakeShareConnection(other_uv)
                with self.assertRaises(FileRepositoryError) as ctx:
                    create_file_share(
                        file_id=self.file_id,
                        owner_id=self.owner_id,
                        recipient_user_id=self.recipient_id,
                        recipient_wrapped_dek=self.recipient_wrapped_dek,
                        conn=other_conn,
                    )
                self.assertNotIsInstance(ctx.exception, ShareAlreadyExistsError)
                self.assertNotIn("other secret", str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)
                self.assertEqual(other_conn.rolled_back, 1)
                self.assertEqual(other_conn.committed, 0)

        # Policy insert failure after file_access insert rolls back both inserts.
        fail_policy = _FakeShareCursor(
            owner_row=(self.file_id, self.owner_id, 1),
            access_row=(self.file_access_id, self.granted_at),
            error_on_step=(2, psycopg.OperationalError("connection lost secret")),
        )
        fail_conn = _FakeShareConnection(fail_policy)
        with self.assertRaises(FileRepositoryError) as ctx:
            create_file_share(
                file_id=self.file_id,
                owner_id=self.owner_id,
                recipient_user_id=self.recipient_id,
                recipient_wrapped_dek=self.recipient_wrapped_dek,
                conn=fail_conn,
            )
        self.assertNotIn("connection lost secret", str(ctx.exception))
        self.assertEqual(fail_conn.rolled_back, 1)
        self.assertEqual(fail_conn.committed, 0)

        # Audit log failure rolls back recipient file_access + access_policies grants.
        audit_cursor = _FakeShareCursor(
            owner_row=(self.file_id, self.owner_id, 1),
            access_row=(self.file_access_id, self.granted_at),
            policy_row=(self.access_policy_id,),
        )
        audit_conn = _FakeShareConnection(audit_cursor)
        with patch(
            "app.models.file_repository.log_event",
            side_effect=AuditRepositoryError("raw audit secret"),
        ):
            with self.assertRaises(FileRepositoryError) as audit_ctx:
                create_file_share(
                    file_id=self.file_id,
                    owner_id=self.owner_id,
                    recipient_user_id=self.recipient_id,
                    recipient_wrapped_dek=self.recipient_wrapped_dek,
                    conn=audit_conn,
                )
        self.assertNotIn("raw audit secret", str(audit_ctx.exception))
        self.assertIsNone(audit_ctx.exception.__cause__)
        self.assertEqual(audit_conn.rolled_back, 1)
        self.assertEqual(audit_conn.committed, 0)

    def test_create_file_share_validates_inputs_before_opening_connection(self) -> None:
        with patch("app.models.file_repository.db_connection") as mock_open:
            with self.assertRaises(ValueError):
                create_file_share(
                    file_id=self.file_id,
                    owner_id=self.owner_id,
                    recipient_user_id=self.owner_id,  # self-share
                    recipient_wrapped_dek=self.recipient_wrapped_dek,
                )
            with self.assertRaises(ValueError):
                create_file_share(
                    file_id=self.file_id,
                    owner_id=self.owner_id,
                    recipient_user_id=self.recipient_id,
                    recipient_wrapped_dek=b"",
                )
            with self.assertRaises(ValueError):
                create_file_share(
                    file_id=self.file_id,
                    owner_id=self.owner_id,
                    recipient_user_id=self.recipient_id,
                    recipient_wrapped_dek="not-bytes",  # type: ignore[arg-type]
                )
            with self.assertRaises(ValueError):
                create_file_share(
                    file_id=self.file_id,
                    owner_id=self.owner_id,
                    recipient_user_id=self.recipient_id,
                    recipient_wrapped_dek=self.recipient_wrapped_dek,
                    key_version=0,
                )
            with self.assertRaises(ValueError):
                create_file_share(
                    file_id=self.file_id,
                    owner_id=self.owner_id,
                    recipient_user_id=self.recipient_id,
                    recipient_wrapped_dek=self.recipient_wrapped_dek,
                    key_version=True,  # type: ignore[arg-type]
                )
            mock_open.assert_not_called()

        with patch(
            "app.models.file_repository.db_connection",
            side_effect=DatabaseConnectionError("down"),
        ):
            with self.assertRaises(FileRepositoryError):
                create_file_share(
                    file_id=self.file_id,
                    owner_id=self.owner_id,
                    recipient_user_id=self.recipient_id,
                    recipient_wrapped_dek=self.recipient_wrapped_dek,
                )


if __name__ == "__main__":
    unittest.main()
