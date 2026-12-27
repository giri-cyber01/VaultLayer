"""Offline unit tests for VaultLayer's PostgreSQL audit log repository.

Uses fake psycopg connections/cursors and patched ``db_connection`` so zero
network requests or live Neon writes are ever performed.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

import psycopg
from psycopg import errors as pg_errors

from app.models.audit_repository import (
    ALLOWED_AUDIT_ACTIONS,
    ALLOWED_AUDIT_RESULTS,
    AUDIT_LOG_ADVISORY_LOCK_ID,
    DEFAULT_FETCH_LIMIT,
    MAX_FETCH_LIMIT,
    AuditChainVerificationResult,
    AuditLogRecord,
    AuditRepositoryError,
    compute_entry_hash,
    fetch_audit_logs,
    log_event,
    verify_audit_chain,
)
from app.models.file_repository import GLOBAL_QUOTA_ADVISORY_LOCK_ID


# Exact verified synthetic digests from Task 15.6.2.
_SYNTH_USER_ID = UUID("11111111-1111-4111-8111-111111111111")
_SYNTH_FILE_ID = UUID("22222222-2222-4222-8222-222222222222")
_SYNTH_GENESIS_TS = datetime(2026, 12, 27, 1, 15, 0, 123456, tzinfo=timezone.utc)
_SYNTH_GENESIS_HASH = (
    "2faa1247be90d04d636deb6f5342e396b69bcdd5b32cfbbfebe2a8fea5084a92"
)
_SYNTH_SECOND_TS = datetime(2026, 12, 27, 1, 15, 5, 0, tzinfo=timezone.utc)
_SYNTH_SECOND_HASH = (
    "1bc21540696fd91b344ec2c10fa0017c1b127657a468645dcf105681c4068d95"
)


from datetime import tzinfo as _TzInfo


class _NullOffsetTz(_TzInfo):
    def utcoffset(self, dt):
        return None

    def dst(self, dt):
        return None

    def tzname(self, dt):
        return "NULL"


class _FakeAuditCursor:
    """Scriptable cursor recording executed SQL and parameters."""

    def __init__(
        self,
        *,
        head_rows: list[tuple] | None = None,
        any_row: tuple | None = None,
        insert_row: tuple | None = None,
        insert_returns_none: bool = False,
        fetch_rows: list[tuple] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.head_rows = head_rows if head_rows is not None else []
        self.any_row = any_row
        self.insert_row = insert_row
        self.insert_returns_none = insert_returns_none
        self.fetch_rows = fetch_rows if fetch_rows is not None else []
        self.error = error
        self.executed: list[tuple[str, tuple | None]] = []
        self._last_one = None
        self._last_all: list[tuple] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql: str, params=None) -> None:
        self.executed.append((sql, params))
        if self.error is not None:
            raise self.error

        normalized = " ".join(sql.split())
        if "pg_advisory_xact_lock(%s)" in normalized:
            self._last_one = (1,)
            self._last_all = [(1,)]
        elif "WHERE NOT EXISTS" in normalized:
            self._last_all = list(self.head_rows)
            self._last_one = self._last_all[0] if self._last_all else None
        elif normalized == "SELECT 1 FROM audit_logs LIMIT 1":
            self._last_one = self.any_row
            self._last_all = [self.any_row] if self.any_row is not None else []
        elif normalized.startswith("INSERT INTO audit_logs"):
            if self.insert_returns_none:
                self._last_one = None
                self._last_all = []
            elif self.insert_row is not None:
                self._last_one = self.insert_row
                self._last_all = [self.insert_row]
            else:
                actor, fid, action, result, ts, prev_hash, entry_hash = params
                row = (uuid4(), actor, fid, action, result, ts, prev_hash, entry_hash)
                self._last_one = row
                self._last_all = [row]
        elif normalized.startswith("SELECT id, actor_user_id"):
            self._last_all = list(self.fetch_rows)
            self._last_one = self._last_all[0] if self._last_all else None
        else:
            raise AssertionError(f"Unexpected SQL in test fake: {normalized}")

    def fetchone(self):
        return self._last_one

    def fetchall(self):
        return list(self._last_all)


class _FakeAuditConnection:
    """Fake psycopg connection tracking commit, rollback, and close state."""

    def __init__(self, cursor: _FakeAuditCursor) -> None:
        self._cursor = cursor
        self.closed = False
        self.committed = 0
        self.rolled_back = 0

    def cursor(self) -> _FakeAuditCursor:
        return self._cursor

    @contextmanager
    def transaction(self):
        try:
            yield
        except Exception:
            self.rolled_back += 1
            raise
        else:
            self.committed += 1

    def close(self) -> None:
        self.closed = True


def _make_row(
    *,
    row_id: UUID | None = None,
    actor_user_id: UUID | None = _SYNTH_USER_ID,
    file_id: UUID | None = None,
    action: str = "auth.login",
    result: str = "success",
    timestamp: datetime = _SYNTH_GENESIS_TS,
    previous_hash: str | None = None,
    entry_hash: str | None = None,
) -> tuple:
    rid = row_id or uuid4()
    digest = (
        entry_hash
        if entry_hash is not None
        else compute_entry_hash(
            previous_hash=previous_hash,
            actor_user_id=actor_user_id,
            file_id=file_id,
            action=action,
            result=result,
            timestamp=timestamp,
        )
    )
    return (rid, actor_user_id, file_id, action, result, timestamp, previous_hash, digest)


class AuditCanonicalHashTests(unittest.TestCase):
    """Verify exact SHA-256 canonical JSON hashing rules."""

    def test_matches_both_synthetic_examples_from_design(self) -> None:
        genesis = compute_entry_hash(
            previous_hash=None,
            actor_user_id=_SYNTH_USER_ID,
            file_id=None,
            action="auth.register",
            result="success",
            timestamp=_SYNTH_GENESIS_TS,
        )
        self.assertEqual(genesis, _SYNTH_GENESIS_HASH)

        second = compute_entry_hash(
            previous_hash=genesis,
            actor_user_id=str(_SYNTH_USER_ID),
            file_id=str(_SYNTH_FILE_ID),
            action="file.upload",
            result="success",
            timestamp=_SYNTH_SECOND_TS,
        )
        self.assertEqual(second, _SYNTH_SECOND_HASH)

    def test_deterministic_and_timezone_normalized(self) -> None:
        ist = timezone(timedelta(hours=5, minutes=30))
        ts_ist = _SYNTH_GENESIS_TS.astimezone(ist)

        h_utc = compute_entry_hash(
            previous_hash=None,
            actor_user_id=_SYNTH_USER_ID,
            file_id=None,
            action="auth.login",
            result="success",
            timestamp=_SYNTH_GENESIS_TS,
        )
        h_utc_repeat = compute_entry_hash(
            previous_hash=None,
            actor_user_id=str(_SYNTH_USER_ID),
            file_id=None,
            action="auth.login",
            result="success",
            timestamp=_SYNTH_GENESIS_TS,
        )
        h_ist = compute_entry_hash(
            previous_hash=None,
            actor_user_id=_SYNTH_USER_ID,
            file_id=None,
            action="auth.login",
            result="success",
            timestamp=ts_ist,
        )
        self.assertEqual(h_utc, h_utc_repeat)
        self.assertEqual(h_utc, h_ist)

    def test_distinct_fields_produce_distinct_hashes_and_none_is_consistent(self) -> None:
        base = dict(
            previous_hash=_SYNTH_GENESIS_HASH,
            actor_user_id=_SYNTH_USER_ID,
            file_id=_SYNTH_FILE_ID,
            action="file.download",
            result="success",
            timestamp=_SYNTH_SECOND_TS,
        )
        base_hash = compute_entry_hash(**base)
        mutations = [
            {"previous_hash": None},
            {"actor_user_id": None},
            {"actor_user_id": uuid4()},
            {"file_id": None},
            {"file_id": uuid4()},
            {"action": "share.grant"},
            {"result": "denied"},
            {"timestamp": _SYNTH_SECOND_TS + timedelta(microseconds=1)},
        ]
        for patch_fields in mutations:
            with self.subTest(patch_fields=patch_fields):
                candidate = compute_entry_hash(**{**base, **patch_fields})
                self.assertNotEqual(candidate, base_hash)

        # Calling with None values repeatedly yields the identical digest.
        none_kwargs = {
            **base,
            "previous_hash": None,
            "actor_user_id": None,
            "file_id": None,
        }
        self.assertEqual(
            compute_entry_hash(**none_kwargs),
            compute_entry_hash(**none_kwargs),
        )


class AuditInputValidationAndSafetyTests(unittest.TestCase):
    """Verify strict allowlists, timestamp rules, limit bounds, and redaction."""

    def test_valid_actions_and_results_accepted(self) -> None:
        for action in ALLOWED_AUDIT_ACTIONS:
            for result in ALLOWED_AUDIT_RESULTS:
                with self.subTest(action=action, result=result):
                    digest = compute_entry_hash(
                        previous_hash=None,
                        actor_user_id=None,
                        file_id=None,
                        action=action,
                        result=result,
                        timestamp=_SYNTH_GENESIS_TS,
                    )
                    self.assertEqual(len(digest), 64)

    def test_invalid_actions_and_results_rejected_before_db(self) -> None:
        conn = _FakeAuditConnection(_FakeAuditCursor())
        bad_actions = (
            "",
            "AUTH.LOGIN",
            "auth.unknown",
            "user@example.com",
            "report.txt",
            "auth.login; DROP TABLE audit_logs",
            None,
            123,
        )
        for bad_action in bad_actions:
            with self.subTest(bad_action=bad_action):
                with self.assertRaises(ValueError):
                    log_event(action=bad_action, result="success", conn=conn)  # type: ignore[arg-type]
                if bad_action is not None:
                    with self.assertRaises(ValueError):
                        fetch_audit_logs(action=bad_action, conn=conn)  # type: ignore[arg-type]

        bad_results = ("", "ok", "SUCCESS", "error", None, True)
        for bad_result in bad_results:
            with self.subTest(bad_result=bad_result):
                with self.assertRaises(ValueError):
                    log_event(action="auth.login", result=bad_result, conn=conn)  # type: ignore[arg-type]
                if bad_result is not None:
                    with self.assertRaises(ValueError):
                        fetch_audit_logs(result=bad_result, conn=conn)  # type: ignore[arg-type]

        self.assertEqual(conn._cursor.executed, [])

    def test_invalid_uuids_and_timestamps_rejected(self) -> None:
        conn = _FakeAuditConnection(_FakeAuditCursor())
        for bad_uuid in ("not-a-uuid", "", 123, "None", "null"):
            with self.subTest(bad_uuid=bad_uuid):
                with self.assertRaises(ValueError):
                    log_event(
                        action="auth.login",
                        result="success",
                        actor_user_id=bad_uuid,  # type: ignore[arg-type]
                        conn=conn,
                    )
                with self.assertRaises(ValueError):
                    log_event(
                        action="file.upload",
                        result="success",
                        file_id=bad_uuid,  # type: ignore[arg-type]
                        conn=conn,
                    )

        naive_ts = datetime(2026, 12, 27, 1, 15, 0)
        null_offset_ts = datetime(2026, 12, 27, 1, 15, 0, tzinfo=_NullOffsetTz())
        for bad_ts in (naive_ts, null_offset_ts, "2026-12-27T01:15:00Z", 12345):
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(ValueError):
                    compute_entry_hash(
                        previous_hash=None,
                        actor_user_id=None,
                        file_id=None,
                        action="auth.login",
                        result="success",
                        timestamp=bad_ts,  # type: ignore[arg-type]
                    )
                with self.assertRaises(ValueError):
                    log_event(
                        action="auth.login",
                        result="success",
                        timestamp=bad_ts,  # type: ignore[arg-type]
                        conn=conn,
                    )

        for bad_hash in ("", "A" * 64, "a" * 63, "g" * 64, 123):
            with self.subTest(bad_hash=bad_hash):
                with self.assertRaises(ValueError):
                    compute_entry_hash(
                        previous_hash=bad_hash,  # type: ignore[arg-type]
                        actor_user_id=None,
                        file_id=None,
                        action="auth.login",
                        result="success",
                        timestamp=_SYNTH_GENESIS_TS,
                    )

        self.assertEqual(conn._cursor.executed, [])

    def test_invalid_fetch_limits_including_booleans_rejected(self) -> None:
        conn = _FakeAuditConnection(_FakeAuditCursor())
        for bad_limit in (0, -1, MAX_FETCH_LIMIT + 1, True, False, "10", 1.5, None):
            with self.subTest(bad_limit=bad_limit):
                with self.assertRaises(ValueError):
                    fetch_audit_logs(limit=bad_limit, conn=conn)  # type: ignore[arg-type]
        self.assertEqual(conn._cursor.executed, [])

    def test_audit_log_record_repr_redacts_identifiers_and_hashes(self) -> None:
        record = AuditLogRecord(
            id=uuid4(),
            actor_user_id=_SYNTH_USER_ID,
            file_id=_SYNTH_FILE_ID,
            action="file.upload",
            result="success",
            timestamp=_SYNTH_SECOND_TS,
            previous_hash=_SYNTH_GENESIS_HASH,
            entry_hash=_SYNTH_SECOND_HASH,
        )
        rendered = repr(record)
        self.assertNotIn(str(_SYNTH_USER_ID), rendered)
        self.assertNotIn(str(_SYNTH_FILE_ID), rendered)
        self.assertNotIn(_SYNTH_GENESIS_HASH, rendered)
        self.assertNotIn(_SYNTH_SECOND_HASH, rendered)
        self.assertEqual(rendered.count("<REDACTED>"), 4)
        self.assertIn("2026-12-27T01:15:05.000000Z", rendered)

        # Handles None values and naive timestamps safely without raising.
        minimal = AuditLogRecord(
            id=uuid4(),
            actor_user_id=None,
            file_id=None,
            action="auth.login",
            result="failure",
            timestamp=datetime(2026, 12, 27, 1, 15, 0),
            previous_hash=None,
            entry_hash=_SYNTH_GENESIS_HASH,
        )
        rendered_min = repr(minimal)
        self.assertIn("actor_user_id=None", rendered_min)
        self.assertIn("file_id=None", rendered_min)
        self.assertIn("previous_hash=None", rendered_min)
        self.assertIn("<INVALID_TIMESTAMP>", rendered_min)
        self.assertNotIn(_SYNTH_GENESIS_HASH, rendered_min)

    def test_database_errors_are_sanitized_without_chaining(self) -> None:
        secret_msg = "postgresql://user:super-secret@neon.example/db raw SQL error"
        for exc in (
            psycopg.OperationalError(secret_msg),
            pg_errors.UniqueViolation(secret_msg),
            pg_errors.ForeignKeyViolation(secret_msg),
            pg_errors.CheckViolation(secret_msg),
        ):
            with self.subTest(exc=type(exc).__name__):
                conn = _FakeAuditConnection(_FakeAuditCursor(error=exc))
                with self.assertRaises(AuditRepositoryError) as ctx:
                    log_event(action="auth.login", result="success", conn=conn)
                self.assertNotIn("super-secret", str(ctx.exception))
                self.assertNotIn("raw SQL", str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)
                self.assertEqual(conn.rolled_back, 1)
                self.assertEqual(conn.committed, 0)

        err_conn = _FakeAuditConnection(
            _FakeAuditCursor(error=psycopg.OperationalError(secret_msg))
        )
        with self.assertRaises(AuditRepositoryError) as fetch_ctx:
            fetch_audit_logs(conn=err_conn)
        self.assertNotIn("super-secret", str(fetch_ctx.exception))
        self.assertIsNone(fetch_ctx.exception.__cause__)

        with self.assertRaises(AuditRepositoryError) as verify_ctx:
            verify_audit_chain(conn=err_conn)
        self.assertNotIn("super-secret", str(verify_ctx.exception))
        self.assertIsNone(verify_ctx.exception.__cause__)


class AuditLogEventDatabaseTests(unittest.TestCase):
    """Verify advisory locking, chain-head lookup, SQL hygiene, and connections."""

    def test_advisory_lock_is_distinct_from_quota_lock(self) -> None:
        self.assertEqual(AUDIT_LOG_ADVISORY_LOCK_ID, 0x564C415544495431)
        self.assertNotEqual(AUDIT_LOG_ADVISORY_LOCK_ID, GLOBAL_QUOTA_ADVISORY_LOCK_ID)

    def test_genesis_insert_locks_first_checks_head_and_uses_explicit_timestamp(self) -> None:
        cursor = _FakeAuditCursor(head_rows=[], any_row=None)
        conn = _FakeAuditConnection(cursor)
        ist_ts = _SYNTH_GENESIS_TS.astimezone(timezone(timedelta(hours=5, minutes=30)))

        rec = log_event(
            action="auth.register",
            result="success",
            actor_user_id=str(_SYNTH_USER_ID),
            file_id=None,
            timestamp=ist_ts,
            conn=conn,
        )

        self.assertIsInstance(rec, AuditLogRecord)
        self.assertIsNone(rec.previous_hash)
        self.assertEqual(rec.entry_hash, _SYNTH_GENESIS_HASH)
        self.assertEqual(rec.timestamp, _SYNTH_GENESIS_TS)
        self.assertEqual(rec.timestamp.tzinfo, timezone.utc)
        self.assertEqual(conn.committed, 1)
        self.assertEqual(conn.rolled_back, 0)
        self.assertFalse(conn.closed)

        self.assertEqual(len(cursor.executed), 4)
        lock_sql, lock_params = cursor.executed[0]
        head_sql, _ = cursor.executed[1]
        any_sql, _ = cursor.executed[2]
        insert_sql, insert_params = cursor.executed[3]

        self.assertIn("pg_advisory_xact_lock(%s)", lock_sql)
        self.assertEqual(lock_params, (AUDIT_LOG_ADVISORY_LOCK_ID,))
        self.assertIn("WHERE NOT EXISTS", head_sql)
        self.assertIn("LIMIT 2", head_sql)
        self.assertEqual(" ".join(any_sql.split()), "SELECT 1 FROM audit_logs LIMIT 1")
        self.assertNotIn("DEFAULT NOW()", insert_sql.upper())
        self.assertNotIn("*", insert_sql)
        self.assertEqual(insert_params[0], _SYNTH_USER_ID)
        self.assertIsNone(insert_params[1])
        self.assertEqual(insert_params[2], "auth.register")
        self.assertEqual(insert_params[3], "success")
        self.assertEqual(insert_params[4], _SYNTH_GENESIS_TS)
        self.assertIsNone(insert_params[5])
        self.assertEqual(insert_params[6], _SYNTH_GENESIS_HASH)

    def test_append_to_existing_chain_uses_unreferenced_head_hash(self) -> None:
        cursor = _FakeAuditCursor(head_rows=[(_SYNTH_GENESIS_HASH,)])
        conn = _FakeAuditConnection(cursor)

        rec = log_event(
            action="file.upload",
            result="success",
            actor_user_id=_SYNTH_USER_ID,
            file_id=_SYNTH_FILE_ID,
            timestamp=_SYNTH_SECOND_TS,
            conn=conn,
        )

        self.assertEqual(rec.previous_hash, _SYNTH_GENESIS_HASH)
        self.assertEqual(rec.entry_hash, _SYNTH_SECOND_HASH)
        self.assertEqual(len(cursor.executed), 3)  # lock, head, insert (no ANY check)
        self.assertEqual(conn.committed, 1)

    def test_multiple_heads_zero_head_cycle_and_malformed_head_rejected(self) -> None:
        cases = [
            ("multiple_heads", _FakeAuditCursor(head_rows=[("a" * 64,), ("b" * 64,)])),
            ("zero_head_non_empty", _FakeAuditCursor(head_rows=[], any_row=(1,))),
            ("malformed_head_hash", _FakeAuditCursor(head_rows=[("INVALID",)])),
            ("insert_returns_none", _FakeAuditCursor(head_rows=[], insert_returns_none=True)),
        ]
        for label, cursor in cases:
            with self.subTest(case=label):
                conn = _FakeAuditConnection(cursor)
                with self.assertRaises(AuditRepositoryError):
                    log_event(action="auth.login", result="success", conn=conn)
                self.assertEqual(conn.rolled_back, 1)
                self.assertEqual(conn.committed, 0)
                if label != "insert_returns_none":
                    self.assertFalse(
                        any("INSERT INTO" in sql for sql, _ in cursor.executed)
                    )

    def test_managed_connection_is_closed_on_success_and_failure(self) -> None:
        ok_cursor = _FakeAuditCursor(head_rows=[], any_row=None)
        ok_conn = _FakeAuditConnection(ok_cursor)

        @contextmanager
        def _fake_db_ok():
            try:
                yield ok_conn
            finally:
                ok_conn.close()

        with patch("app.models.audit_repository.db_connection", side_effect=_fake_db_ok):
            rec = log_event(action="auth.logout", result="success")
        self.assertTrue(ok_conn.closed)
        self.assertEqual(rec.timestamp.tzinfo, timezone.utc)

        fail_cursor = _FakeAuditCursor(error=psycopg.OperationalError("boom"))
        fail_conn = _FakeAuditConnection(fail_cursor)

        @contextmanager
        def _fake_db_fail():
            try:
                yield fail_conn
            finally:
                fail_conn.close()

        with patch("app.models.audit_repository.db_connection", side_effect=_fake_db_fail):
            with self.assertRaises(AuditRepositoryError):
                log_event(action="auth.logout", result="success")
        self.assertTrue(fail_conn.closed)


class AuditFetchTests(unittest.TestCase):
    """Verify parameterized filters, ordering, limits, and row mapping."""

    def test_independent_filters_and_default_limit(self) -> None:
        sample_row = _make_row(
            actor_user_id=_SYNTH_USER_ID,
            file_id=_SYNTH_FILE_ID,
            action="file.download",
            result="denied",
            timestamp=_SYNTH_SECOND_TS,
        )
        filter_cases = [
            ({}, "", (DEFAULT_FETCH_LIMIT,)),
            ({"actor_user_id": str(_SYNTH_USER_ID)}, "actor_user_id = %s", (_SYNTH_USER_ID, DEFAULT_FETCH_LIMIT)),
            ({"file_id": str(_SYNTH_FILE_ID)}, "file_id = %s", (_SYNTH_FILE_ID, DEFAULT_FETCH_LIMIT)),
            ({"action": "file.download"}, "action = %s", ("file.download", DEFAULT_FETCH_LIMIT)),
            ({"result": "denied"}, "result = %s", ("denied", DEFAULT_FETCH_LIMIT)),
        ]
        for kwargs, expected_clause, expected_params in filter_cases:
            with self.subTest(kwargs=kwargs):
                cursor = _FakeAuditCursor(fetch_rows=[sample_row])
                conn = _FakeAuditConnection(cursor)
                records = fetch_audit_logs(**kwargs, conn=conn)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0].id, sample_row[0])
                self.assertEqual(records[0].actor_user_id, _SYNTH_USER_ID)
                self.assertEqual(records[0].file_id, _SYNTH_FILE_ID)
                self.assertEqual(records[0].action, "file.download")
                self.assertEqual(records[0].result, "denied")
                self.assertEqual(records[0].timestamp, _SYNTH_SECOND_TS)
                self.assertEqual(records[0].entry_hash, sample_row[7])
                self.assertFalse(conn.closed)

                sql, params = cursor.executed[0]
                self.assertNotIn("*", sql)
                self.assertIn("ORDER BY timestamp DESC, id DESC LIMIT %s", sql)
                if expected_clause:
                    self.assertIn(expected_clause, sql)
                else:
                    self.assertNotIn("WHERE", sql)
                self.assertEqual(params, expected_params)

    def test_combined_filters_and_max_limit(self) -> None:
        r1 = _make_row(timestamp=_SYNTH_SECOND_TS)
        r2 = _make_row(timestamp=_SYNTH_GENESIS_TS)
        cursor = _FakeAuditCursor(fetch_rows=[r1, r2])
        conn = _FakeAuditConnection(cursor)

        results = fetch_audit_logs(
            actor_user_id=_SYNTH_USER_ID,
            file_id=_SYNTH_FILE_ID,
            action="share.grant",
            result="success",
            limit=MAX_FETCH_LIMIT,
            conn=conn,
        )
        self.assertEqual([r.id for r in results], [r1[0], r2[0]])

        sql, params = cursor.executed[0]
        self.assertIn(
            "WHERE actor_user_id = %s AND file_id = %s AND action = %s AND result = %s",
            sql,
        )
        self.assertEqual(
            params,
            (_SYNTH_USER_ID, _SYNTH_FILE_ID, "share.grant", "success", MAX_FETCH_LIMIT),
        )


class AuditChainVerificationTests(unittest.TestCase):
    """Verify read-only hash-chain verification and all tamper detections."""

    def test_empty_chain_is_valid(self) -> None:
        conn = _FakeAuditConnection(_FakeAuditCursor(fetch_rows=[]))
        res = verify_audit_chain(conn=conn)
        self.assertEqual(
            res,
            AuditChainVerificationResult(
                valid=True,
                checked_count=0,
                head_entry_hash=None,
                broken_row_id=None,
                reason="empty",
            ),
        )
        self.assertFalse(conn.closed)

    def test_valid_genesis_only_and_multi_entry_chain_with_clock_skew(self) -> None:
        g = _make_row(action="auth.register", timestamp=_SYNTH_GENESIS_TS, previous_hash=None)
        conn_g = _FakeAuditConnection(_FakeAuditCursor(fetch_rows=[g]))
        res_g = verify_audit_chain(conn=conn_g)
        self.assertTrue(res_g.valid)
        self.assertEqual(res_g.checked_count, 1)
        self.assertEqual(res_g.head_entry_hash, g[7])
        self.assertIsNone(res_g.reason)

        # Intentionally give entry 2 an earlier timestamp than genesis to confirm
        # verification walks previous_hash links instead of trusting timestamp order.
        e2 = _make_row(
            action="file.upload",
            file_id=_SYNTH_FILE_ID,
            timestamp=_SYNTH_GENESIS_TS - timedelta(seconds=5),
            previous_hash=g[7],
        )
        e3 = _make_row(
            action="share.grant",
            file_id=_SYNTH_FILE_ID,
            timestamp=_SYNTH_SECOND_TS,
            previous_hash=e2[7],
        )
        conn_m = _FakeAuditConnection(_FakeAuditCursor(fetch_rows=[e3, e2, g]))
        res_m = verify_audit_chain(conn=conn_m)
        self.assertTrue(res_m.valid)
        self.assertEqual(res_m.checked_count, 3)
        self.assertEqual(res_m.head_entry_hash, e3[7])
        self.assertIsNone(res_m.broken_row_id)
        self.assertIsNone(res_m.reason)

    def test_missing_genesis_and_multiple_genesis_detected(self) -> None:
        no_gen = _make_row(previous_hash="a" * 64)
        res_missing = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[no_gen]))
        )
        self.assertFalse(res_missing.valid)
        self.assertEqual(res_missing.reason, "missing_genesis")

        g1 = _make_row(timestamp=_SYNTH_GENESIS_TS, previous_hash=None)
        g2 = _make_row(timestamp=_SYNTH_SECOND_TS, previous_hash=None)
        res_multi = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[g1, g2]))
        )
        self.assertFalse(res_multi.valid)
        self.assertEqual(res_multi.reason, "multiple_genesis")
        self.assertEqual(res_multi.broken_row_id, g2[0])

    def test_fork_and_broken_link_detected(self) -> None:
        g = _make_row(previous_hash=None)
        c1 = _make_row(action="file.upload", previous_hash=g[7])
        c2 = _make_row(action="file.download", previous_hash=g[7])
        res_fork = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[g, c1, c2]))
        )
        self.assertFalse(res_fork.valid)
        self.assertEqual(res_fork.reason, "fork_detected")
        self.assertEqual(res_fork.broken_row_id, c2[0])

        bad_prev = (uuid4(), _SYNTH_USER_ID, None, "auth.login", "success", _SYNTH_SECOND_TS, "BAD", "a" * 64)
        res_broken = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[g, bad_prev]))
        )
        self.assertFalse(res_broken.valid)
        self.assertEqual(res_broken.reason, "broken_link")
        self.assertEqual(res_broken.broken_row_id, bad_prev[0])

    def test_cycle_detection(self) -> None:
        g = _make_row(previous_hash=None)
        # Entry 'b' points back to genesis hash so walking previous_hash links
        # loops back to 'a' (g -> a -> b -> a). Hash check is stubbed purely to
        # exercise the explicit visited-set cycle guard (SHA-256 makes a real
        # hash cycle infeasible).
        a = _make_row(action="file.upload", previous_hash=g[7])
        b = _make_row(
            action="file.download",
            previous_hash=a[7],
            entry_hash=g[7],
        )
        hash_by_action = {
            "auth.login": g[7],
            "file.upload": a[7],
            "file.download": b[7],
        }
        with patch(
            "app.models.audit_repository.compute_entry_hash",
            side_effect=lambda **kw: hash_by_action[kw["action"]],
        ):
            res = verify_audit_chain(
                conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[g, a, b]))
            )
        self.assertFalse(res.valid)
        self.assertEqual(res.reason, "cycle_detected")
        self.assertEqual(res.broken_row_id, a[0])

    def test_hash_mismatch_including_on_delete_set_null_and_bad_formats(self) -> None:
        g = _make_row(actor_user_id=_SYNTH_USER_ID, previous_hash=None)
        # Simulate ON DELETE SET NULL mutating actor_user_id after hashing.
        mutated_fk = (g[0], None, g[2], g[3], g[4], g[5], g[6], g[7])
        res_fk = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[mutated_fk]))
        )
        self.assertFalse(res_fk.valid)
        self.assertEqual(res_fk.reason, "hash_mismatch")
        self.assertEqual(res_fk.broken_row_id, g[0])

        # Tampered action value
        mutated_action = (g[0], g[1], g[2], "auth.logout", g[4], g[5], g[6], g[7])
        res_act = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[mutated_action]))
        )
        self.assertFalse(res_act.valid)
        self.assertEqual(res_act.reason, "hash_mismatch")

        # Invalid action format stored in DB
        invalid_action = (g[0], g[1], g[2], "INVALID", g[4], g[5], g[6], g[7])
        res_bad_act = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[invalid_action]))
        )
        self.assertFalse(res_bad_act.valid)
        self.assertEqual(res_bad_act.reason, "hash_mismatch")

        # Invalid entry_hash format stored in DB
        invalid_hash = (g[0], g[1], g[2], g[3], g[4], g[5], g[6], "not-hex")
        res_bad_hash = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[invalid_hash]))
        )
        self.assertFalse(res_bad_hash.valid)
        self.assertEqual(res_bad_hash.reason, "hash_mismatch")

    def test_orphan_row_from_interior_deletion_detected(self) -> None:
        g = _make_row(action="auth.register", previous_hash=None)
        deleted_middle = _make_row(
            action="file.upload",
            file_id=_SYNTH_FILE_ID,
            timestamp=_SYNTH_GENESIS_TS + timedelta(seconds=1),
            previous_hash=g[7],
        )
        tail = _make_row(
            action="share.grant",
            file_id=_SYNTH_FILE_ID,
            timestamp=_SYNTH_SECOND_TS,
            previous_hash=deleted_middle[7],
        )
        res = verify_audit_chain(
            conn=_FakeAuditConnection(_FakeAuditCursor(fetch_rows=[g, tail]))
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.checked_count, 1)
        self.assertEqual(res.head_entry_hash, g[7])
        self.assertEqual(res.broken_row_id, tail[0])
        self.assertEqual(res.reason, "orphan_row")


if __name__ == "__main__":
    unittest.main()
