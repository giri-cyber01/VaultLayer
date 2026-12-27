"""Tamper-evident PostgreSQL audit log repository for VaultLayer.

Matches the exact ``audit_logs`` schema in ``migrations/0001_initial_schema.sql``:
    - ``id`` (UUID PK)
    - ``actor_user_id`` (nullable FK -> users.id ON DELETE SET NULL)
    - ``file_id`` (nullable FK -> files.id ON DELETE SET NULL)
    - ``action`` (canonical allowlisted dot-notation event name)
    - ``result`` ('success' | 'failure' | 'denied')
    - ``timestamp`` (UTC TIMESTAMPTZ, explicitly supplied with 6-digit microseconds)
    - ``previous_hash`` (nullable 64-char lowercase SHA-256 hex; NULL for genesis)
    - ``entry_hash`` (64-char lowercase SHA-256 hex of canonical JSON payload)

Append-only design:
    - Provides ``log_event()``, ``fetch_audit_logs()``, and ``verify_audit_chain()``.
    - Never exposes UPDATE or DELETE operations on ``audit_logs``.
    - Never accepts or stores passwords, private keys, recovery credentials,
      emails, plaintext filenames, file contents, MIME types, object keys,
      or raw exception messages.
    - Serializes concurrent appends with a dedicated PostgreSQL transaction-level
      advisory lock (``AUDIT_LOG_ADVISORY_LOCK_ID``), distinct from
      ``GLOBAL_QUOTA_ADVISORY_LOCK_ID`` in ``app.models.file_repository``.
      If a transaction holds both locks, always acquire quota first, then audit.

Schema boundary note:
    Because ``actor_user_id`` and ``file_id`` currently use ``ON DELETE SET NULL``,
    deleting a referenced user or file mutates existing ``audit_logs`` rows and
    will cause ``verify_audit_chain()`` to report ``hash_mismatch`` for those rows.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
from uuid import UUID

import psycopg
from psycopg import errors as pg_errors

from app.models.database import DatabaseConnectionError, db_connection


# Fixed 64-bit PostgreSQL transaction-level advisory lock key ("VLAUDIT1").
# Distinct from GLOBAL_QUOTA_ADVISORY_LOCK_ID (0x564C47514F544131).
AUDIT_LOG_ADVISORY_LOCK_ID = 0x564C415544495431

ALLOWED_AUDIT_ACTIONS = frozenset(
    {
        "auth.register",
        "auth.login",
        "auth.logout",
        "file.upload",
        "file.download",
        "share.grant",
        "share.revoke",
    }
)
ALLOWED_AUDIT_RESULTS = frozenset({"success", "failure", "denied"})

DEFAULT_FETCH_LIMIT = 100
MAX_FETCH_LIMIT = 500

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_AUDIT_COLUMNS = (
    "id, actor_user_id, file_id, action, result, timestamp, previous_hash, entry_hash"
)

_ACQUIRE_AUDIT_LOCK_SQL = "SELECT pg_advisory_xact_lock(%s)"

_SELECT_CHAIN_HEAD_SQL = """
    SELECT a.entry_hash
    FROM audit_logs AS a
    WHERE NOT EXISTS (
        SELECT 1
        FROM audit_logs AS b
        WHERE b.previous_hash = a.entry_hash
    )
    ORDER BY a.timestamp DESC, a.id DESC
    LIMIT 2
"""

_SELECT_ANY_ROW_SQL = "SELECT 1 FROM audit_logs LIMIT 1"

_INSERT_AUDIT_LOG_SQL = f"""
    INSERT INTO audit_logs (
        actor_user_id,
        file_id,
        action,
        result,
        timestamp,
        previous_hash,
        entry_hash
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s)
    RETURNING {_AUDIT_COLUMNS}
"""

_SELECT_ALL_AUDIT_LOGS_SQL = f"""
    SELECT {_AUDIT_COLUMNS}
    FROM audit_logs
    ORDER BY timestamp ASC, id ASC
"""


class AuditRepositoryError(Exception):
    """Safe, generic error raised for audit-log database or chain failures."""


@dataclass(frozen=True)
class AuditLogRecord:
    """Immutable representation of an ``audit_logs`` row (redacts identifiers)."""

    id: UUID
    actor_user_id: UUID | None
    file_id: UUID | None
    action: str
    result: str
    timestamp: datetime
    previous_hash: str | None
    entry_hash: str

    def __repr__(self) -> str:
        """Avoid leaking correlation identifiers or hashes in logs/tracebacks."""
        actor_state = "<REDACTED>" if self.actor_user_id is not None else "None"
        file_state = "<REDACTED>" if self.file_id is not None else "None"
        prev_state = "<REDACTED>" if self.previous_hash is not None else "None"
        ts_display = (
            _format_canonical_timestamp(self.timestamp)
            if isinstance(self.timestamp, datetime)
            and self.timestamp.tzinfo is not None
            and self.timestamp.utcoffset() is not None
            else "<INVALID_TIMESTAMP>"
        )
        return (
            f"AuditLogRecord(id={self.id!r}, actor_user_id={actor_state}, "
            f"file_id={file_state}, action={self.action!r}, result={self.result!r}, "
            f"timestamp={ts_display!r}, previous_hash={prev_state}, "
            "entry_hash=<REDACTED>)"
        )


@dataclass(frozen=True)
class AuditChainVerificationResult:
    """Outcome of a full read-only audit hash-chain verification pass."""

    valid: bool
    checked_count: int
    head_entry_hash: str | None
    broken_row_id: UUID | None
    reason: str | None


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


def _validate_action(action: object) -> str:
    if not isinstance(action, str) or action not in ALLOWED_AUDIT_ACTIONS:
        raise ValueError("Invalid audit log action.")
    return action


def _validate_result(result: object) -> str:
    if not isinstance(result, str) or result not in ALLOWED_AUDIT_RESULTS:
        raise ValueError("Invalid audit log result.")
    return result


def _normalize_optional_uuid(value: object, label: str) -> UUID | None:
    if value is None:
        return None
    if isinstance(value, UUID):
        return value
    if isinstance(value, str):
        try:
            return UUID(value)
        except ValueError:
            raise ValueError(f"Invalid {label} format.") from None
    raise ValueError(f"Invalid {label} format.")


def _normalize_optional_hash(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256_HEX_RE.fullmatch(value):
        raise ValueError("Invalid SHA-256 hash format.")
    return value


def _normalize_utc_timestamp(value: object) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Audit log timestamp must be a timezone-aware datetime.")
    return value.astimezone(timezone.utc)


def _format_canonical_timestamp(ts: datetime) -> str:
    """Format a timezone-aware datetime as UTC ISO-8601 with 6-digit microseconds."""
    if (
        not isinstance(ts, datetime)
        or ts.tzinfo is None
        or ts.utcoffset() is None
    ):
        raise ValueError("Audit log timestamp must be a timezone-aware datetime.")
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _validate_limit(limit: object) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("Audit log limit must be an integer.")
    if not (1 <= limit <= MAX_FETCH_LIMIT):
        raise ValueError(
            f"Audit log limit must be between 1 and {MAX_FETCH_LIMIT}."
        )
    return limit


def _row_to_audit_record(row: tuple) -> AuditLogRecord:
    return AuditLogRecord(
        id=row[0],
        actor_user_id=row[1],
        file_id=row[2],
        action=row[3],
        result=row[4],
        timestamp=row[5],
        previous_hash=row[6],
        entry_hash=row[7],
    )


def compute_entry_hash(
    *,
    previous_hash: str | None,
    actor_user_id: UUID | str | None,
    file_id: UUID | str | None,
    action: str,
    result: str,
    timestamp: datetime,
) -> str:
    """Compute the canonical SHA-256 hex digest for an ``audit_logs`` row.

    Canonical serialization rules (Task 15.6.2):
        - Exact keys: ``action``, ``actor_user_id``, ``file_id``,
          ``previous_hash``, ``result``, ``timestamp``.
        - ``json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)``
        - UTF-8 encoded, hashed with SHA-256, returned as lowercase hex.
        - ``timestamp`` normalized to UTC ``YYYY-MM-DDTHH:MM:SS.ffffffZ``.
    """
    valid_action = _validate_action(action)
    valid_result = _validate_result(result)
    norm_actor = _normalize_optional_uuid(actor_user_id, "actor user ID")
    norm_file = _normalize_optional_uuid(file_id, "file ID")
    norm_prev_hash = _normalize_optional_hash(previous_hash)
    canonical_ts = _format_canonical_timestamp(timestamp)

    payload = {
        "action": valid_action,
        "actor_user_id": str(norm_actor) if norm_actor is not None else None,
        "file_id": str(norm_file) if norm_file is not None else None,
        "previous_hash": norm_prev_hash,
        "result": valid_result,
        "timestamp": canonical_ts,
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def log_event(
    *,
    action: str,
    result: str,
    actor_user_id: UUID | str | None = None,
    file_id: UUID | str | None = None,
    timestamp: datetime | None = None,
    conn: psycopg.Connection | None = None,
) -> AuditLogRecord:
    """Append a hash-chained security event inside a serialized transaction.

    Steps executed inside ``active_conn.transaction()``:
      1. Acquire PostgreSQL transaction-level advisory lock
         (``AUDIT_LOG_ADVISORY_LOCK_ID``).
      2. Locate the unique unreferenced chain head via ``NOT EXISTS``.
         Reject empty head on a non-empty table (cycle) or multiple heads
         (fork/orphan corruption) instead of appending onto a broken chain.
      3. Compute ``entry_hash`` using the explicitly normalized UTC timestamp.
      4. Insert the row with explicit columns and return ``AuditLogRecord``.

    Raises:
        ValueError: On invalid action, result, UUID, or timestamp before DB access.
        AuditRepositoryError: On inconsistent chain state or database failure.
    """
    valid_action = _validate_action(action)
    valid_result = _validate_result(result)
    norm_actor = _normalize_optional_uuid(actor_user_id, "actor user ID")
    norm_file = _normalize_optional_uuid(file_id, "file ID")
    event_ts = _normalize_utc_timestamp(timestamp)

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.transaction():
                with active_conn.cursor() as cur:
                    cur.execute(
                        _ACQUIRE_AUDIT_LOCK_SQL,
                        (AUDIT_LOG_ADVISORY_LOCK_ID,),
                    )

                    cur.execute(_SELECT_CHAIN_HEAD_SQL)
                    head_rows = cur.fetchall()
                    if len(head_rows) > 1:
                        raise AuditRepositoryError("Audit log chain is inconsistent.")

                    if len(head_rows) == 0:
                        cur.execute(_SELECT_ANY_ROW_SQL)
                        if cur.fetchone() is not None:
                            raise AuditRepositoryError("Audit log chain is inconsistent.")
                        previous_hash = None
                    else:
                        candidate_prev = head_rows[0][0]
                        if (
                            not isinstance(candidate_prev, str)
                            or not _SHA256_HEX_RE.fullmatch(candidate_prev)
                        ):
                            raise AuditRepositoryError("Audit log chain is inconsistent.")
                        previous_hash = candidate_prev

                    entry_hash = compute_entry_hash(
                        previous_hash=previous_hash,
                        actor_user_id=norm_actor,
                        file_id=norm_file,
                        action=valid_action,
                        result=valid_result,
                        timestamp=event_ts,
                    )

                    cur.execute(
                        _INSERT_AUDIT_LOG_SQL,
                        (
                            norm_actor,
                            norm_file,
                            valid_action,
                            valid_result,
                            event_ts,
                            previous_hash,
                            entry_hash,
                        ),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise AuditRepositoryError("Unable to record audit log event.")
    except AuditRepositoryError:
        raise
    except (
        pg_errors.UniqueViolation,
        pg_errors.ForeignKeyViolation,
        pg_errors.CheckViolation,
        pg_errors.NotNullViolation,
        pg_errors.DataError,
    ):
        raise AuditRepositoryError("Invalid audit log event.") from None
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise AuditRepositoryError("Unable to record audit log event.") from None

    return _row_to_audit_record(row)


def fetch_audit_logs(
    *,
    actor_user_id: UUID | str | None = None,
    file_id: UUID | str | None = None,
    action: str | None = None,
    result: str | None = None,
    limit: int = DEFAULT_FETCH_LIMIT,
    conn: psycopg.Connection | None = None,
) -> list[AuditLogRecord]:
    """Retrieve audit log entries newest-first using parameterized filters.

    Raises:
        ValueError: On invalid filter values or out-of-range ``limit``.
        AuditRepositoryError: On database or connection failure.
    """
    norm_actor = _normalize_optional_uuid(actor_user_id, "actor user ID")
    norm_file = _normalize_optional_uuid(file_id, "file ID")
    valid_action = _validate_action(action) if action is not None else None
    valid_result = _validate_result(result) if result is not None else None
    valid_limit = _validate_limit(limit)

    clauses: list[str] = []
    params: list[object] = []

    if norm_actor is not None:
        clauses.append("actor_user_id = %s")
        params.append(norm_actor)
    if norm_file is not None:
        clauses.append("file_id = %s")
        params.append(norm_file)
    if valid_action is not None:
        clauses.append("action = %s")
        params.append(valid_action)
    if valid_result is not None:
        clauses.append("result = %s")
        params.append(valid_result)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        f"SELECT {_AUDIT_COLUMNS} "
        f"FROM audit_logs "
        f"{where_sql} "
        f"ORDER BY timestamp DESC, id DESC "
        f"LIMIT %s"
    )
    params.append(valid_limit)

    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(sql, tuple(params))
                rows = cur.fetchall()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise AuditRepositoryError("Unable to retrieve audit logs.") from None

    return [_row_to_audit_record(row) for row in rows]


def verify_audit_chain(
    *,
    conn: psycopg.Connection | None = None,
) -> AuditChainVerificationResult:
    """Verify the entire ``audit_logs`` hash chain read-only from genesis.

    Walks strictly by ``previous_hash`` links (never trusting timestamp order
    alone) and detects missing/multiple genesis rows, forks, broken links,
    cycles, hash mismatches (including ``ON DELETE SET NULL`` mutations), and
    disconnected orphan rows.

    Raises:
        AuditRepositoryError: On database or connection failure.
    """
    try:
        with _acquire_connection(conn) as active_conn:
            with active_conn.cursor() as cur:
                cur.execute(_SELECT_ALL_AUDIT_LOGS_SQL)
                raw_rows = cur.fetchall()
    except (DatabaseConnectionError, psycopg.Error, RuntimeError):
        raise AuditRepositoryError("Unable to verify audit log chain.") from None

    records = [_row_to_audit_record(row) for row in raw_rows]
    if not records:
        return AuditChainVerificationResult(
            valid=True,
            checked_count=0,
            head_entry_hash=None,
            broken_row_id=None,
            reason="empty",
        )

    genesis_rows: list[AuditLogRecord] = []
    children_by_prev: dict[str, list[AuditLogRecord]] = {}

    for rec in records:
        if rec.previous_hash is None:
            genesis_rows.append(rec)
            continue
        if (
            not isinstance(rec.previous_hash, str)
            or not _SHA256_HEX_RE.fullmatch(rec.previous_hash)
        ):
            return AuditChainVerificationResult(
                valid=False,
                checked_count=0,
                head_entry_hash=None,
                broken_row_id=rec.id,
                reason="broken_link",
            )
        siblings = children_by_prev.setdefault(rec.previous_hash, [])
        siblings.append(rec)
        if len(siblings) > 1:
            return AuditChainVerificationResult(
                valid=False,
                checked_count=0,
                head_entry_hash=None,
                broken_row_id=rec.id,
                reason="fork_detected",
            )

    if len(genesis_rows) == 0:
        return AuditChainVerificationResult(
            valid=False,
            checked_count=0,
            head_entry_hash=None,
            broken_row_id=None,
            reason="missing_genesis",
        )
    if len(genesis_rows) > 1:
        return AuditChainVerificationResult(
            valid=False,
            checked_count=0,
            head_entry_hash=None,
            broken_row_id=genesis_rows[1].id,
            reason="multiple_genesis",
        )

    visited: set[UUID] = set()
    checked = 0
    expected_prev: str | None = None
    last_hash: str | None = None
    current: AuditLogRecord | None = genesis_rows[0]

    while current is not None:
        if current.id in visited:
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                head_entry_hash=last_hash,
                broken_row_id=current.id,
                reason="cycle_detected",
            )

        if current.previous_hash != expected_prev:
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                head_entry_hash=last_hash,
                broken_row_id=current.id,
                reason="broken_link",
            )

        if (
            not isinstance(current.entry_hash, str)
            or not _SHA256_HEX_RE.fullmatch(current.entry_hash)
        ):
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                head_entry_hash=last_hash,
                broken_row_id=current.id,
                reason="hash_mismatch",
            )

        try:
            expected_hash = compute_entry_hash(
                previous_hash=current.previous_hash,
                actor_user_id=current.actor_user_id,
                file_id=current.file_id,
                action=current.action,
                result=current.result,
                timestamp=current.timestamp,
            )
        except ValueError:
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                head_entry_hash=last_hash,
                broken_row_id=current.id,
                reason="hash_mismatch",
            )

        if not hmac.compare_digest(current.entry_hash, expected_hash):
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                head_entry_hash=last_hash,
                broken_row_id=current.id,
                reason="hash_mismatch",
            )

        visited.add(current.id)
        checked += 1
        last_hash = current.entry_hash
        expected_prev = current.entry_hash

        next_rows = children_by_prev.get(current.entry_hash)
        current = next_rows[0] if next_rows else None

    if checked != len(records):
        orphan = next(rec for rec in records if rec.id not in visited)
        return AuditChainVerificationResult(
            valid=False,
            checked_count=checked,
            head_entry_hash=last_hash,
            broken_row_id=orphan.id,
            reason="orphan_row",
        )

    return AuditChainVerificationResult(
        valid=True,
        checked_count=checked,
        head_entry_hash=last_hash,
        broken_row_id=None,
        reason=None,
    )
