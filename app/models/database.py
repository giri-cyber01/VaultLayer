"""Reusable PostgreSQL connection helpers for VaultLayer using psycopg."""

from collections.abc import Iterator
from contextlib import contextmanager
import os
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from flask import Flask, current_app, g, has_app_context
import psycopg


ALLOWED_REMOTE_SSLMODES = frozenset({"require", "verify-ca", "verify-full"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_CONNECT_TIMEOUT = 10


class DatabaseConnectionError(RuntimeError):
    """Sanitized database connection error that never exposes credentials or DSNs."""


def get_database_url(database_url: str | None = None) -> str:
    """Resolve DATABASE_URL safely without printing or hardcoding secrets."""
    candidate = database_url
    if candidate is None and has_app_context():
        candidate = current_app.config.get("DATABASE_URL")
    if candidate is None:
        candidate = os.environ.get("DATABASE_URL")

    dsn = (candidate or "").strip()
    if not dsn:
        raise RuntimeError("DATABASE_URL environment variable is not configured.")
    return dsn


def ensure_ssl_mode(dsn: str) -> str:
    """Ensure remote PostgreSQL connections enforce TLS via sslmode.

    If a valid strict sslmode is already present in the DSN, the original
    string is returned unchanged so all query parameters stay intact.
    """
    parsed = urlsplit(dsn)
    hostname = (parsed.hostname or "").lower()
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    sslmode_values = [value.lower() for key, value in query_pairs if key.lower() == "sslmode"]

    if sslmode_values:
        mode = sslmode_values[-1]
        if hostname not in LOOPBACK_HOSTS and mode not in ALLOWED_REMOTE_SSLMODES:
            raise ValueError(
                "Insecure PostgreSQL sslmode is not allowed for remote connections."
            )
        return dsn

    # No sslmode specified: require TLS automatically for remote hosts (e.g., Neon).
    if hostname in LOOPBACK_HOSTS:
        return dsn

    query_pairs.append(("sslmode", "require"))
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urlencode(query_pairs), parsed.fragment)
    )


def get_connection(
    database_url: str | None = None,
    *,
    connect_timeout: int | None = None,
) -> psycopg.Connection:
    """Open a new psycopg connection using DATABASE_URL and enforced SSL."""
    raw_dsn = get_database_url(database_url)
    dsn = ensure_ssl_mode(raw_dsn)

    if connect_timeout is None:
        if has_app_context():
            connect_timeout = int(
                current_app.config.get("DB_CONNECT_TIMEOUT", DEFAULT_CONNECT_TIMEOUT)
            )
        else:
            connect_timeout = int(
                os.environ.get("DB_CONNECT_TIMEOUT", str(DEFAULT_CONNECT_TIMEOUT))
            )

    try:
        return psycopg.connect(dsn, connect_timeout=connect_timeout)
    except psycopg.Error:
        # Suppress chained psycopg errors so credentials/DSNs never leak in tracebacks.
        raise DatabaseConnectionError(
            "Unable to establish a secure connection to PostgreSQL."
        ) from None


@contextmanager
def db_connection(
    database_url: str | None = None,
    *,
    connect_timeout: int | None = None,
) -> Iterator[psycopg.Connection]:
    """Context manager that opens a connection and guarantees it is closed."""
    conn = get_connection(database_url, connect_timeout=connect_timeout)
    try:
        yield conn
    finally:
        if not conn.closed:
            conn.close()


def check_database_connection(database_url: str | None = None) -> bool:
    """Execute SELECT 1 against PostgreSQL and close the connection cleanly."""
    with db_connection(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            row = cur.fetchone()
    return row is not None and row[0] == 1


def get_db() -> psycopg.Connection:
    """Return a lazily opened per-request PostgreSQL connection stored on Flask g."""
    if "db_conn" not in g or g.db_conn.closed:
        g.db_conn = get_connection()
    return g.db_conn


def close_db(_exc: BaseException | None = None) -> None:
    """Close the per-request PostgreSQL connection at request teardown."""
    conn = g.pop("db_conn", None)
    if conn is not None and not conn.closed:
        conn.close()


def init_db(app: Flask) -> None:
    """Register database teardown hooks without opening a connection at startup."""
    app.teardown_appcontext(close_db)
