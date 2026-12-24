"""Tests for VaultLayer PostgreSQL configuration and connectivity."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import psycopg

from app import create_app
from app.models.database import (
    DatabaseConnectionError,
    check_database_connection,
    db_connection,
    ensure_ssl_mode,
    get_database_url,
    get_db,
)
import config


class DatabaseUtilityUnitTests(unittest.TestCase):
    """Offline unit tests for env loading, SSL policy, and error sanitization."""

    def test_missing_database_url_fails_safely(self) -> None:
        with patch.dict(os.environ, {"DATABASE_URL": ""}, clear=False):
            with self.assertRaises(RuntimeError) as ctx:
                get_database_url()
            self.assertIn("DATABASE_URL", str(ctx.exception))

            with self.assertRaises(RuntimeError):
                check_database_connection()

    def test_missing_database_url_in_app_context_fails_safely(self) -> None:
        app = create_app("testing")
        app.config["DATABASE_URL"] = ""
        with app.app_context():
            with patch.dict(os.environ, {"DATABASE_URL": ""}, clear=False):
                with self.assertRaises(RuntimeError):
                    get_database_url()

    def test_ensure_ssl_mode_adds_require_for_remote_host(self) -> None:
        dsn = "postgresql://user:pass@db.example.com/vaultlayer"
        updated = ensure_ssl_mode(dsn)
        self.assertIn("sslmode=require", updated)

    def test_ensure_ssl_mode_preserves_existing_valid_sslmode(self) -> None:
        dsn = "postgresql://user:pass@db.example.com/vaultlayer?sslmode=verify-full&channel_binding=require"
        self.assertEqual(ensure_ssl_mode(dsn), dsn)

    def test_ensure_ssl_mode_rejects_insecure_remote_sslmode(self) -> None:
        dsn = "postgresql://user:pass@db.example.com/vaultlayer?sslmode=disable"
        with self.assertRaises(ValueError):
            ensure_ssl_mode(dsn)

    def test_ensure_ssl_mode_allows_local_loopback_without_ssl(self) -> None:
        dsn = "postgresql://user:pass@127.0.0.1:5432/vaultlayer"
        self.assertEqual(ensure_ssl_mode(dsn), dsn)

    def test_connection_error_is_sanitized(self) -> None:
        fake_secret = "super-sensitive-password-token"
        fake_dsn = f"postgresql://user:{fake_secret}@db.example.com/vaultlayer?sslmode=require"
        with patch(
            "app.models.database.psycopg.connect",
            side_effect=psycopg.OperationalError(f"failed for {fake_dsn}"),
        ):
            with self.assertRaises(DatabaseConnectionError) as ctx:
                check_database_connection(fake_dsn)
            self.assertNotIn(fake_secret, str(ctx.exception))
            self.assertNotIn("db.example.com", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

    def test_env_local_takes_precedence_over_env_without_overriding_environ(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            (tmp_path / ".env.local").write_text(
                "VL_TEST_VAR=from_local\nVL_TEST_OS=from_local\n", encoding="utf-8"
            )
            (tmp_path / ".env").write_text(
                "VL_TEST_VAR=from_env\nVL_TEST_FALLBACK=from_env\n", encoding="utf-8"
            )
            with (
                patch.object(config, "BASE_DIR", tmp_path),
                patch.dict(
                    os.environ,
                    {"FLASK_ENV": "development", "VL_TEST_OS": "from_os"},
                    clear=False,
                ),
            ):
                os.environ.pop("VL_TEST_VAR", None)
                os.environ.pop("VL_TEST_FALLBACK", None)
                loaded = config.load_local_env()
                self.assertEqual(loaded, [".env.local", ".env"])
                self.assertEqual(os.environ.get("VL_TEST_VAR"), "from_local")
                self.assertEqual(os.environ.get("VL_TEST_FALLBACK"), "from_env")
                self.assertEqual(os.environ.get("VL_TEST_OS"), "from_os")

    def test_production_skips_local_env_files(self) -> None:
        with patch.dict(os.environ, {"FLASK_ENV": "production"}, clear=False):
            self.assertEqual(config.load_local_env(), [])

    def test_teardown_closes_request_scoped_connection(self) -> None:
        class FakeConn:
            def __init__(self) -> None:
                self.closed = False

            def close(self) -> None:
                self.closed = True

        fake_conn = FakeConn()
        app = create_app("testing")
        app.config["DATABASE_URL"] = "postgresql://u:p@db.example.com/db?sslmode=require"
        with patch("app.models.database.psycopg.connect", return_value=fake_conn):
            with app.app_context():
                conn = get_db()
                self.assertIs(conn, fake_conn)
                self.assertFalse(fake_conn.closed)
        self.assertTrue(fake_conn.closed)


class NeonDatabaseLiveTests(unittest.TestCase):
    """Focused live connectivity test against Neon PostgreSQL using DATABASE_URL."""

    def test_select_one_connects_and_closes_cleanly(self) -> None:
        # Ensure DATABASE_URL is present without printing its value.
        self.assertTrue(bool(os.environ.get("DATABASE_URL", "").strip()))

        with db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT %s", (1,))
                row = cur.fetchone()
                self.assertEqual(row, (1,))

                cur.execute("SELECT 1")
                self.assertEqual(cur.fetchone(), (1,))

            # Confirm the connection is still open inside the context manager.
            self.assertFalse(conn.closed)

        # Confirm the connection was closed deterministically on exit.
        self.assertTrue(conn.closed)


if __name__ == "__main__":
    unittest.main()
