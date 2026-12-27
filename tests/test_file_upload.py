"""Offline unit and integration tests for VaultLayer encrypted file upload.

Uses mocked S3 object storage, fake psycopg connections, and Flask's test
client so no test data is ever written to production Neon or cloud storage.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import io
import os
import re
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg

from app import create_app
from app.crypto.file_encryption import MAX_PLAINTEXT_BYTES, decrypt_file_data
from app.crypto.file_packaging import parse_encrypted_file_blob, verify_file_blob_hash
from app.crypto.filename_encryption import decrypt_filename
from app.crypto.key_wrapping import unwrap_dek
from app.crypto.keys import generate_rsa_keypair
from app.files.upload import (
    FileQuotaExceededError,
    FileSizeLimitError,
    FileUploadError,
    FileValidationError,
    StorageUnavailableError,
    UploadResult,
    upload_encrypted_file,
)
from app.models.audit_repository import AuditRepositoryError
from app.models.file_repository import (
    GLOBAL_QUOTA_ADVISORY_LOCK_ID,
    OPAQUE_MIME_TYPE,
    FileRecord,
    FileRepositoryError,
    GlobalQuotaExceededError,
    QuotaExceededError,
    create_file_with_owner_access,
)
from app.models.user_repository import DEFAULT_STORAGE_QUOTA_BYTES, UserRecord
from app.storage.s3_storage import (
    ObjectStorageConfigError,
    ObjectStorageError,
    S3ObjectStorage,
    S3StorageConfig,
    load_s3_config,
)


_CSRF_INPUT_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


def _extract_csrf_token(html: str) -> str:
    match = _CSRF_INPUT_RE.search(html)
    if not match:
        raise AssertionError("No CSRF token input found.")
    return match.group(1)


class _InMemoryStorage:
    """Fake S3-compatible storage backend storing only opaque bytes in memory."""

    def __init__(self, *, fail_put: Exception | None = None, fail_delete: Exception | None = None) -> None:
        self.objects: dict[str, tuple[bytes, str]] = {}
        self.put_calls: list[tuple[str, str]] = []
        self.delete_calls: list[str] = []
        self.fail_put = fail_put
        self.fail_delete = fail_delete

    def put_object(self, object_key: str, data: bytes, *, content_type: str = OPAQUE_MIME_TYPE) -> None:
        self.put_calls.append((object_key, content_type))
        if self.fail_put is not None:
            raise self.fail_put
        self.objects[object_key] = (data, content_type)

    def delete_object(self, object_key: str) -> None:
        self.delete_calls.append(object_key)
        if self.fail_delete is not None:
            raise self.fail_delete
        self.objects.pop(object_key, None)


class _FakeFileCursor:
    def __init__(self, *, global_bytes: int = 0, quota_ok: bool = True, error: Exception | None = None) -> None:
        self.global_bytes = global_bytes
        self.quota_ok = quota_ok
        self.error = error
        self.executed: list[tuple[str, tuple | None]] = []
        self._last_row = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None) -> None:
        self.executed.append((sql, params))
        if self.error is not None:
            raise self.error
        if "SUM(encrypted_size_bytes)" in sql:
            self._last_row = (self.global_bytes,)
        elif "UPDATE users" in sql:
            self._last_row = (100,) if self.quota_ok else None
        elif "INSERT INTO files" in sql:
            self._last_row = (
                params[0],  # id
                params[1],  # owner_id
                params[4],  # mime_type
                params[5],  # original_size_bytes
                params[6],  # encrypted_size_bytes
                params[7],  # object_key
                params[8],  # file_hash
                datetime(2026, 12, 24, 12, 30, 0, tzinfo=timezone.utc),
            )
        else:
            self._last_row = (uuid4(),)

    def fetchone(self):
        return self._last_row


class _FakeFileConnection:
    def __init__(self, cursor: _FakeFileCursor) -> None:
        self._cursor = cursor
        self.closed = False
        self.committed = 0
        self.rolled_back = 0

    def cursor(self) -> _FakeFileCursor:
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


class S3StorageAdapterTests(unittest.TestCase):
    """Verify strict S3 config validation, HTTPS enforcement, and error safety."""

    def test_missing_s3_config_fails_closed(self) -> None:
        app = create_app("testing")
        app.config["S3_ENDPOINT_URL"] = ""
        app.config["S3_BUCKET_NAME"] = ""
        app.config["S3_REGION"] = ""
        app.config["S3_ACCESS_KEY_ID"] = ""
        app.config["S3_SECRET_ACCESS_KEY"] = ""
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("S3_") and not k.startswith("AWS_")
        }
        with app.app_context():
            with patch.dict(os.environ, clean_env, clear=True):
                with self.assertRaises(ObjectStorageConfigError):
                    load_s3_config()

    def test_remote_http_endpoint_rejected(self) -> None:
        app = create_app("testing")
        app.config["S3_ENDPOINT_URL"] = "http://storage.example.com"
        app.config["S3_BUCKET_NAME"] = "vaultlayer"
        app.config["S3_REGION"] = "us-east-2"
        app.config["S3_ACCESS_KEY_ID"] = "key"
        app.config["S3_SECRET_ACCESS_KEY"] = "secret"
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("S3_") and not k.startswith("AWS_")
        }
        with app.app_context():
            with patch.dict(os.environ, clean_env, clear=True):
                with self.assertRaises(ObjectStorageConfigError):
                    load_s3_config()

    def test_s3_config_repr_redacts_secrets(self) -> None:
        cfg = S3StorageConfig(
            endpoint_url="https://s3.example.com",
            bucket_name="my-private-bucket",
            region="auto",
            access_key_id="AKIASECRETKEY",
            secret_access_key="SUPERSECRETVALUE",
        )
        rendered = repr(cfg)
        self.assertNotIn("SUPERSECRETVALUE", rendered)
        self.assertNotIn("AKIASECRETKEY", rendered)
        self.assertNotIn("my-private-bucket", rendered)
        self.assertIn("<REDACTED>", rendered)

    def test_s3_put_and_delete_use_opaque_type_and_sanitize_errors(self) -> None:
        class _FakeBotoClient:
            def __init__(self, fail: Exception | None = None) -> None:
                self.calls = []
                self.fail = fail

            def put_object(self, **kwargs):
                self.calls.append(("put", kwargs))
                if self.fail:
                    raise self.fail

            def delete_object(self, **kwargs):
                self.calls.append(("delete", kwargs))
                if self.fail:
                    raise self.fail

        cfg = S3StorageConfig(
            endpoint_url="https://s3.example.com",
            bucket_name="vaultlayer-private",
            region="auto",
            access_key_id="k",
            secret_access_key="s",
        )
        client = _FakeBotoClient()
        storage = S3ObjectStorage(cfg, client=client)
        storage.put_object("blobs/u/f.bin", b"ciphertext", content_type="text/html")
        self.assertEqual(client.calls[0][1]["ContentType"], OPAQUE_MIME_TYPE)
        storage.delete_object("blobs/u/f.bin")
        self.assertEqual(client.calls[1][0], "delete")

        failing = S3ObjectStorage(cfg, client=_FakeBotoClient(fail=RuntimeError("secret key leak")))
        with self.assertRaises(ObjectStorageError) as ctx:
            failing.put_object("blobs/u/f.bin", b"ciphertext")
        self.assertNotIn("secret key leak", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

        with self.assertRaises(ObjectStorageError):
            storage.put_object("../escape.bin", b"ciphertext")


class FileRepositoryTests(unittest.TestCase):
    """Verify atomic quota reservation, inserts, parameterization, and rollbacks."""

    def setUp(self) -> None:
        self.file_id = uuid4()
        self.owner_id = uuid4()
        self.base_kwargs = dict(
            file_id=self.file_id,
            owner_id=self.owner_id,
            encrypted_filename=b"\x01" * 24,
            encrypted_filename_nonce=b"\x02" * 12,
            original_size_bytes=100,
            encrypted_size_bytes=129,
            object_key=f"blobs/{self.owner_id}/{self.file_id}.bin",
            file_hash="a" * 64,
            wrapped_dek=b"\x03" * 256,
            global_quota_bytes=10_000,
        )

    def test_atomic_create_file_reserves_quota_and_inserts_owner_rows(self) -> None:
        cursor = _FakeFileCursor()
        conn = _FakeFileConnection(cursor)
        with patch("app.models.file_repository.log_event") as mock_audit:
            record = create_file_with_owner_access(**self.base_kwargs, conn=conn)

        mock_audit.assert_called_once_with(
            action="file.upload",
            result="success",
            actor_user_id=self.owner_id,
            file_id=self.file_id,
            conn=conn,
        )
        self.assertIsInstance(record, FileRecord)
        self.assertEqual(record.id, self.file_id)
        self.assertEqual(record.mime_type, OPAQUE_MIME_TYPE)
        self.assertEqual(conn.committed, 1)
        self.assertFalse(conn.closed)
        self.assertEqual(len(cursor.executed), 6)

        # Advisory transaction lock MUST be acquired before the global SUM query.
        lock_sql, lock_params = cursor.executed[0]
        sum_sql, _sum_params = cursor.executed[1]
        self.assertIn("pg_advisory_xact_lock(%s)", lock_sql)
        self.assertEqual(lock_params, (GLOBAL_QUOTA_ADVISORY_LOCK_ID,))
        self.assertIn("SUM(encrypted_size_bytes)", sum_sql)

        for sql, _params in cursor.executed:
            self.assertNotIn("*", sql)

    def test_quota_and_global_limit_errors_roll_back(self) -> None:
        cursor_user = _FakeFileCursor(quota_ok=False)
        conn_user = _FakeFileConnection(cursor_user)
        with self.assertRaises(QuotaExceededError):
            create_file_with_owner_access(**self.base_kwargs, conn=conn_user)
        self.assertIn("pg_advisory_xact_lock(%s)", cursor_user.executed[0][0])
        self.assertEqual(conn_user.rolled_back, 1)
        self.assertEqual(conn_user.committed, 0)

        cursor_global = _FakeFileCursor(global_bytes=9_950)
        conn_global = _FakeFileConnection(cursor_global)
        with self.assertRaises(GlobalQuotaExceededError):
            create_file_with_owner_access(**self.base_kwargs, conn=conn_global)
        self.assertIn("pg_advisory_xact_lock(%s)", cursor_global.executed[0][0])
        self.assertEqual(cursor_global.executed[0][1], (GLOBAL_QUOTA_ADVISORY_LOCK_ID,))
        self.assertEqual(conn_global.rolled_back, 1)
        self.assertEqual(conn_global.committed, 0)

        conn_err = _FakeFileConnection(
            _FakeFileCursor(error=psycopg.OperationalError("raw db secret"))
        )
        with self.assertRaises(FileRepositoryError) as ctx:
            create_file_with_owner_access(**self.base_kwargs, conn=conn_err)
        self.assertNotIn("raw db secret", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(conn_err.rolled_back, 1)
        self.assertEqual(conn_err.committed, 0)

        audit_conn = _FakeFileConnection(_FakeFileCursor())
        with patch(
            "app.models.file_repository.log_event",
            side_effect=AuditRepositoryError("raw audit secret"),
        ):
            with self.assertRaises(FileRepositoryError) as audit_ctx:
                create_file_with_owner_access(**self.base_kwargs, conn=audit_conn)
        self.assertNotIn("raw audit secret", str(audit_ctx.exception))
        self.assertIsNone(audit_ctx.exception.__cause__)
        self.assertEqual(audit_conn.rolled_back, 1)
        self.assertEqual(audit_conn.committed, 0)


class FileUploadServiceTests(unittest.TestCase):
    """Verify full upload orchestration, encryption, quota, and cleanup."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.keys = generate_rsa_keypair()

    def _make_user(self, *, used: int = 0, quota: int = DEFAULT_STORAGE_QUOTA_BYTES, status: str = "active") -> UserRecord:
        return UserRecord(
            id=uuid4(),
            username="alice_01",
            email="alice@example.com",
            rsa_public_key=self.keys.public_key_pem.decode("ascii"),
            storage_used_bytes=used,
            storage_quota_bytes=quota,
            account_status=status,
            created_at=datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc),
        )

    def test_upload_encrypts_stores_opaque_blob_and_persists_metadata(self) -> None:
        user = self._make_user()
        storage = _InMemoryStorage()
        plaintext = b"Top secret quarterly report content."
        filename = "report (2026).txt"
        captured: dict = {}

        def _fake_repo(**kwargs) -> FileRecord:
            captured.update(kwargs)
            return FileRecord(
                id=kwargs["file_id"],
                owner_id=kwargs["owner_id"],
                mime_type=kwargs["mime_type"],
                original_size_bytes=kwargs["original_size_bytes"],
                encrypted_size_bytes=kwargs["encrypted_size_bytes"],
                object_key=kwargs["object_key"],
                file_hash=kwargs["file_hash"],
                created_at=datetime(2026, 12, 24, 12, 30, 0, tzinfo=timezone.utc),
            )

        with (
            patch("app.files.upload.get_user_by_id", return_value=user),
            patch("app.files.upload.create_file_with_owner_access", side_effect=_fake_repo),
        ):
            result = upload_encrypted_file(
                owner_id=user.id,
                filename=filename,
                plaintext=plaintext,
                storage=storage,
            )

        self.assertIsInstance(result, UploadResult)
        self.assertEqual(len(storage.objects), 1)
        stored_blob, content_type = storage.objects[result.file.object_key]
        self.assertEqual(content_type, OPAQUE_MIME_TYPE)
        self.assertNotIn(plaintext, stored_blob)
        self.assertNotIn(filename.encode("utf-8"), stored_blob)
        self.assertNotIn(filename, result.file.object_key)
        self.assertTrue(verify_file_blob_hash(stored_blob, result.file.file_hash))
        self.assertEqual(captured["mime_type"], OPAQUE_MIME_TYPE)
        self.assertNotIn(filename.encode("utf-8"), captured["encrypted_filename"])

        # Roundtrip proof with owner's RSA private key.
        dek = unwrap_dek(captured["wrapped_dek"], self.keys.private_key_pem)
        ciphertext, nonce = parse_encrypted_file_blob(stored_blob)
        self.assertEqual(decrypt_file_data(ciphertext, nonce, dek), plaintext)
        self.assertEqual(
            decrypt_filename(
                captured["encrypted_filename"],
                captured["encrypted_filename_nonce"],
                dek,
            ),
            filename,
        )

    def test_storage_failure_skips_database_insert(self) -> None:
        user = self._make_user()
        storage = _InMemoryStorage(fail_put=ObjectStorageError("backend down"))
        with (
            patch("app.files.upload.get_user_by_id", return_value=user),
            patch("app.files.upload.create_file_with_owner_access") as mock_db,
        ):
            with self.assertRaises(StorageUnavailableError):
                upload_encrypted_file(
                    owner_id=user.id,
                    filename="notes.txt",
                    plaintext=b"hello",
                    storage=storage,
                )
        mock_db.assert_not_called()
        self.assertEqual(len(storage.objects), 0)

    def test_database_failure_triggers_compensating_blob_deletion(self) -> None:
        user = self._make_user()
        storage = _InMemoryStorage()
        with (
            patch("app.files.upload.get_user_by_id", return_value=user),
            patch(
                "app.files.upload.create_file_with_owner_access",
                side_effect=FileRepositoryError("db write failed"),
            ),
        ):
            with self.assertRaises(FileUploadError) as ctx:
                upload_encrypted_file(
                    owner_id=user.id,
                    filename="notes.txt",
                    plaintext=b"hello",
                    storage=storage,
                )
        self.assertNotIn("db write failed", str(ctx.exception))
        self.assertEqual(len(storage.delete_calls), 1)
        self.assertEqual(len(storage.objects), 0)

        # Cleanup failure must NOT mask the original quota/DB error.
        storage_fail_del = _InMemoryStorage(fail_delete=ObjectStorageError("delete failed"))
        with (
            patch("app.files.upload.get_user_by_id", return_value=user),
            patch(
                "app.files.upload.create_file_with_owner_access",
                side_effect=QuotaExceededError("quota"),
            ),
        ):
            with self.assertRaises(FileQuotaExceededError):
                upload_encrypted_file(
                    owner_id=user.id,
                    filename="notes.txt",
                    plaintext=b"hello",
                    storage=storage_fail_del,
                )
        self.assertEqual(len(storage_fail_del.delete_calls), 1)

    def test_size_quota_filename_and_account_checks(self) -> None:
        storage = _InMemoryStorage()
        active_user = self._make_user()
        low_quota_user = self._make_user(used=DEFAULT_STORAGE_QUOTA_BYTES - 10)
        inactive_user = self._make_user(status="suspended")

        # Oversized file (> 5 MiB)
        with patch("app.files.upload.get_user_by_id", return_value=active_user):
            with self.assertRaises(FileSizeLimitError):
                upload_encrypted_file(
                    owner_id=active_user.id,
                    filename="big.bin",
                    plaintext=b"\x00" * (MAX_PLAINTEXT_BYTES + 1),
                    storage=storage,
                )

        # Invalid filename rejected before storage PUT
        with patch("app.files.upload.get_user_by_id", return_value=active_user):
            with self.assertRaises(FileValidationError):
                upload_encrypted_file(
                    owner_id=active_user.id,
                    filename="../evil.txt",
                    plaintext=b"abc",
                    storage=storage,
                )

        # Exceeds user quota (even including encryption overhead!)
        with patch("app.files.upload.get_user_by_id", return_value=low_quota_user):
            with self.assertRaises(FileQuotaExceededError):
                upload_encrypted_file(
                    owner_id=low_quota_user.id,
                    filename="small.txt",
                    plaintext=b"12345",  # 5B plaintext -> 34B blob > 10B remaining
                    storage=storage,
                )

        # Inactive user rejected
        with patch("app.files.upload.get_user_by_id", return_value=inactive_user):
            with self.assertRaises(FileValidationError):
                upload_encrypted_file(
                    owner_id=inactive_user.id,
                    filename="ok.txt",
                    plaintext=b"abc",
                    storage=storage,
                )

        self.assertEqual(len(storage.put_calls), 0)

    def test_empty_file_upload_succeeds(self) -> None:
        user = self._make_user()
        storage = _InMemoryStorage()
        with (
            patch("app.files.upload.get_user_by_id", return_value=user),
            patch(
                "app.files.upload.create_file_with_owner_access",
                side_effect=lambda **kw: FileRecord(
                    id=kw["file_id"],
                    owner_id=kw["owner_id"],
                    mime_type=kw["mime_type"],
                    original_size_bytes=kw["original_size_bytes"],
                    encrypted_size_bytes=kw["encrypted_size_bytes"],
                    object_key=kw["object_key"],
                    file_hash=kw["file_hash"],
                    created_at=datetime(2026, 12, 24, 12, 30, 0, tzinfo=timezone.utc),
                ),
            ),
        ):
            result = upload_encrypted_file(
                owner_id=user.id,
                filename="empty.txt",
                plaintext=b"",
                storage=storage,
            )
        self.assertEqual(result.file.original_size_bytes, 0)
        self.assertEqual(result.file.encrypted_size_bytes, 29)
        self.assertEqual(len(storage.objects), 1)


class FileUploadRouteTests(unittest.TestCase):
    """Verify POST /files/upload auth, CSRF, rate limits, and safe responses."""

    def setUp(self) -> None:
        self.app = create_app("testing")
        self.client = self.app.test_client()
        self.user_id = str(uuid4())

    def _login_session(self) -> str:
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.user_id
            sess["username"] = "alice_01"
            sess["email"] = "alice@example.com"
            sess["account_status"] = "active"
        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        return _extract_csrf_token(dash.get_data(as_text=True))

    def test_upload_requires_authentication(self) -> None:
        login_page = self.client.get("/login")
        csrf_token = _extract_csrf_token(login_page.get_data(as_text=True))
        resp = self.client.post(
            "/files/upload",
            data={"csrf_token": csrf_token, "file": (io.BytesIO(b"data"), "a.txt")},
            content_type="multipart/form-data",
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/login")

    def test_upload_requires_csrf_token(self) -> None:
        self._login_session()
        resp = self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"data"), "a.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid Request Token", resp.get_data(as_text=True))

    def test_authenticated_upload_succeeds_and_ignores_browser_mime(self) -> None:
        csrf_token = self._login_session()
        file_id = uuid4()
        fake_record = FileRecord(
            id=file_id,
            owner_id=uuid4(),
            mime_type=OPAQUE_MIME_TYPE,
            original_size_bytes=12,
            encrypted_size_bytes=41,
            object_key=f"blobs/u/{file_id}.bin",
            file_hash="b" * 64,
            created_at=datetime(2026, 12, 24, 12, 30, 0, tzinfo=timezone.utc),
        )
        with (
            patch(
                "app.files.routes.upload_encrypted_file",
                return_value=UploadResult(file=fake_record),
            ) as mock_upload,
            patch("app.files.routes.log_event") as mock_audit,
        ):
            resp = self.client.post(
                "/files/upload",
                data={
                    "csrf_token": csrf_token,
                    "file": (io.BytesIO(b"secret bytes"), "doc.html", "text/html"),
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(resp.status_code, 201)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        body = resp.get_data(as_text=True)
        self.assertIn(str(file_id), body)
        self.assertNotIn("secret bytes", body)
        self.assertNotIn("PRIVATE KEY", body)
        self.assertNotIn("text/html", mock_upload.call_args.kwargs)
        # Success audit runs atomically inside create_file_with_owner_access(), never duplicated in route.
        mock_audit.assert_not_called()

    def test_upload_error_responses_and_rate_limit(self) -> None:
        self.app.config["UPLOAD_RATE_LIMIT"] = "2 per minute"
        csrf_token = self._login_session()

        # Missing file -> 400
        self.assertEqual(
            self.client.post(
                "/files/upload",
                data={"csrf_token": csrf_token},
                content_type="multipart/form-data",
            ).status_code,
            400,
        )

        # Storage unconfigured -> 503
        with (
            patch(
                "app.files.routes.upload_encrypted_file",
                side_effect=StorageUnavailableError("Cloud object storage is not configured yet."),
            ),
            patch("app.files.routes.log_event") as mock_fail_audit,
        ):
            resp = self.client.post(
                "/files/upload",
                data={
                    "csrf_token": csrf_token,
                    "file": (io.BytesIO(b"hello"), "hello.txt"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(resp.status_code, 503)
        mock_fail_audit.assert_called_once_with(
            action="file.upload",
            result="failure",
            actor_user_id=self.user_id,
            file_id=None,
        )

        # 3rd request hits 2/min limit -> 429
        limited = self.client.post(
            "/files/upload",
            data={
                "csrf_token": csrf_token,
                "file": (io.BytesIO(b"hello"), "hello.txt"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(limited.status_code, 429)

    def test_exact_5_mib_file_accepted_with_multipart_overhead(self) -> None:
        csrf_token = self._login_session()
        file_id = uuid4()
        exact_5_mib = b"\x2a" * MAX_PLAINTEXT_BYTES
        fake_record = FileRecord(
            id=file_id,
            owner_id=uuid4(),
            mime_type=OPAQUE_MIME_TYPE,
            original_size_bytes=MAX_PLAINTEXT_BYTES,
            encrypted_size_bytes=MAX_PLAINTEXT_BYTES + 29,
            object_key=f"blobs/u/{file_id}.bin",
            file_hash="c" * 64,
            created_at=datetime(2026, 12, 24, 12, 30, 0, tzinfo=timezone.utc),
        )
        with patch(
            "app.files.routes.upload_encrypted_file",
            return_value=UploadResult(file=fake_record),
        ) as mock_upload:
            resp = self.client.post(
                "/files/upload",
                data={
                    "csrf_token": csrf_token,
                    "file": (io.BytesIO(exact_5_mib), "exact-5mib.bin"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(len(mock_upload.call_args.kwargs["plaintext"]), MAX_PLAINTEXT_BYTES)

    def test_upload_exceeding_5_mib_returns_413(self) -> None:
        csrf_token = self._login_session()
        with (
            patch("app.files.routes.upload_encrypted_file") as mock_upload,
            patch("app.files.routes.log_event") as mock_audit,
        ):
            resp = self.client.post(
                "/files/upload",
                data={
                    "csrf_token": csrf_token,
                    "file": (io.BytesIO(b"\x00" * (MAX_PLAINTEXT_BYTES + 1)), "huge.bin"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(resp.status_code, 413)
        self.assertIn("5 MiB", resp.get_data(as_text=True))
        mock_upload.assert_not_called()
        mock_audit.assert_called_once_with(
            action="file.upload",
            result="denied",
            actor_user_id=self.user_id,
            file_id=None,
        )

    def test_upload_quota_and_audit_failure_warning_are_safe(self) -> None:
        csrf_token = self._login_session()
        with (
            patch(
                "app.files.routes.upload_encrypted_file",
                side_effect=FileQuotaExceededError("Upload exceeds your available storage quota."),
            ),
            patch(
                "app.files.routes.log_event",
                side_effect=AuditRepositoryError("postgresql://secret-dsn"),
            ) as mock_audit,
            self.assertLogs("app.files.routes", level="WARNING") as log_ctx,
        ):
            resp = self.client.post(
                "/files/upload",
                data={
                    "csrf_token": csrf_token,
                    "file": (io.BytesIO(b"secret payload"), "sensitive-name.txt"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(resp.status_code, 400)
        mock_audit.assert_called_once_with(
            action="file.upload",
            result="denied",
            actor_user_id=self.user_id,
            file_id=None,
        )
        joined = "\n".join(log_ctx.output)
        self.assertIn("action=file.upload", joined)
        self.assertIn("result=denied", joined)
        self.assertIn("error=AuditRepositoryError", joined)
        self.assertNotIn("sensitive-name.txt", joined)
        self.assertNotIn("secret payload", joined)
        self.assertNotIn("secret-dsn", joined)

    def test_request_exceeding_max_content_length_returns_413(self) -> None:
        csrf_token = self._login_session()
        oversized_request_payload = b"\x00" * (self.app.config["MAX_CONTENT_LENGTH"] + 1)
        with patch("app.files.routes.upload_encrypted_file") as mock_upload:
            resp = self.client.post(
                "/files/upload",
                data={
                    "csrf_token": csrf_token,
                    "file": (io.BytesIO(oversized_request_payload), "way-too-big.bin"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(resp.status_code, 413)
        mock_upload.assert_not_called()


if __name__ == "__main__":
    unittest.main()
