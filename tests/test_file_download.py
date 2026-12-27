"""Offline unit and integration tests for VaultLayer encrypted file download.

Uses real VaultLayer cryptographic modules, mocked S3 object storage, fake
psycopg connections, and Flask's test client so no test data is ever read from
or written to production Neon or real cloud storage.
"""

from datetime import datetime, timezone
import hashlib
import io
import logging
import re
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg

from app import create_app
from app.auth.authentication import AuthenticatedUser, AuthenticationResult
from app.crypto.file_packaging import MAX_BLOB_BYTES
from app.crypto.key_wrapping import unwrap_dek, wrap_dek
from app.crypto.keys import generate_rsa_keypair
from app.crypto.passwords import hash_password
from app.crypto.private_key_protection import SCRYPT_SALT_BYTES, encrypt_private_key
from app.crypto.secure_file_workflow import prepare_secure_file
from app.files.download import (
    GENERIC_AUTH_ERROR_MESSAGE,
    GENERIC_INTEGRITY_ERROR_MESSAGE,
    GENERIC_NOT_FOUND_MESSAGE,
    DashboardFileItem,
    DownloadAuthenticationError,
    DownloadIntegrityError,
    DownloadObjectMissingError,
    DownloadResult,
    DownloadStorageUnavailableError,
    FileNotFoundOrDeniedError,
    download_encrypted_file,
    format_byte_size,
    get_dashboard_file_items,
)
from app.models.audit_repository import AuditRepositoryError
from app.models.authentication_repository import AuthenticationRecord
from app.models.file_repository import (
    OPAQUE_MIME_TYPE,
    AccessibleFileRecord,
    AuthorizedDownloadRecord,
    FileRepositoryError,
    get_authorized_download_record,
    list_accessible_files,
)
from app.storage.s3_storage import (
    ObjectNotFoundError,
    ObjectStorageConfigError,
    ObjectStorageError,
    ObjectTooLargeError,
    S3ObjectStorage,
    S3StorageConfig,
)


_CSRF_INPUT_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


def _extract_csrf_token(html: str) -> str:
    match = _CSRF_INPUT_RE.search(html)
    if not match:
        raise AssertionError("No CSRF token input found.")
    return match.group(1)


class _InMemoryDownloadStorage:
    """In-memory fake S3 backend implementing get_object / put_object / delete_object."""

    def __init__(self, *, fail_get: Exception | None = None) -> None:
        self.objects: dict[str, bytes] = {}
        self.get_calls: list[tuple[str, int]] = []
        self.fail_get = fail_get

    def put_object(self, object_key: str, data: bytes, *, content_type: str = OPAQUE_MIME_TYPE) -> None:
        self.objects[object_key] = data

    def get_object(self, object_key: str, *, max_bytes: int) -> bytes:
        self.get_calls.append((object_key, max_bytes))
        if self.fail_get is not None:
            raise self.fail_get
        if object_key not in self.objects:
            raise ObjectNotFoundError("Encrypted object was not found.")
        data = self.objects[object_key]
        if len(data) > max_bytes:
            raise ObjectTooLargeError("Encrypted object exceeds maximum allowed size.")
        return data

    def delete_object(self, object_key: str) -> None:
        self.objects.pop(object_key, None)


class _FakeQueryCursor:
    def __init__(self, *, row=None, rows=None, error: Exception | None = None) -> None:
        self._row = row
        self._rows = rows if rows is not None else []
        self._error = error
        self.executed: list[tuple[str, tuple | None]] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None) -> None:
        self.executed.append((sql, params))
        if self._error is not None:
            raise self._error

    def fetchone(self):
        return self._row

    def fetchall(self):
        return list(self._rows)


class _FakeQueryConnection:
    def __init__(self, cursor: _FakeQueryCursor) -> None:
        self._cursor = cursor
        self.closed = False

    def cursor(self) -> _FakeQueryCursor:
        return self._cursor

    def close(self) -> None:
        self.closed = True


class S3GetObjectTests(unittest.TestCase):
    """Verify bounded reads, missing-object detection, and error sanitization."""

    def _storage(self, client) -> S3ObjectStorage:
        cfg = S3StorageConfig(
            endpoint_url="https://s3.example.com",
            bucket_name="vaultlayer-private",
            region="auto",
            access_key_id="k",
            secret_access_key="s",
        )
        return S3ObjectStorage(cfg, client=client)

    def test_get_object_reads_bounded_bytes_and_closes_body(self) -> None:
        class _FakeBody:
            def __init__(self, payload: bytes) -> None:
                self._buf = io.BytesIO(payload)
                self.closed = False
                self.read_sizes: list[int] = []

            def read(self, amt: int = -1) -> bytes:
                self.read_sizes.append(amt)
                return self._buf.read(amt)

            def close(self) -> None:
                self.closed = True

        class _FakeClient:
            def __init__(self, body) -> None:
                self.body = body

            def get_object(self, **kwargs):
                return {"ContentLength": 5, "Body": self.body}

        body = _FakeBody(b"hello")
        storage = self._storage(_FakeClient(body))
        data = storage.get_object("blobs/u/f.bin", max_bytes=10)
        self.assertEqual(data, b"hello")
        self.assertEqual(body.read_sizes, [11])
        self.assertTrue(body.closed)

    def test_get_object_enforces_size_limit_before_and_during_read(self) -> None:
        class _NeverReadBody:
            def __init__(self) -> None:
                self.closed = False

            def read(self, _amt: int = -1) -> bytes:
                raise AssertionError("Body must not be read when ContentLength exceeds limit.")

            def close(self) -> None:
                self.closed = True

        class _OversizedHeaderClient:
            def __init__(self, body) -> None:
                self.body = body

            def get_object(self, **kwargs):
                return {"ContentLength": 100, "Body": self.body}

        body = _NeverReadBody()
        storage = self._storage(_OversizedHeaderClient(body))
        with self.assertRaises(ObjectTooLargeError):
            storage.get_object("blobs/u/f.bin", max_bytes=50)
        self.assertTrue(body.closed)

        class _LyingLengthClient:
            def get_object(self, **kwargs):
                return {"ContentLength": 5, "Body": io.BytesIO(b"x" * 20)}

        storage_lying = self._storage(_LyingLengthClient())
        with self.assertRaises(ObjectTooLargeError):
            storage_lying.get_object("blobs/u/f.bin", max_bytes=10)

    def test_get_object_handles_missing_invalid_and_failed_responses(self) -> None:
        class _ClientError(Exception):
            def __init__(self, code: str) -> None:
                super().__init__(f"secret bucket error {code}")
                self.response = {"Error": {"Code": code}}

        class _FailClient:
            def __init__(self, exc) -> None:
                self.exc = exc

            def get_object(self, **kwargs):
                raise self.exc

        for code in ("NoSuchKey", "404", "NotFound"):
            with self.subTest(code=code):
                storage = self._storage(_FailClient(_ClientError(code)))
                with self.assertRaises(ObjectNotFoundError) as ctx:
                    storage.get_object("blobs/u/f.bin", max_bytes=100)
                self.assertNotIn("secret bucket", str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)

        storage_err = self._storage(_FailClient(RuntimeError("internal s3 credential leak")))
        with self.assertRaises(ObjectStorageError) as ctx:
            storage_err.get_object("blobs/u/f.bin", max_bytes=100)
        self.assertNotIn("credential leak", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

        with self.assertRaises(ObjectStorageError):
            storage_err.get_object("../escape.bin", max_bytes=100)
        with self.assertRaises(ObjectStorageError):
            storage_err.get_object("blobs/u/f.bin", max_bytes=0)
        with self.assertRaises(ObjectStorageError):
            storage_err.get_object("blobs/u/f.bin", max_bytes=True)  # type: ignore[arg-type]


class FileDownloadRepositoryTests(unittest.TestCase):
    """Verify parameterized SQL, access policy joins, and safe redaction."""

    def test_list_accessible_files_enforces_active_grants_and_policies(self) -> None:
        owner_id = uuid4()
        other_owner_id = uuid4()
        f1 = uuid4()
        f2 = uuid4()
        ts = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        cursor = _FakeQueryCursor(
            rows=[
                (f1, owner_id, 120, 149, ts, "owner"),
                (f2, other_owner_id, 500, 529, ts, "download"),
            ]
        )
        conn = _FakeQueryConnection(cursor)
        results = list_accessible_files(owner_id, conn=conn)

        self.assertEqual(len(results), 2)
        self.assertIsInstance(results[0], AccessibleFileRecord)
        self.assertTrue(results[0].is_owner)
        self.assertFalse(results[1].is_owner)
        self.assertFalse(conn.closed)

        sql, params = cursor.executed[0]
        self.assertEqual(params, (owner_id, owner_id))
        self.assertNotIn("*", sql)
        self.assertIn("file_access", sql)
        self.assertIn("access_policies", sql)
        self.assertIn("revoked_at IS NULL", sql)
        self.assertIn("('owner', 'download')", sql)

    def test_get_authorized_download_record_redacts_secrets_and_sanitizes_errors(self) -> None:
        fid = uuid4()
        uid = uuid4()
        ts = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        cursor = _FakeQueryCursor(
            row=(
                fid,
                uid,
                b"enc-filename-bytes",
                b"n" * 12,
                OPAQUE_MIME_TYPE,
                10,
                39,
                "blobs/secret-owner/secret-file.bin",
                "a" * 64,
                ts,
                b"w" * 256,
                1,
                "owner",
            )
        )
        conn = _FakeQueryConnection(cursor)
        record = get_authorized_download_record(fid, uid, conn=conn)
        self.assertIsInstance(record, AuthorizedDownloadRecord)
        rendered = repr(record)
        self.assertNotIn("secret-owner", rendered)
        self.assertNotIn("enc-filename-bytes", rendered)
        self.assertIn("<REDACTED>", rendered)

        sql, params = cursor.executed[0]
        self.assertEqual(params, (uid, uid, fid))
        self.assertNotIn("*", sql)

        missing_conn = _FakeQueryConnection(_FakeQueryCursor(row=None))
        self.assertIsNone(get_authorized_download_record(fid, uid, conn=missing_conn))

        err_conn = _FakeQueryConnection(
            _FakeQueryCursor(error=psycopg.OperationalError("raw db secret"))
        )
        with self.assertRaises(FileRepositoryError) as ctx:
            get_authorized_download_record(fid, uid, conn=err_conn)
        self.assertNotIn("raw db secret", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)


class FileDownloadServiceTests(unittest.TestCase):
    """Verify full authorization, password confirmation, integrity, and decryption."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.owner_password = "Owner-Strong-Password!2026"
        cls.owner_keys = generate_rsa_keypair()
        cls.owner_id = uuid4()
        cls.owner_email = "owner@example.com"
        cls.owner_auth = AuthenticationRecord(
            id=cls.owner_id,
            username="owner_01",
            email=cls.owner_email,
            password_hash=hash_password(cls.owner_password),
            rsa_public_key=cls.owner_keys.public_key_pem.decode("ascii"),
            encrypted_private_key=encrypt_private_key(
                cls.owner_keys.private_key_pem, cls.owner_password
            ),
            private_key_salt=b"\x11" * SCRYPT_SALT_BYTES,
            account_status="active",
        )

        cls.recipient_password = "Recipient-Strong-Password!2026"
        cls.recipient_keys = generate_rsa_keypair()
        cls.recipient_id = uuid4()
        cls.recipient_email = "recipient@example.com"
        cls.recipient_auth = AuthenticationRecord(
            id=cls.recipient_id,
            username="recipient_01",
            email=cls.recipient_email,
            password_hash=hash_password(cls.recipient_password),
            rsa_public_key=cls.recipient_keys.public_key_pem.decode("ascii"),
            encrypted_private_key=encrypt_private_key(
                cls.recipient_keys.private_key_pem, cls.recipient_password
            ),
            private_key_salt=b"\x22" * SCRYPT_SALT_BYTES,
            account_status="active",
        )

    def _prepare_fixture(
        self,
        *,
        plaintext: bytes = b"Confidential VaultLayer file payload.",
        filename: str = "résumé (2026).txt",
        permission: str = "owner",
        recipient_wrap: bool = False,
    ) -> tuple[AuthorizedDownloadRecord, _InMemoryDownloadStorage]:
        artifact = prepare_secure_file(
            plaintext, filename, self.owner_keys.public_key_pem
        )
        file_id = uuid4()
        object_key = f"blobs/{self.owner_id}/{file_id}.bin"
        storage = _InMemoryDownloadStorage()
        storage.put_object(object_key, artifact.blob)

        wrapped_dek = artifact.wrapped_dek
        if recipient_wrap:
            dek = unwrap_dek(artifact.wrapped_dek, self.owner_keys.private_key_pem)
            wrapped_dek = wrap_dek(dek, self.recipient_keys.public_key_pem)

        record = AuthorizedDownloadRecord(
            id=file_id,
            owner_id=self.owner_id,
            encrypted_filename=artifact.encrypted_filename,
            encrypted_filename_nonce=artifact.encrypted_filename_nonce,
            mime_type=OPAQUE_MIME_TYPE,
            original_size_bytes=artifact.original_size_bytes,
            encrypted_size_bytes=artifact.encrypted_size_bytes,
            object_key=object_key,
            file_hash=artifact.file_hash,
            created_at=datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc),
            wrapped_dek=wrapped_dek,
            key_version=1,
            permission=permission,
        )
        return record, storage

    def test_authorized_owner_download_succeeds_and_redacts_repr(self) -> None:
        plaintext = b"Owner secret document contents."
        filename = "quarterly-report (2026).pdf"
        record, storage = self._prepare_fixture(plaintext=plaintext, filename=filename)

        with (
            patch(
                "app.files.download.get_authorized_download_record",
                return_value=record,
            ),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
        ):
            result = download_encrypted_file(
                file_id=record.id,
                user_id=self.owner_id,
                email=self.owner_email,
                password=self.owner_password,
                storage=storage,
            )

        self.assertIsInstance(result, DownloadResult)
        self.assertEqual(result.plaintext, plaintext)
        self.assertEqual(result.filename, filename)
        self.assertEqual(result.size_bytes, len(plaintext))
        self.assertEqual(storage.get_calls, [(record.object_key, MAX_BLOB_BYTES)])

        rendered = repr(result)
        self.assertIn("<REDACTED>", rendered)
        self.assertNotIn(filename, rendered)
        self.assertNotIn("Owner secret", rendered)

    def test_authorized_recipient_download_succeeds(self) -> None:
        plaintext = b"Shared encrypted payload for recipient."
        filename = "shared-notes.txt"
        record, storage = self._prepare_fixture(
            plaintext=plaintext,
            filename=filename,
            permission="download",
            recipient_wrap=True,
        )

        with (
            patch(
                "app.files.download.get_authorized_download_record",
                return_value=record,
            ),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.recipient_auth,
            ),
        ):
            result = download_encrypted_file(
                file_id=record.id,
                user_id=self.recipient_id,
                email=self.recipient_email,
                password=self.recipient_password,
                storage=storage,
            )

        self.assertEqual(result.plaintext, plaintext)
        self.assertEqual(result.filename, filename)

    def test_unauthorized_nonexistent_and_invalid_id_fail_identically(self) -> None:
        storage = _InMemoryDownloadStorage()
        with (
            patch(
                "app.files.download.get_authorized_download_record",
                return_value=None,
            ),
            patch(
                "app.files.download.authenticate_user"
            ) as mock_auth,
        ):
            with self.assertRaises(FileNotFoundOrDeniedError) as missing_ctx:
                download_encrypted_file(
                    file_id=uuid4(),
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password=self.owner_password,
                    storage=storage,
                )
            with self.assertRaises(FileNotFoundOrDeniedError) as invalid_ctx:
                download_encrypted_file(
                    file_id="not-a-uuid",
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password=self.owner_password,
                    storage=storage,
                )

        self.assertEqual(str(missing_ctx.exception), GENERIC_NOT_FOUND_MESSAGE)
        self.assertEqual(str(invalid_ctx.exception), GENERIC_NOT_FOUND_MESSAGE)
        mock_auth.assert_not_called()
        self.assertEqual(storage.get_calls, [])

    def test_incorrect_password_and_identity_mismatch_rejected(self) -> None:
        record, storage = self._prepare_fixture()
        with (
            patch(
                "app.files.download.get_authorized_download_record",
                return_value=record,
            ),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
        ):
            with self.assertRaises(DownloadAuthenticationError) as ctx:
                download_encrypted_file(
                    file_id=record.id,
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password="Wrong-Password!999",
                    storage=storage,
                )
        self.assertEqual(str(ctx.exception), GENERIC_AUTH_ERROR_MESSAGE)
        self.assertEqual(storage.get_calls, [])

        # Defense in depth: session user_id != authenticated user.id
        with (
            patch(
                "app.files.download.get_authorized_download_record",
                return_value=record,
            ),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.recipient_auth,
            ),
        ):
            with self.assertRaises(DownloadAuthenticationError):
                download_encrypted_file(
                    file_id=record.id,
                    user_id=self.owner_id,
                    email=self.recipient_email,
                    password=self.recipient_password,
                    storage=storage,
                )
        self.assertEqual(storage.get_calls, [])

    def test_missing_object_and_storage_errors(self) -> None:
        record, _ = self._prepare_fixture()
        empty_storage = _InMemoryDownloadStorage()
        failing_storage = _InMemoryDownloadStorage(
            fail_get=ObjectStorageError("s3 endpoint secret")
        )

        with (
            patch(
                "app.files.download.get_authorized_download_record",
                return_value=record,
            ),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
        ):
            with self.assertRaises(DownloadObjectMissingError):
                download_encrypted_file(
                    file_id=record.id,
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password=self.owner_password,
                    storage=empty_storage,
                )

            with self.assertRaises(DownloadStorageUnavailableError) as ctx:
                download_encrypted_file(
                    file_id=record.id,
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password=self.owner_password,
                    storage=failing_storage,
                )
            self.assertNotIn("endpoint secret", str(ctx.exception))

            with patch(
                "app.files.download.get_object_storage",
                side_effect=ObjectStorageConfigError("missing"),
            ):
                with self.assertRaises(DownloadStorageUnavailableError):
                    download_encrypted_file(
                        file_id=record.id,
                        user_id=self.owner_id,
                        email=self.owner_email,
                        password=self.owner_password,
                    )

    def test_hash_mismatch_invalid_dek_gcm_failure_and_filename_failure(self) -> None:
        record, storage = self._prepare_fixture()
        original_blob = storage.objects[record.object_key]

        # 1. SHA-256 hash mismatch (single bit flipped in blob)
        tampered_blob = bytearray(original_blob)
        tampered_blob[-1] ^= 0x01
        storage.objects[record.object_key] = bytes(tampered_blob)

        with (
            patch("app.files.download.get_authorized_download_record", return_value=record),
            patch("app.auth.authentication.get_authentication_record_by_email", return_value=self.owner_auth),
            patch("app.files.download.unwrap_dek") as mock_unwrap,
        ):
            with self.assertRaises(DownloadIntegrityError) as ctx:
                download_encrypted_file(
                    file_id=record.id,
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password=self.owner_password,
                    storage=storage,
                )
        self.assertEqual(str(ctx.exception), GENERIC_INTEGRITY_ERROR_MESSAGE)
        mock_unwrap.assert_not_called()

        # 2. AES-GCM auth failure even when DB hash matches the modified blob
        rehashed_record = AuthorizedDownloadRecord(
            **{
                **record.__dict__,
                "file_hash": hashlib.sha256(bytes(tampered_blob)).hexdigest(),
            }
        )
        with (
            patch("app.files.download.get_authorized_download_record", return_value=rehashed_record),
            patch("app.auth.authentication.get_authentication_record_by_email", return_value=self.owner_auth),
        ):
            with self.assertRaises(DownloadIntegrityError):
                download_encrypted_file(
                    file_id=rehashed_record.id,
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password=self.owner_password,
                    storage=storage,
                )

        # 3. Invalid wrapped DEK
        storage.objects[record.object_key] = original_blob
        bad_dek_record = AuthorizedDownloadRecord(
            **{**record.__dict__, "wrapped_dek": b"\x99" * 256}
        )
        with (
            patch("app.files.download.get_authorized_download_record", return_value=bad_dek_record),
            patch("app.auth.authentication.get_authentication_record_by_email", return_value=self.owner_auth),
        ):
            with self.assertRaises(DownloadIntegrityError):
                download_encrypted_file(
                    file_id=bad_dek_record.id,
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password=self.owner_password,
                    storage=storage,
                )

        # 4. Filename decryption failure
        bad_name = bytearray(record.encrypted_filename)
        bad_name[-1] ^= 0xFF
        bad_name_record = AuthorizedDownloadRecord(
            **{**record.__dict__, "encrypted_filename": bytes(bad_name)}
        )
        with (
            patch("app.files.download.get_authorized_download_record", return_value=bad_name_record),
            patch("app.auth.authentication.get_authentication_record_by_email", return_value=self.owner_auth),
        ):
            with self.assertRaises(DownloadIntegrityError):
                download_encrypted_file(
                    file_id=bad_name_record.id,
                    user_id=self.owner_id,
                    email=self.owner_email,
                    password=self.owner_password,
                    storage=storage,
                )

    def test_format_byte_size_and_dashboard_items(self) -> None:
        self.assertEqual(format_byte_size(0), "0 B")
        self.assertEqual(format_byte_size(512), "512 B")
        self.assertEqual(format_byte_size(2048), "2.0 KiB")
        self.assertEqual(format_byte_size(2 * 1024 * 1024), "2.00 MiB")

        fid = uuid4()
        rec = AccessibleFileRecord(
            id=fid,
            owner_id=self.owner_id,
            original_size_bytes=1024,
            encrypted_size_bytes=1053,
            created_at=datetime(2026, 12, 24, 15, 45, 0, tzinfo=timezone.utc),
            permission="owner",
            is_owner=True,
        )
        with patch("app.files.download.list_accessible_files", return_value=[rec]):
            items = get_dashboard_file_items(self.owner_id)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].id, str(fid))
        self.assertEqual(items[0].uploaded_at_display, "2026-12-24 15:45 UTC")


class FileDownloadRouteTests(unittest.TestCase):
    """Verify POST /files/<id>/download headers, auth, CSRF, rate limit, and dashboard."""

    def setUp(self) -> None:
        self.app = create_app("testing")
        self.client = self.app.test_client()
        self.user_id = str(uuid4())
        self.file_id = uuid4()
        self.dashboard_item = DashboardFileItem(
            id=str(self.file_id),
            short_id=str(self.file_id)[:8],
            original_size_display="1.5 KiB",
            encrypted_size_display="1.5 KiB",
            uploaded_at_display="2026-12-24 14:00 UTC",
            permission="owner",
            is_owner=True,
        )

    def _login_session(self) -> str:
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.user_id
            sess["username"] = "alice_01"
            sess["email"] = "alice@example.com"
            sess["account_status"] = "active"
        with patch(
            "app.auth.routes.get_dashboard_file_items",
            return_value=[self.dashboard_item],
        ):
            dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        return _extract_csrf_token(dash.get_data(as_text=True))

    def test_download_requires_auth_post_and_csrf(self) -> None:
        login_page = self.client.get("/login")
        csrf_token = _extract_csrf_token(login_page.get_data(as_text=True))

        # Unauthenticated POST -> 302 to /login
        unauth = self.client.post(
            f"/files/{self.file_id}/download",
            data={"csrf_token": csrf_token, "password": "secret"},
            follow_redirects=False,
        )
        self.assertEqual(unauth.status_code, 302)
        self.assertEqual(unauth.headers["Location"], "/login")

        # GET rejected (POST-only so password is never in URL)
        self._login_session()
        self.assertEqual(
            self.client.get(f"/files/{self.file_id}/download").status_code,
            405,
        )

        # Missing CSRF -> 400
        no_csrf = self.client.post(
            f"/files/{self.file_id}/download",
            data={"password": "secret"},
        )
        self.assertEqual(no_csrf.status_code, 400)

    def test_successful_download_returns_safe_attachment_without_leaking_secrets(self) -> None:
        csrf_token = self._login_session()
        plaintext = b"Decrypted sensitive report bytes."
        filename = "report (2026).txt"
        password = "Alice-Download-Password!2026"

        with (
            patch(
                "app.files.routes.download_encrypted_file",
                return_value=DownloadResult(
                    file_id=self.file_id,
                    filename=filename,
                    plaintext=plaintext,
                    size_bytes=len(plaintext),
                ),
            ) as mock_dl,
            patch(
                "app.files.routes.get_dashboard_file_items",
                return_value=[self.dashboard_item],
            ),
            patch("app.files.routes.log_event") as mock_audit,
            self.assertNoLogs(level=logging.DEBUG),
        ):
            resp = self.client.post(
                f"/files/{self.file_id}/download",
                data={
                    "csrf_token": csrf_token,
                    "password": password,
                    # Attempted parameter tampering must be ignored.
                    "object_key": "blobs/victim/file.bin",
                    "owner_id": str(uuid4()),
                    "filename": "evil.exe",
                },
            )

        self.assertEqual(resp.status_code, 200)
        mock_audit.assert_called_once_with(
            action="file.download",
            result="success",
            actor_user_id=self.user_id,
            file_id=self.file_id,
        )
        self.assertEqual(resp.data, plaintext)
        self.assertEqual(resp.mimetype, OPAQUE_MIME_TYPE)
        self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))
        self.assertIn("report", resp.headers.get("Content-Disposition", ""))
        self.assertNotIn("evil.exe", resp.headers.get("Content-Disposition", ""))
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        self.assertEqual(resp.headers.get("Pragma"), "no-cache")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(
            resp.headers.get("Content-Security-Policy"),
            "default-src 'none'; sandbox",
        )
        self.assertEqual(resp.headers.get("X-Download-Options"), "noopen")

        # Verify route passed trusted session user_id/email and ignored form spoofing.
        kwargs = mock_dl.call_args.kwargs
        self.assertEqual(kwargs["user_id"], self.user_id)
        self.assertEqual(kwargs["email"], "alice@example.com")
        self.assertEqual(kwargs["password"], password)
        self.assertNotIn("object_key", kwargs)
        self.assertNotIn("owner_id", kwargs)
        self.assertNotIn("filename", kwargs)

        # Session must never contain password or private key material.
        with self.client.session_transaction() as sess:
            sess_str = str(dict(sess))
            self.assertNotIn(password, sess_str)
            self.assertNotIn("PRIVATE KEY", sess_str)
            self.assertNotIn("private_key", sess_str)

    def test_error_responses_rate_limit_and_dashboard_listing(self) -> None:
        self.app.config["DOWNLOAD_RATE_LIMIT"] = "4 per minute"
        csrf_token = self._login_session()

        with patch(
            "app.auth.routes.get_dashboard_file_items",
            return_value=[self.dashboard_item],
        ):
            dash_html = self.client.get("/dashboard").get_data(as_text=True)
        self.assertIn("Your Accessible Files", dash_html)
        self.assertIn(self.dashboard_item.short_id, dash_html)
        self.assertIn("Encrypted filename", dash_html)
        self.assertIn("2026-12-24 14:00 UTC", dash_html)
        self.assertIn(f"/files/{self.file_id}/download", dash_html)
        self.assertNotIn("PRIVATE KEY", dash_html)

        with patch(
            "app.files.routes.get_dashboard_file_items",
            return_value=[self.dashboard_item],
        ):
            # Missing password -> 400
            self.assertEqual(
                self.client.post(
                    f"/files/{self.file_id}/download",
                    data={"csrf_token": csrf_token, "password": ""},
                ).status_code,
                400,
            )

            # Not found / unauthorized -> 404 (file_id MUST be None in audit log)
            with (
                patch(
                    "app.files.routes.download_encrypted_file",
                    side_effect=FileNotFoundOrDeniedError(GENERIC_NOT_FOUND_MESSAGE),
                ),
                patch("app.files.routes.log_event") as mock_denied_audit,
            ):
                nf = self.client.post(
                    f"/files/{self.file_id}/download",
                    data={"csrf_token": csrf_token, "password": "pw"},
                )
            self.assertEqual(nf.status_code, 404)
            self.assertIn(GENERIC_NOT_FOUND_MESSAGE, nf.get_data(as_text=True))
            mock_denied_audit.assert_called_once_with(
                action="file.download",
                result="denied",
                actor_user_id=self.user_id,
                file_id=None,
            )

            # Wrong password -> 401
            with (
                patch(
                    "app.files.routes.download_encrypted_file",
                    side_effect=DownloadAuthenticationError(GENERIC_AUTH_ERROR_MESSAGE),
                ),
                patch("app.files.routes.log_event") as mock_auth_audit,
            ):
                auth_fail = self.client.post(
                    f"/files/{self.file_id}/download",
                    data={"csrf_token": csrf_token, "password": "wrong-password-secret"},
                )
            self.assertEqual(auth_fail.status_code, 401)
            self.assertNotIn("wrong-password-secret", auth_fail.get_data(as_text=True))
            mock_auth_audit.assert_called_once_with(
                action="file.download",
                result="failure",
                actor_user_id=self.user_id,
                file_id=str(self.file_id),
            )

            # Integrity failure -> 502
            with (
                patch(
                    "app.files.routes.download_encrypted_file",
                    side_effect=DownloadIntegrityError(GENERIC_INTEGRITY_ERROR_MESSAGE),
                ),
                patch(
                    "app.files.routes.log_event",
                    side_effect=AuditRepositoryError("raw db secret"),
                ) as mock_int_audit,
                self.assertLogs("app.files.routes", level="WARNING") as int_log,
            ):
                bad = self.client.post(
                    f"/files/{self.file_id}/download",
                    data={"csrf_token": csrf_token, "password": "pw"},
                )
            self.assertEqual(bad.status_code, 502)
            mock_int_audit.assert_called_once_with(
                action="file.download",
                result="failure",
                actor_user_id=self.user_id,
                file_id=str(self.file_id),
            )
            joined = "\n".join(int_log.output)
            self.assertIn("action=file.download", joined)
            self.assertIn("result=failure", joined)
            self.assertIn("error=AuditRepositoryError", joined)
            self.assertNotIn("raw db secret", joined)

            # 5th request hits 4/min download rate limit -> 429
            limited = self.client.post(
                f"/files/{self.file_id}/download",
                data={"csrf_token": csrf_token, "password": "pw"},
            )
            self.assertEqual(limited.status_code, 429)


if __name__ == "__main__":
    unittest.main()
