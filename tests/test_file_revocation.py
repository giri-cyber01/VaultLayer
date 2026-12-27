"""Offline tests for VaultLayer sharing revocation and staged DEK rotation.

Uses real in-memory VaultLayer cryptography (scrypt, AES-256-GCM, RSA-2048
OAEP-SHA256), an in-memory S3 fake, fake psycopg connections, and Flask's test
client. Zero network calls or live Neon writes occur.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import logging
import re
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from app import create_app
from app.crypto.file_encryption import FileEncryptionError, decrypt_file_data
from app.crypto.file_packaging import parse_encrypted_file_blob, verify_file_blob_hash
from app.crypto.filename_encryption import decrypt_filename
from app.crypto.key_wrapping import unwrap_dek, wrap_dek
from app.crypto.keys import generate_rsa_keypair
from app.crypto.passwords import hash_password
from app.crypto.private_key_protection import SCRYPT_SALT_BYTES, encrypt_private_key
from app.crypto.secure_file_workflow import prepare_secure_file
from app.files.download import DashboardFileItem, FileNotFoundOrDeniedError, download_encrypted_file
from app.files.sharing import (
    GENERIC_REVOKE_AUTH_MESSAGE,
    GENERIC_REVOKE_CONFLICT_MESSAGE,
    GENERIC_REVOKE_NOT_FOUND_MESSAGE,
    RevocationAuthenticationError,
    RevocationConflictError,
    RevocationError,
    RevocationNotFoundOrDeniedError,
    RevocationResult,
    RevocationStorageUnavailableError,
    RevocationValidationError,
    revoke_file_share,
)
from app.models.audit_repository import ALLOWED_AUDIT_ACTIONS, AuditRepositoryError
from app.models.authentication_repository import AuthenticationRecord
from app.models.file_repository import (
    OPAQUE_MIME_TYPE,
    ActiveGrantRecipient,
    AuthorizedDownloadRecord,
    ConcurrentFileModificationError,
    FileRepositoryError,
    GrantAlreadyRevokedError,
    GrantNotFoundError,
    OwnerRevocationContext,
    RevocationCommitRecord,
    rotate_file_key_and_revoke_recipient,
)
from app.models.user_repository import DEFAULT_STORAGE_QUOTA_BYTES, UserRecord
from app.storage.s3_storage import ObjectNotFoundError, ObjectStorageError, ObjectTooLargeError


_CSRF_INPUT_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


def _extract_csrf(html: str) -> str:
    match = _CSRF_INPUT_RE.search(html)
    if not match:
        raise AssertionError("No CSRF token input found.")
    return match.group(1)


class _InMemoryS3:
    def __init__(
        self,
        *,
        fail_get: Exception | None = None,
        fail_put: Exception | None = None,
        fail_delete_keys: set[str] | None = None,
    ) -> None:
        self.objects: dict[str, bytes] = {}
        self.put_calls: list[str] = []
        self.delete_calls: list[str] = []
        self.fail_get = fail_get
        self.fail_put = fail_put
        self.fail_delete_keys = fail_delete_keys or set()

    def put_object(self, object_key: str, data: bytes, *, content_type: str = OPAQUE_MIME_TYPE) -> None:
        self.put_calls.append(object_key)
        if self.fail_put is not None:
            raise self.fail_put
        self.objects[object_key] = data

    def get_object(self, object_key: str, *, max_bytes: int) -> bytes:
        if self.fail_get is not None:
            raise self.fail_get
        if object_key not in self.objects:
            raise ObjectNotFoundError("Encrypted object was not found.")
        data = self.objects[object_key]
        if len(data) > max_bytes:
            raise ObjectTooLargeError("Encrypted object exceeds maximum allowed size.")
        return data

    def delete_object(self, object_key: str) -> None:
        self.delete_calls.append(object_key)
        if object_key in self.fail_delete_keys:
            raise ObjectStorageError("Simulated delete failure")
        self.objects.pop(object_key, None)


class _FakeRotationCursor:
    def __init__(
        self,
        *,
        locked_file=None,
        locked_grants=None,
        locked_policies=None,
        status_row=None,
        update_ok: bool = True,
    ) -> None:
        self.locked_file = locked_file
        self.locked_grants = locked_grants if locked_grants is not None else []
        self.locked_policies = locked_policies if locked_policies is not None else []
        self.status_row = status_row
        self.update_ok = update_ok
        self.executed: list[tuple[str, tuple | None]] = []
        self._last_one = None
        self._last_all: list[tuple] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql: str, params=None) -> None:
        self.executed.append((sql, params))
        norm = " ".join(sql.split())
        if "FROM files AS f WHERE f.id = %s" in norm and "FOR UPDATE" in norm:
            self._last_one = self.locked_file
        elif "FROM file_access AS fa WHERE fa.file_id = %s" in norm and "FOR UPDATE" in norm:
            self._last_all = list(self.locked_grants)
        elif "FROM access_policies AS ap WHERE ap.file_id = %s" in norm and "FOR UPDATE" in norm:
            self._last_all = list(self.locked_policies)
        elif "SELECT fa.status" in norm:
            self._last_one = self.status_row
        elif norm.startswith("UPDATE "):
            self._last_one = (uuid4(),) if self.update_ok else None
        else:
            self._last_one = (uuid4(),)

    def fetchone(self):
        return self._last_one

    def fetchall(self):
        return list(self._last_all)


class _FakeRotationConn:
    def __init__(self, cursor: _FakeRotationCursor) -> None:
        self._cursor = cursor
        self.committed = 0
        self.rolled_back = 0
        self.closed = False

    def cursor(self) -> _FakeRotationCursor:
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


class RevocationRepositoryTests(unittest.TestCase):
    """Verify row locks, drift detection, revocation SQL, and atomic audit."""

    def setUp(self) -> None:
        self.file_id = uuid4()
        self.owner_id = uuid4()
        self.revoked_id = uuid4()
        self.kept_id = uuid4()
        self.old_key = f"blobs/{self.owner_id}/{self.file_id}.bin"
        self.new_key = f"blobs/{self.owner_id}/{self.file_id}.v2.abc.bin"
        self.old_hash = "a" * 64
        self.new_hash = "b" * 64
        self.base_kwargs = dict(
            file_id=self.file_id,
            owner_id=self.owner_id,
            revoked_user_id=self.revoked_id,
            expected_old_object_key=self.old_key,
            expected_old_file_hash=self.old_hash,
            expected_old_key_version=1,
            new_object_key=self.new_key,
            new_file_hash=self.new_hash,
            new_encrypted_filename=b"\x01" * 24,
            new_encrypted_filename_nonce=b"\x02" * 12,
            rewrapped_deks_by_user_id={
                self.owner_id: b"\x11" * 256,
                self.kept_id: b"\x22" * 256,
            },
        )

    def _valid_cursor(self) -> _FakeRotationCursor:
        return _FakeRotationCursor(
            locked_file=(self.file_id, self.owner_id, self.old_key, self.old_hash, 100),
            locked_grants=[
                (uuid4(), self.owner_id, 1),
                (uuid4(), self.revoked_id, 1),
                (uuid4(), self.kept_id, 1),
            ],
            locked_policies=[
                (uuid4(), self.owner_id, "owner"),
                (uuid4(), self.revoked_id, "download"),
                (uuid4(), self.kept_id, "download"),
            ],
        )

    def test_share_revoke_action_is_allowlisted(self) -> None:
        self.assertIn("share.revoke", ALLOWED_AUDIT_ACTIONS)

    def test_rotate_and_revoke_locks_rows_updates_deks_and_audits_atomically(self) -> None:
        cursor = self._valid_cursor()
        conn = _FakeRotationConn(cursor)
        with patch("app.models.file_repository.log_event") as mock_audit:
            rec = rotate_file_key_and_revoke_recipient(**self.base_kwargs, conn=conn)

        self.assertIsInstance(rec, RevocationCommitRecord)
        self.assertEqual(rec.new_key_version, 2)
        self.assertEqual(rec.rotated_recipient_count, 2)
        self.assertEqual(rec.old_object_key, self.old_key)
        self.assertEqual(rec.new_object_key, self.new_key)
        self.assertIn("<REDACTED>", repr(rec))
        self.assertNotIn(self.old_key, repr(rec))
        self.assertNotIn(self.new_key, repr(rec))

        self.assertEqual(conn.committed, 1)
        self.assertEqual(conn.rolled_back, 0)
        self.assertFalse(conn.closed)

        mock_audit.assert_called_once_with(
            action="share.revoke",
            result="success",
            actor_user_id=self.owner_id,
            file_id=self.file_id,
            conn=conn,
        )
        sql_blob = "\n".join(sql for sql, _ in cursor.executed)
        self.assertEqual(sql_blob.count("FOR UPDATE"), 3)
        self.assertIn("GREATEST(NOW(), granted_at)", sql_blob)
        self.assertIn("permission <> 'owner'", sql_blob)

    def test_concurrent_drift_and_audit_failure_roll_back(self) -> None:
        # Drifted object key / hash
        drift_file = self._valid_cursor()
        drift_file.locked_file = (self.file_id, self.owner_id, "other-key", self.old_hash, 100)
        conn1 = _FakeRotationConn(drift_file)
        with self.assertRaises(ConcurrentFileModificationError):
            rotate_file_key_and_revoke_recipient(**self.base_kwargs, conn=conn1)
        self.assertEqual(conn1.rolled_back, 1)

        # Concurrent share added a 4th active user during rotation
        drift_users = self._valid_cursor()
        drift_users.locked_grants.append((uuid4(), uuid4(), 1))
        conn2 = _FakeRotationConn(drift_users)
        with self.assertRaises(ConcurrentFileModificationError):
            rotate_file_key_and_revoke_recipient(**self.base_kwargs, conn=conn2)
        self.assertEqual(conn2.rolled_back, 1)

        # Concurrent key_version change
        drift_ver = self._valid_cursor()
        drift_ver.locked_grants[2] = (uuid4(), self.kept_id, 2)
        conn3 = _FakeRotationConn(drift_ver)
        with self.assertRaises(ConcurrentFileModificationError):
            rotate_file_key_and_revoke_recipient(**self.base_kwargs, conn=conn3)
        self.assertEqual(conn3.rolled_back, 1)

        # Target recipient already revoked
        already_rev = self._valid_cursor()
        already_rev.locked_grants = [
            (uuid4(), self.owner_id, 1),
            (uuid4(), self.kept_id, 1),
        ]
        already_rev.status_row = ("revoked",)
        conn4 = _FakeRotationConn(already_rev)
        with self.assertRaises(GrantAlreadyRevokedError):
            rotate_file_key_and_revoke_recipient(**self.base_kwargs, conn=conn4)
        self.assertEqual(conn4.rolled_back, 1)

        # Target recipient never granted
        never_granted = self._valid_cursor()
        never_granted.locked_grants = [
            (uuid4(), self.owner_id, 1),
            (uuid4(), self.kept_id, 1),
        ]
        never_granted.status_row = None
        conn5 = _FakeRotationConn(never_granted)
        with self.assertRaises(GrantNotFoundError):
            rotate_file_key_and_revoke_recipient(**self.base_kwargs, conn=conn5)
        self.assertEqual(conn5.rolled_back, 1)

        # Audit failure rolls back entire rotation transaction
        conn6 = _FakeRotationConn(self._valid_cursor())
        with patch(
            "app.models.file_repository.log_event",
            side_effect=AuditRepositoryError("raw audit secret"),
        ):
            with self.assertRaises(FileRepositoryError) as ctx:
                rotate_file_key_and_revoke_recipient(**self.base_kwargs, conn=conn6)
        self.assertNotIn("raw audit secret", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(conn6.rolled_back, 1)
        self.assertEqual(conn6.committed, 0)


class RevocationServiceCryptoTests(unittest.TestCase):
    """End-to-end in-memory crypto verification for rotation and revocation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.owner_pw = "Owner-Revoke-Pw!2026"
        cls.owner_keys = generate_rsa_keypair()
        cls.owner_id = uuid4()
        cls.owner_email = "owner@example.com"
        cls.owner_auth = AuthenticationRecord(
            id=cls.owner_id,
            username="owner_01",
            email=cls.owner_email,
            password_hash=hash_password(cls.owner_pw),
            rsa_public_key=cls.owner_keys.public_key_pem.decode("ascii"),
            encrypted_private_key=encrypt_private_key(cls.owner_keys.private_key_pem, cls.owner_pw),
            private_key_salt=b"\x11" * SCRYPT_SALT_BYTES,
            account_status="active",
        )

        cls.bob_pw = "Bob-Revoke-Pw!2026"
        cls.bob_keys = generate_rsa_keypair()
        cls.bob_id = uuid4()
        cls.bob_email = "bob@example.com"
        cls.bob_user = UserRecord(
            id=cls.bob_id,
            username="bob_01",
            email=cls.bob_email,
            rsa_public_key=cls.bob_keys.public_key_pem.decode("ascii"),
            storage_used_bytes=0,
            storage_quota_bytes=DEFAULT_STORAGE_QUOTA_BYTES,
            account_status="active",
            created_at=datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc),
        )

        cls.carol_pw = "Carol-Revoke-Pw!2026"
        cls.carol_keys = generate_rsa_keypair()
        cls.carol_id = uuid4()
        cls.carol_email = "carol@example.com"
        cls.carol_auth = AuthenticationRecord(
            id=cls.carol_id,
            username="carol_01",
            email=cls.carol_email,
            password_hash=hash_password(cls.carol_pw),
            rsa_public_key=cls.carol_keys.public_key_pem.decode("ascii"),
            encrypted_private_key=encrypt_private_key(cls.carol_keys.private_key_pem, cls.carol_pw),
            private_key_salt=b"\x33" * SCRYPT_SALT_BYTES,
            account_status="active",
        )

    def _fixture(self):
        plaintext = b"Sensitive document rotated upon revocation."
        filename = "board-notes (2026).txt"
        art = prepare_secure_file(plaintext, filename, self.owner_keys.public_key_pem)
        old_dek = unwrap_dek(art.wrapped_dek, self.owner_keys.private_key_pem)
        bob_old_wrapped = wrap_dek(old_dek, self.bob_keys.public_key_pem)
        carol_old_wrapped = wrap_dek(old_dek, self.carol_keys.public_key_pem)

        file_id = uuid4()
        old_key = f"blobs/{self.owner_id}/{file_id}.bin"
        storage = _InMemoryS3()
        storage.put_object(old_key, art.blob)

        ctx = OwnerRevocationContext(
            file_id=file_id,
            owner_id=self.owner_id,
            encrypted_filename=art.encrypted_filename,
            encrypted_filename_nonce=art.encrypted_filename_nonce,
            original_size_bytes=art.original_size_bytes,
            encrypted_size_bytes=art.encrypted_size_bytes,
            object_key=old_key,
            file_hash=art.file_hash,
            owner_wrapped_dek=art.wrapped_dek,
            key_version=1,
            active_grants=(
                ActiveGrantRecipient(self.owner_id, self.owner_auth.rsa_public_key, 1),
                ActiveGrantRecipient(self.bob_id, self.bob_user.rsa_public_key, 1),
                ActiveGrantRecipient(self.carol_id, self.carol_auth.rsa_public_key, 1),
            ),
        )
        return plaintext, filename, old_dek, bob_old_wrapped, carol_old_wrapped, art, ctx, storage

    def test_full_revocation_rotates_dek_nonces_preserves_owner_and_carol_blocks_bob(self) -> None:
        plaintext, filename, old_dek, bob_old_wrapped, _carol_old, old_art, ctx, storage = self._fixture()
        captured: dict = {}

        def _fake_commit(**kw) -> RevocationCommitRecord:
            captured.update(kw)
            return RevocationCommitRecord(
                file_id=kw["file_id"],
                new_key_version=kw["expected_old_key_version"] + 1,
                rotated_recipient_count=len(kw["rewrapped_deks_by_user_id"]),
                old_object_key=kw["expected_old_object_key"],
                new_object_key=kw["new_object_key"],
            )

        with (
            patch("app.files.sharing.get_owner_revocation_context", return_value=ctx),
            patch("app.files.sharing.get_user_by_email", return_value=self.bob_user),
            patch("app.files.sharing.get_recipient_grant_status", return_value="active"),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch("app.files.sharing.rotate_file_key_and_revoke_recipient", side_effect=_fake_commit),
        ):
            res = revoke_file_share(
                file_id=ctx.file_id,
                owner_id=self.owner_id,
                owner_email=self.owner_email,
                owner_password=self.owner_pw,
                recipient_email=self.bob_email,
                storage=storage,
            )

        self.assertIsInstance(res, RevocationResult)
        self.assertEqual(res.file_id, ctx.file_id)
        self.assertEqual(res.new_key_version, 2)
        self.assertEqual(res.rotated_recipient_count, 2)

        # Old blob removed; new blob present at distinct key with matching hash & size.
        new_key = captured["new_object_key"]
        self.assertNotEqual(new_key, ctx.object_key)
        self.assertNotIn(ctx.object_key, storage.objects)
        self.assertIn(new_key, storage.objects)
        new_blob = storage.objects[new_key]
        self.assertEqual(len(new_blob), old_art.encrypted_size_bytes)
        self.assertTrue(verify_file_blob_hash(new_blob, captured["new_file_hash"]))
        self.assertNotEqual(captured["new_file_hash"], old_art.file_hash)

        # Fresh DEK and nonces differ from previous values.
        new_wrapped_map = captured["rewrapped_deks_by_user_id"]
        self.assertEqual(set(new_wrapped_map.keys()), {self.owner_id, self.carol_id})
        self.assertNotIn(self.bob_id, new_wrapped_map)
        new_dek = unwrap_dek(new_wrapped_map[self.owner_id], self.owner_keys.private_key_pem)
        self.assertNotEqual(new_dek, old_dek)

        old_ct, old_file_nonce = parse_encrypted_file_blob(old_art.blob)
        new_ct, new_file_nonce = parse_encrypted_file_blob(new_blob)
        self.assertNotEqual(new_file_nonce, old_file_nonce)
        self.assertNotEqual(captured["new_encrypted_filename_nonce"], old_art.encrypted_filename_nonce)
        self.assertNotEqual(new_file_nonce, captured["new_encrypted_filename_nonce"])
        self.assertNotEqual(new_ct, old_ct)

        # Revoked recipient's old wrapped DEK CANNOT decrypt the newly encrypted blob.
        bob_recovered_old_dek = unwrap_dek(bob_old_wrapped, self.bob_keys.private_key_pem)
        with self.assertRaises(FileEncryptionError):
            decrypt_file_data(new_ct, new_file_nonce, bob_recovered_old_dek)

        # Owner download succeeds after rotation.
        owner_dl_record = AuthorizedDownloadRecord(
            id=ctx.file_id,
            owner_id=self.owner_id,
            encrypted_filename=captured["new_encrypted_filename"],
            encrypted_filename_nonce=captured["new_encrypted_filename_nonce"],
            mime_type=OPAQUE_MIME_TYPE,
            original_size_bytes=len(plaintext),
            encrypted_size_bytes=len(new_blob),
            object_key=new_key,
            file_hash=captured["new_file_hash"],
            created_at=datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc),
            wrapped_dek=new_wrapped_map[self.owner_id],
            key_version=2,
            permission="owner",
        )
        with (
            patch("app.files.download.get_authorized_download_record", return_value=owner_dl_record),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
        ):
            owner_dl = download_encrypted_file(
                file_id=ctx.file_id,
                user_id=self.owner_id,
                email=self.owner_email,
                password=self.owner_pw,
                storage=storage,
            )
        self.assertEqual(owner_dl.plaintext, plaintext)
        self.assertEqual(owner_dl.filename, filename)

        # Remaining active recipient Carol download succeeds after rotation.
        carol_dl_record = AuthorizedDownloadRecord(
            **{
                **owner_dl_record.__dict__,
                "wrapped_dek": new_wrapped_map[self.carol_id],
                "permission": "download",
            }
        )
        with (
            patch("app.files.download.get_authorized_download_record", return_value=carol_dl_record),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.carol_auth,
            ),
        ):
            carol_dl = download_encrypted_file(
                file_id=ctx.file_id,
                user_id=self.carol_id,
                email=self.carol_email,
                password=self.carol_pw,
                storage=storage,
            )
        self.assertEqual(carol_dl.plaintext, plaintext)
        self.assertEqual(carol_dl.filename, filename)

        # Revoked Bob is denied download (repository returns None for revoked row).
        with patch("app.files.download.get_authorized_download_record", return_value=None):
            with self.assertRaises(FileNotFoundOrDeniedError):
                download_encrypted_file(
                    file_id=ctx.file_id,
                    user_id=self.bob_id,
                    email=self.bob_email,
                    password=self.bob_pw,
                    storage=storage,
                )

    def test_storage_failure_and_db_rollback_preserve_original_object(self) -> None:
        _, _, _, _, _, old_art, ctx, _ = self._fixture()

        # get_object failure -> RevocationStorageUnavailableError, DB commit never called.
        fail_get = _InMemoryS3(fail_get=ObjectStorageError("down"))
        with (
            patch("app.files.sharing.get_owner_revocation_context", return_value=ctx),
            patch("app.files.sharing.get_user_by_email", return_value=self.bob_user),
            patch("app.files.sharing.get_recipient_grant_status", return_value="active"),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch("app.files.sharing.rotate_file_key_and_revoke_recipient") as mock_commit,
        ):
            with self.assertRaises(RevocationStorageUnavailableError):
                revoke_file_share(
                    file_id=ctx.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_pw,
                    recipient_email=self.bob_email,
                    storage=fail_get,
                )
        mock_commit.assert_not_called()

        # put_object failure -> RevocationStorageUnavailableError, original blob intact.
        fail_put = _InMemoryS3(fail_put=ObjectStorageError("put failed"))
        fail_put.objects[ctx.object_key] = old_art.blob
        with (
            patch("app.files.sharing.get_owner_revocation_context", return_value=ctx),
            patch("app.files.sharing.get_user_by_email", return_value=self.bob_user),
            patch("app.files.sharing.get_recipient_grant_status", return_value="active"),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch("app.files.sharing.rotate_file_key_and_revoke_recipient") as mock_commit,
        ):
            with self.assertRaises(RevocationStorageUnavailableError):
                revoke_file_share(
                    file_id=ctx.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_pw,
                    recipient_email=self.bob_email,
                    storage=fail_put,
                )
        mock_commit.assert_not_called()
        self.assertIn(ctx.object_key, fail_put.objects)

        # DB failure AFTER staged upload -> deletes staged new blob, keeps original intact!
        staged_storage = _InMemoryS3()
        staged_storage.put_object(ctx.object_key, old_art.blob)
        with (
            patch("app.files.sharing.get_owner_revocation_context", return_value=ctx),
            patch("app.files.sharing.get_user_by_email", return_value=self.bob_user),
            patch("app.files.sharing.get_recipient_grant_status", return_value="active"),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch(
                "app.files.sharing.rotate_file_key_and_revoke_recipient",
                side_effect=ConcurrentFileModificationError("drift"),
            ),
        ):
            with self.assertRaises(RevocationConflictError):
                revoke_file_share(
                    file_id=ctx.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_pw,
                    recipient_email=self.bob_email,
                    storage=staged_storage,
                )
        self.assertEqual(list(staged_storage.objects.keys()), [ctx.object_key])
        self.assertEqual(len(staged_storage.delete_calls), 1)
        self.assertNotEqual(staged_storage.delete_calls[0], ctx.object_key)

    def test_old_object_cleanup_failure_after_commit_still_succeeds_with_warning(self) -> None:
        _, _, _, _, _, old_art, ctx, _ = self._fixture()
        storage = _InMemoryS3(fail_delete_keys={ctx.object_key})
        storage.objects[ctx.object_key] = old_art.blob

        def _fake_commit(**kw) -> RevocationCommitRecord:
            return RevocationCommitRecord(
                file_id=kw["file_id"],
                new_key_version=2,
                rotated_recipient_count=2,
                old_object_key=kw["expected_old_object_key"],
                new_object_key=kw["new_object_key"],
            )

        with (
            patch("app.files.sharing.get_owner_revocation_context", return_value=ctx),
            patch("app.files.sharing.get_user_by_email", return_value=self.bob_user),
            patch("app.files.sharing.get_recipient_grant_status", return_value="active"),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch("app.files.sharing.rotate_file_key_and_revoke_recipient", side_effect=_fake_commit),
            self.assertLogs("app.files.sharing", level="WARNING") as log_ctx,
        ):
            res = revoke_file_share(
                file_id=ctx.file_id,
                owner_id=self.owner_id,
                owner_email=self.owner_email,
                owner_password=self.owner_pw,
                recipient_email=self.bob_email,
                storage=storage,
            )
        self.assertEqual(res.new_key_version, 2)
        joined = "\n".join(log_ctx.output)
        self.assertIn("stage=old_blob", joined)
        self.assertNotIn(ctx.object_key, joined)
        self.assertNotIn(self.owner_pw, joined)

    def test_unauthorized_duplicate_self_and_wrong_password_revocation(self) -> None:
        _, _, _, _, _, _, ctx, storage = self._fixture()

        # Unauthorized / missing file
        with patch("app.files.sharing.get_owner_revocation_context", return_value=None):
            with self.assertRaises(RevocationNotFoundOrDeniedError):
                revoke_file_share(
                    file_id=ctx.file_id,
                    owner_id=self.bob_id,
                    owner_email=self.bob_email,
                    owner_password=self.bob_pw,
                    recipient_email=self.carol_email,
                    storage=storage,
                )

        # Duplicate revocation
        with (
            patch("app.files.sharing.get_owner_revocation_context", return_value=ctx),
            patch("app.files.sharing.get_user_by_email", return_value=self.bob_user),
            patch("app.files.sharing.get_recipient_grant_status", return_value="revoked"),
        ):
            with self.assertRaises(RevocationConflictError):
                revoke_file_share(
                    file_id=ctx.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_pw,
                    recipient_email=self.bob_email,
                    storage=storage,
                )

        # Self-revocation
        owner_as_user = UserRecord(**{**self.bob_user.__dict__, "id": self.owner_id, "email": self.owner_email})
        with (
            patch("app.files.sharing.get_owner_revocation_context", return_value=ctx),
            patch("app.files.sharing.get_user_by_email", return_value=owner_as_user),
        ):
            with self.assertRaises(RevocationValidationError):
                revoke_file_share(
                    file_id=ctx.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_pw,
                    recipient_email=self.owner_email,
                    storage=storage,
                )

        # Wrong owner password
        with (
            patch("app.files.sharing.get_owner_revocation_context", return_value=ctx),
            patch("app.files.sharing.get_user_by_email", return_value=self.bob_user),
            patch("app.files.sharing.get_recipient_grant_status", return_value="active"),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
        ):
            with self.assertRaises(RevocationAuthenticationError):
                revoke_file_share(
                    file_id=ctx.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password="Wrong-Password!999",
                    recipient_email=self.bob_email,
                    storage=storage,
                )


class RevocationRouteTests(unittest.TestCase):
    """Verify POST /files/<file_id>/revoke auth, CSRF, rate limit, UI, and audit."""

    def setUp(self) -> None:
        self.app = create_app("testing")
        self.client = self.app.test_client()
        self.owner_id = str(uuid4())
        self.owner_email = "owner@example.com"
        self.file_id = uuid4()
        self.owner_item = DashboardFileItem(
            id=str(self.file_id),
            short_id=str(self.file_id)[:8],
            original_size_display="1.0 KiB",
            encrypted_size_display="1.0 KiB",
            uploaded_at_display="2026-12-27 01:00 UTC",
            permission="owner",
            is_owner=True,
        )
        self.shared_item = DashboardFileItem(
            id=str(uuid4()),
            short_id="abcd1234",
            original_size_display="1.0 KiB",
            encrypted_size_display="1.0 KiB",
            uploaded_at_display="2026-12-27 01:00 UTC",
            permission="download",
            is_owner=False,
        )

    def _login(self, *, items=None) -> str:
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.owner_id
            sess["username"] = "owner_01"
            sess["email"] = self.owner_email
            sess["account_status"] = "active"
        with patch(
            "app.auth.routes.get_dashboard_file_items",
            return_value=items if items is not None else [self.owner_item, self.shared_item],
        ):
            dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self._last_dash_html = dash.get_data(as_text=True)
        return _extract_csrf(self._last_dash_html)

    def test_dashboard_shows_revoke_form_only_for_owner(self) -> None:
        self._login()
        self.assertIn(f"/files/{self.file_id}/revoke", self._last_dash_html)
        self.assertNotIn(f"/files/{self.shared_item.id}/revoke", self._last_dash_html)
        self.assertEqual(self._last_dash_html.count('class="revoke-form"'), 1)
        self.assertIn(">Revoke Access<", self._last_dash_html)

    def test_revoke_requires_auth_post_and_csrf(self) -> None:
        login_csrf = _extract_csrf(self.client.get("/login").get_data(as_text=True))
        unauth = self.client.post(
            f"/files/{self.file_id}/revoke",
            data={"csrf_token": login_csrf, "recipient_email": "b@example.com", "owner_password": "pw"},
            follow_redirects=False,
        )
        self.assertEqual(unauth.status_code, 302)
        self.assertEqual(unauth.headers["Location"], "/login")

        self._login()
        self.assertEqual(self.client.get(f"/files/{self.file_id}/revoke").status_code, 405)
        self.assertEqual(
            self.client.post(
                f"/files/{self.file_id}/revoke",
                data={"recipient_email": "b@example.com", "owner_password": "pw"},
            ).status_code,
            400,
        )

    def test_revoke_success_ignores_spoofing_and_does_not_duplicate_audit(self) -> None:
        csrf = self._login()
        fake_res = RevocationResult(
            file_id=self.file_id,
            new_key_version=2,
            rotated_recipient_count=2,
        )
        with (
            patch("app.files.routes.revoke_file_share", return_value=fake_res) as mock_rev,
            patch("app.files.routes.get_dashboard_file_items", return_value=[self.owner_item]),
            patch("app.files.routes.log_event") as mock_audit,
        ):
            resp = self.client.post(
                f"/files/{self.file_id}/revoke",
                data={
                    "csrf_token": csrf,
                    "recipient_email": "bob@example.com",
                    "owner_password": "Owner-Password!2026",
                    "owner_id": str(uuid4()),
                    "owner_email": "attacker@example.com",
                },
            )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        self.assertIn("Access revoked and encryption key rotated successfully", resp.get_data(as_text=True))
        self.assertNotIn("Owner-Password!2026", resp.get_data(as_text=True))
        self.assertNotIn("bob@example.com", resp.get_data(as_text=True))
        self.assertEqual(mock_rev.call_args.kwargs["owner_id"], self.owner_id)
        self.assertEqual(mock_rev.call_args.kwargs["owner_email"], self.owner_email)
        mock_audit.assert_not_called()

    def test_revoke_error_mapping_audit_and_rate_limit(self) -> None:
        self.app.config["REVOKE_RATE_LIMIT"] = "6 per minute"
        csrf = self._login()
        cases = [
            (RevocationNotFoundOrDeniedError(GENERIC_REVOKE_NOT_FOUND_MESSAGE), 404, "denied", None),
            (RevocationAuthenticationError(GENERIC_REVOKE_AUTH_MESSAGE), 401, "failure", str(self.file_id)),
            (RevocationConflictError(GENERIC_REVOKE_CONFLICT_MESSAGE), 409, "denied", str(self.file_id)),
            (RevocationValidationError("bad"), 400, "failure", None),
            (RevocationStorageUnavailableError("unavailable"), 503, "failure", None),
            (RevocationError("raw secret"), 500, "failure", None),
        ]
        with patch("app.files.routes.get_dashboard_file_items", return_value=[self.owner_item]):
            for exc, status, expected_res, expected_fid in cases:
                with self.subTest(exc=type(exc).__name__, status=status):
                    with (
                        patch("app.files.routes.revoke_file_share", side_effect=exc),
                        patch("app.files.routes.log_event") as mock_audit,
                    ):
                        resp = self.client.post(
                            f"/files/{self.file_id}/revoke",
                            data={
                                "csrf_token": csrf,
                                "recipient_email": "bob@example.com",
                                "owner_password": "pw",
                            },
                        )
                    self.assertEqual(resp.status_code, status)
                    self.assertNotIn("raw secret", resp.get_data(as_text=True))
                    mock_audit.assert_called_once_with(
                        action="share.revoke",
                        result=expected_res,
                        actor_user_id=self.owner_id,
                        file_id=expected_fid,
                    )

            # 7th request hits rate limit -> 429
            limited = self.client.post(
                f"/files/{self.file_id}/revoke",
                data={"csrf_token": csrf, "recipient_email": "bob@example.com", "owner_password": "pw"},
            )
            self.assertEqual(limited.status_code, 429)


if __name__ == "__main__":
    unittest.main()
