"""Offline unit tests for VaultLayer's encrypted file-sharing service.

Uses real in-memory VaultLayer cryptography (scrypt, AES-256-GCM, RSA-2048
OAEP-SHA256) with mocked repository/database operations so no data is ever
read from or written to production Neon or cloud storage.
"""

from dataclasses import fields
from datetime import datetime, timezone
import logging
import unittest
from unittest.mock import patch
from uuid import uuid4

from app.crypto.file_encryption import generate_file_dek
from app.crypto.key_wrapping import DEKWrappingError, unwrap_dek, wrap_dek
from app.crypto.keys import generate_rsa_keypair
from app.crypto.passwords import hash_password
from app.crypto.private_key_protection import SCRYPT_SALT_BYTES, encrypt_private_key
from app.files.sharing import (
    GENERIC_SHARE_AUTH_MESSAGE,
    GENERIC_SHARE_CONFLICT_MESSAGE,
    GENERIC_SHARE_NOT_FOUND_MESSAGE,
    GENERIC_SHARE_RECIPIENT_MESSAGE,
    GENERIC_SHARE_SELF_MESSAGE,
    ShareAuthenticationError,
    ShareConflictError,
    ShareError,
    ShareNotFoundOrDeniedError,
    ShareResult,
    ShareValidationError,
    share_encrypted_file,
)
from app.models.authentication_repository import AuthenticationRecord
from app.models.file_repository import (
    FileRepositoryError,
    OwnerShareRecord,
    ShareAlreadyExistsError,
    ShareRecord,
)
from app.models.user_repository import (
    DEFAULT_STORAGE_QUOTA_BYTES,
    UserRecord,
    UserRepositoryError,
)


class FileSharingServiceTests(unittest.TestCase):
    """Verify sharing workflow, crypto re-wrapping, authorization, and error safety."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.owner_id = uuid4()
        cls.owner_email = "owner@example.com"
        cls.owner_password = "Owner-Share-Password!2026"
        cls.owner_keys = generate_rsa_keypair()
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

        cls.recipient_id = uuid4()
        cls.recipient_email = "recipient@example.com"
        cls.recipient_keys = generate_rsa_keypair()
        cls.recipient_user = UserRecord(
            id=cls.recipient_id,
            username="recipient_01",
            email=cls.recipient_email,
            rsa_public_key=cls.recipient_keys.public_key_pem.decode("ascii"),
            storage_used_bytes=0,
            storage_quota_bytes=DEFAULT_STORAGE_QUOTA_BYTES,
            account_status="active",
            created_at=datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc),
        )

    def _make_owner_record(self, *, key_version: int = 3) -> tuple[OwnerShareRecord, bytes]:
        dek = generate_file_dek()
        owner_wrapped = wrap_dek(dek, self.owner_keys.public_key_pem)
        record = OwnerShareRecord(
            file_id=uuid4(),
            owner_id=self.owner_id,
            wrapped_dek=owner_wrapped,
            key_version=key_version,
        )
        return record, dek

    def _make_share_record(
        self, file_id, recipient_id, key_version: int = 3
    ) -> ShareRecord:
        return ShareRecord(
            file_access_id=uuid4(),
            access_policy_id=uuid4(),
            file_id=file_id,
            recipient_user_id=recipient_id,
            permission="download",
            key_version=key_version,
            granted_at=datetime(2026, 12, 24, 13, 0, 0, tzinfo=timezone.utc),
        )

    def test_successful_sharing_rewraps_same_dek_and_propagates_key_version(self) -> None:
        owner_record, original_dek = self._make_owner_record(key_version=5)
        captured: dict = {}

        def _fake_create_share(**kwargs) -> ShareRecord:
            captured.update(kwargs)
            return self._make_share_record(
                kwargs["file_id"], kwargs["recipient_user_id"], kwargs["key_version"]
            )

        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch("app.files.sharing.get_user_by_email", return_value=self.recipient_user),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch("app.files.sharing.create_file_share", side_effect=_fake_create_share),
            self.assertNoLogs(level=logging.DEBUG),
        ):
            result = share_encrypted_file(
                file_id=owner_record.file_id,
                owner_id=self.owner_id,
                owner_email=self.owner_email,
                owner_password=self.owner_password,
                recipient_email=f"  {self.recipient_email.upper()}  ",
            )

        self.assertIsInstance(result, ShareResult)
        self.assertEqual(result.file_id, owner_record.file_id)
        self.assertEqual(result.recipient_user_id, self.recipient_id)
        self.assertEqual(result.permission, "download")
        self.assertEqual(result.key_version, 5)
        self.assertEqual(captured["key_version"], 5)
        self.assertEqual(captured["owner_id"], self.owner_id)
        self.assertEqual(captured["recipient_user_id"], self.recipient_id)

        # Recipient's RSA-2048 private key MUST unwrap the exact original DEK.
        recipient_wrapped = captured["recipient_wrapped_dek"]
        self.assertEqual(len(recipient_wrapped), 256)
        self.assertNotEqual(recipient_wrapped, owner_record.wrapped_dek)
        self.assertEqual(
            unwrap_dek(recipient_wrapped, self.recipient_keys.private_key_pem),
            original_dek,
        )

        # ShareResult excludes all sensitive material and leaks nothing in repr().
        result_fields = {f.name for f in fields(ShareResult)}
        for forbidden in ("wrapped_dek", "dek", "private_key", "password", "owner_password"):
            self.assertNotIn(forbidden, result_fields)
        rendered = repr(result)
        self.assertNotIn(original_dek.hex(), rendered)
        self.assertNotIn(recipient_wrapped.hex(), rendered)
        self.assertNotIn(owner_record.wrapped_dek.hex(), rendered)
        self.assertNotIn(self.owner_password, rendered)

    def test_owner_authorization_failure_skips_all_crypto_and_recipient_lookup(self) -> None:
        with (
            patch("app.files.sharing.get_owner_share_record", return_value=None),
            patch("app.files.sharing.get_user_by_email") as mock_user,
            patch("app.files.sharing.authenticate_user") as mock_auth,
            patch("app.files.sharing.unwrap_dek") as mock_unwrap,
            patch("app.files.sharing.wrap_dek") as mock_wrap,
            patch("app.files.sharing.create_file_share") as mock_create,
        ):
            for bad_id in (uuid4(), "not-a-uuid"):
                with self.subTest(file_id=bad_id):
                    with self.assertRaises(ShareNotFoundOrDeniedError) as ctx:
                        share_encrypted_file(
                            file_id=bad_id,
                            owner_id=self.owner_id,
                            owner_email=self.owner_email,
                            owner_password=self.owner_password,
                            recipient_email=self.recipient_email,
                        )
                    self.assertEqual(str(ctx.exception), GENERIC_SHARE_NOT_FOUND_MESSAGE)

        mock_user.assert_not_called()
        mock_auth.assert_not_called()
        mock_unwrap.assert_not_called()
        mock_wrap.assert_not_called()
        mock_create.assert_not_called()

    def test_unknown_inactive_and_self_recipient_rejected_before_auth_and_crypto(self) -> None:
        owner_record, _ = self._make_owner_record()
        inactive_user = UserRecord(
            **{**self.recipient_user.__dict__, "account_status": "suspended"}
        )
        self_user = UserRecord(
            **{**self.recipient_user.__dict__, "id": self.owner_id, "email": self.owner_email}
        )

        cases = [
            ("unknown", None, GENERIC_SHARE_RECIPIENT_MESSAGE),
            ("inactive", inactive_user, GENERIC_SHARE_RECIPIENT_MESSAGE),
            ("self", self_user, GENERIC_SHARE_SELF_MESSAGE),
        ]
        for label, returned_user, expected_msg in cases:
            with self.subTest(case=label):
                with (
                    patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
                    patch("app.files.sharing.get_user_by_email", return_value=returned_user),
                    patch("app.files.sharing.authenticate_user") as mock_auth,
                    patch("app.files.sharing.unwrap_dek") as mock_unwrap,
                    patch("app.files.sharing.create_file_share") as mock_create,
                ):
                    with self.assertRaises(ShareValidationError) as ctx:
                        share_encrypted_file(
                            file_id=owner_record.file_id,
                            owner_id=self.owner_id,
                            owner_email=self.owner_email,
                            owner_password=self.owner_password,
                            recipient_email=self.recipient_email,
                        )
                    self.assertEqual(str(ctx.exception), expected_msg)
                    mock_auth.assert_not_called()
                    mock_unwrap.assert_not_called()
                    mock_create.assert_not_called()

    def test_incorrect_owner_password_and_identity_mismatch_rejected(self) -> None:
        owner_record, _ = self._make_owner_record()

        # Wrong password
        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch("app.files.sharing.get_user_by_email", return_value=self.recipient_user),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch("app.files.sharing.unwrap_dek") as mock_unwrap,
            patch("app.files.sharing.create_file_share") as mock_create,
        ):
            with self.assertRaises(ShareAuthenticationError) as ctx:
                share_encrypted_file(
                    file_id=owner_record.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password="Wrong-Password!999",
                    recipient_email=self.recipient_email,
                )
            self.assertEqual(str(ctx.exception), GENERIC_SHARE_AUTH_MESSAGE)
            self.assertNotIn("Wrong-Password!999", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)
            mock_unwrap.assert_not_called()
            mock_create.assert_not_called()

        # Authenticated user ID != owner_id
        other_auth = AuthenticationRecord(**{**self.owner_auth.__dict__, "id": uuid4()})
        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch("app.files.sharing.get_user_by_email", return_value=self.recipient_user),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=other_auth,
            ),
            patch("app.files.sharing.unwrap_dek") as mock_unwrap,
            patch("app.files.sharing.create_file_share") as mock_create,
        ):
            with self.assertRaises(ShareAuthenticationError):
                share_encrypted_file(
                    file_id=owner_record.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_password,
                    recipient_email=self.recipient_email,
                )
            mock_unwrap.assert_not_called()
            mock_create.assert_not_called()

    def test_dek_unwrap_and_wrap_failures_sanitized(self) -> None:
        owner_record, _ = self._make_owner_record()

        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch("app.files.sharing.get_user_by_email", return_value=self.recipient_user),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch(
                "app.files.sharing.unwrap_dek",
                side_effect=DEKWrappingError("secret unwrap detail"),
            ),
            patch("app.files.sharing.create_file_share") as mock_create,
        ):
            with self.assertRaises(ShareError) as ctx:
                share_encrypted_file(
                    file_id=owner_record.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_password,
                    recipient_email=self.recipient_email,
                )
            self.assertNotIn("secret unwrap detail", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)
            mock_create.assert_not_called()

        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch("app.files.sharing.get_user_by_email", return_value=self.recipient_user),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch(
                "app.files.sharing.wrap_dek",
                side_effect=DEKWrappingError("secret wrap detail"),
            ),
            patch("app.files.sharing.create_file_share") as mock_create,
        ):
            with self.assertRaises(ShareError) as ctx:
                share_encrypted_file(
                    file_id=owner_record.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_password,
                    recipient_email=self.recipient_email,
                )
            self.assertNotIn("secret wrap detail", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)
            mock_create.assert_not_called()

    def test_duplicate_conflict_and_repository_failures_sanitized(self) -> None:
        owner_record, _ = self._make_owner_record()

        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch("app.files.sharing.get_user_by_email", return_value=self.recipient_user),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch(
                "app.files.sharing.create_file_share",
                side_effect=ShareAlreadyExistsError("duplicate constraint secret"),
            ),
        ):
            with self.assertRaises(ShareConflictError) as ctx:
                share_encrypted_file(
                    file_id=owner_record.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_password,
                    recipient_email=self.recipient_email,
                )
            self.assertEqual(str(ctx.exception), GENERIC_SHARE_CONFLICT_MESSAGE)
            self.assertIsNone(ctx.exception.__cause__)

        # Repository failure on create_file_share
        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch("app.files.sharing.get_user_by_email", return_value=self.recipient_user),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch(
                "app.files.sharing.create_file_share",
                side_effect=FileRepositoryError("raw db secret"),
            ),
        ):
            with self.assertRaises(ShareError) as ctx:
                share_encrypted_file(
                    file_id=owner_record.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_password,
                    recipient_email=self.recipient_email,
                )
            self.assertNotIn("raw db secret", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

        # Concurrent ownership loss returning None from create_file_share
        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch("app.files.sharing.get_user_by_email", return_value=self.recipient_user),
            patch(
                "app.auth.authentication.get_authentication_record_by_email",
                return_value=self.owner_auth,
            ),
            patch("app.files.sharing.create_file_share", return_value=None),
        ):
            with self.assertRaises(ShareNotFoundOrDeniedError):
                share_encrypted_file(
                    file_id=owner_record.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_password,
                    recipient_email=self.recipient_email,
                )

        # Recipient lookup failure
        with (
            patch("app.files.sharing.get_owner_share_record", return_value=owner_record),
            patch(
                "app.files.sharing.get_user_by_email",
                side_effect=UserRepositoryError("user repo secret"),
            ),
        ):
            with self.assertRaises(ShareError) as ctx:
                share_encrypted_file(
                    file_id=owner_record.file_id,
                    owner_id=self.owner_id,
                    owner_email=self.owner_email,
                    owner_password=self.owner_password,
                    recipient_email=self.recipient_email,
                )
            self.assertNotIn("user repo secret", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)


if __name__ == "__main__":
    unittest.main()
