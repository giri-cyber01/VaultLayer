"""Unit tests for VaultLayer's integrated hybrid file-encryption workflow."""

import unittest
from unittest.mock import patch

from app.crypto.file_encryption import (
    NONCE_LENGTH_BYTES,
    TAG_LENGTH_BYTES,
    FileEncryptionError,
)
from app.crypto.file_workflow import (
    EncryptedFilePackage,
    FileWorkflowError,
    decrypt_file_for_user,
    encrypt_file_for_user,
)
from app.crypto.key_wrapping import WRAPPED_DEK_LENGTH_BYTES, DEKWrappingError, unwrap_dek
from app.crypto.keys import generate_rsa_keypair


class FileWorkflowTests(unittest.TestCase):
    """Verify full in-memory AES-256-GCM + RSA-OAEP encrypt/decrypt workflow."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.alice = generate_rsa_keypair()
        cls.bob = generate_rsa_keypair()

    def test_encrypt_and_decrypt_roundtrip_and_package_fields(self) -> None:
        plaintext = b"VaultLayer workflow test document.\x00\x01\xff"
        package = encrypt_file_for_user(plaintext, self.alice.public_key_pem)

        self.assertIsInstance(package, EncryptedFilePackage)
        self.assertIsInstance(package.ciphertext, bytes)
        self.assertIsInstance(package.nonce, bytes)
        self.assertIsInstance(package.wrapped_dek, bytes)
        self.assertEqual(len(package.ciphertext), len(plaintext) + TAG_LENGTH_BYTES)
        self.assertEqual(len(package.nonce), NONCE_LENGTH_BYTES)
        self.assertEqual(len(package.wrapped_dek), WRAPPED_DEK_LENGTH_BYTES)
        self.assertNotIn(plaintext, package.ciphertext)

        recovered = decrypt_file_for_user(package, self.alice.private_key_pem)
        self.assertEqual(recovered, plaintext)

    def test_empty_plaintext_roundtrip(self) -> None:
        package = encrypt_file_for_user(b"", self.alice.public_key_pem)
        self.assertEqual(len(package.ciphertext), TAG_LENGTH_BYTES)
        self.assertEqual(decrypt_file_for_user(package, self.alice.private_key_pem), b"")

    def test_each_encryption_generates_distinct_dek_and_nonce(self) -> None:
        plaintext = b"same content encrypted twice"
        pkg1 = encrypt_file_for_user(plaintext, self.alice.public_key_pem)
        pkg2 = encrypt_file_for_user(plaintext, self.alice.public_key_pem)

        dek1 = unwrap_dek(pkg1.wrapped_dek, self.alice.private_key_pem)
        dek2 = unwrap_dek(pkg2.wrapped_dek, self.alice.private_key_pem)

        self.assertNotEqual(dek1, dek2)
        self.assertNotEqual(pkg1.nonce, pkg2.nonce)
        self.assertNotEqual(pkg1.wrapped_dek, pkg2.wrapped_dek)
        self.assertNotEqual(pkg1.ciphertext, pkg2.ciphertext)

    def test_wrong_private_key_is_rejected(self) -> None:
        package = encrypt_file_for_user(b"alice secret", self.alice.public_key_pem)
        with self.assertRaises(FileWorkflowError) as ctx:
            decrypt_file_for_user(package, self.bob.private_key_pem)
        self.assertIsNone(ctx.exception.__cause__)

    def test_modified_ciphertext_nonce_and_wrapped_dek_rejected(self) -> None:
        package = encrypt_file_for_user(b"tamper check", self.alice.public_key_pem)

        bad_ct = bytearray(package.ciphertext)
        bad_ct[0] ^= 0x01
        with self.assertRaises(FileWorkflowError):
            decrypt_file_for_user(
                EncryptedFilePackage(bytes(bad_ct), package.nonce, package.wrapped_dek),
                self.alice.private_key_pem,
            )

        bad_nonce = bytearray(package.nonce)
        bad_nonce[0] ^= 0x01
        with self.assertRaises(FileWorkflowError):
            decrypt_file_for_user(
                EncryptedFilePackage(package.ciphertext, bytes(bad_nonce), package.wrapped_dek),
                self.alice.private_key_pem,
            )

        bad_wrapped = bytearray(package.wrapped_dek)
        bad_wrapped[-1] ^= 0x80
        with self.assertRaises(FileWorkflowError):
            decrypt_file_for_user(
                EncryptedFilePackage(package.ciphertext, package.nonce, bytes(bad_wrapped)),
                self.alice.private_key_pem,
            )

    def test_invalid_package_types_and_fields_rejected(self) -> None:
        package = encrypt_file_for_user(b"valid", self.alice.public_key_pem)
        for bad_pkg in (
            None,
            "not-a-package",
            {"ciphertext": package.ciphertext, "nonce": package.nonce, "wrapped_dek": package.wrapped_dek},
            (package.ciphertext, package.nonce, package.wrapped_dek),
        ):
            with self.subTest(bad_pkg=type(bad_pkg).__name__):
                with self.assertRaises(FileWorkflowError):
                    decrypt_file_for_user(bad_pkg, self.alice.private_key_pem)  # type: ignore[arg-type]

        for field_vals in (
            ("not-bytes", package.nonce, package.wrapped_dek),
            (package.ciphertext, bytearray(package.nonce), package.wrapped_dek),
            (package.ciphertext, package.nonce, None),
        ):
            with self.subTest(field_types=[type(v).__name__ for v in field_vals]):
                bad = EncryptedFilePackage(*field_vals)  # type: ignore[arg-type]
                with self.assertRaises(FileWorkflowError):
                    decrypt_file_for_user(bad, self.alice.private_key_pem)

    def test_invalid_plaintext_and_key_inputs_rejected(self) -> None:
        package = encrypt_file_for_user(b"valid", self.alice.public_key_pem)
        for bad in (None, "string", 123, bytearray(b"abc")):
            with self.subTest(bad_type=type(bad).__name__):
                with self.assertRaises(FileWorkflowError):
                    encrypt_file_for_user(bad, self.alice.public_key_pem)  # type: ignore[arg-type]
                with self.assertRaises(FileWorkflowError):
                    encrypt_file_for_user(b"valid", bad)  # type: ignore[arg-type]
                with self.assertRaises(FileWorkflowError):
                    decrypt_file_for_user(package, bad)  # type: ignore[arg-type]

    def test_underlying_errors_converted_safely_without_leaking_secrets(self) -> None:
        secret_marker = "TOP-SECRET-MARKER-999"
        package = encrypt_file_for_user(b"sensitive payload", self.alice.public_key_pem)

        with patch(
            "app.crypto.file_workflow.generate_file_dek",
            side_effect=FileEncryptionError(secret_marker),
        ):
            with self.assertRaises(FileWorkflowError) as ctx:
                encrypt_file_for_user(b"data", self.alice.public_key_pem)
            self.assertNotIn(secret_marker, str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

        with patch(
            "app.crypto.file_workflow.encrypt_file_data",
            side_effect=FileEncryptionError(secret_marker),
        ):
            with self.assertRaises(FileWorkflowError) as ctx:
                encrypt_file_for_user(b"data", self.alice.public_key_pem)
            self.assertNotIn(secret_marker, str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

        with patch(
            "app.crypto.file_workflow.wrap_dek",
            side_effect=DEKWrappingError(secret_marker),
        ):
            with self.assertRaises(FileWorkflowError) as ctx:
                encrypt_file_for_user(b"data", self.alice.public_key_pem)
            self.assertNotIn(secret_marker, str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

        with patch(
            "app.crypto.file_workflow.unwrap_dek",
            side_effect=DEKWrappingError(secret_marker),
        ):
            with self.assertRaises(FileWorkflowError) as ctx:
                decrypt_file_for_user(package, self.alice.private_key_pem)
            self.assertNotIn(secret_marker, str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

        with patch(
            "app.crypto.file_workflow.decrypt_file_data",
            side_effect=FileEncryptionError(secret_marker),
        ):
            with self.assertRaises(FileWorkflowError) as ctx:
                decrypt_file_for_user(package, self.alice.private_key_pem)
            self.assertNotIn(secret_marker, str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

    def test_repr_redacts_binary_fields(self) -> None:
        package = encrypt_file_for_user(b"hidden-data", self.alice.public_key_pem)
        rendered = repr(package)
        self.assertIn("bytes>", rendered)
        self.assertNotIn(package.ciphertext.hex(), rendered)
        self.assertNotIn(package.nonce.hex(), rendered)


if __name__ == "__main__":
    unittest.main()
