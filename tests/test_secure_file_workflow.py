"""Unit tests for VaultLayer's integrated secure file and metadata workflow."""

import hashlib
import re
import unittest
from unittest.mock import patch

from app.crypto.file_encryption import (
    MAX_PLAINTEXT_BYTES,
    NONCE_LENGTH_BYTES,
    TAG_LENGTH_BYTES,
    FileEncryptionError,
    decrypt_file_data,
)
from app.crypto.file_packaging import (
    BLOB_FORMAT_VERSION,
    HEADER_BYTES,
    MAX_BLOB_BYTES,
    MIN_BLOB_BYTES,
    FilePackagingError,
    parse_encrypted_file_blob,
    verify_file_blob_hash,
)
from app.crypto.filename_encryption import FilenameEncryptionError, decrypt_filename
from app.crypto.key_wrapping import (
    WRAPPED_DEK_LENGTH_BYTES,
    DEKWrappingError,
    unwrap_dek,
)
from app.crypto.keys import generate_rsa_keypair
from app.crypto.secure_file_workflow import (
    PreparedSecureFile,
    SecureFileWorkflowError,
    prepare_secure_file,
)


class SecureFileWorkflowTests(unittest.TestCase):
    """Verify end-to-end packaging of encrypted content, filename, DEK, and hash."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.alice = generate_rsa_keypair()
        cls.bob = generate_rsa_keypair()

    def test_successful_workflow_structure_metadata_and_roundtrip(self) -> None:
        plaintext = b"Confidential quarterly report bytes.\x00\x01\xff"
        filename = "quarterly report (2026).pdf"

        result = prepare_secure_file(plaintext, filename, self.alice.public_key_pem)
        self.assertIsInstance(result, PreparedSecureFile)

        # Blob header structure (version || file_nonce || ciphertext).
        self.assertEqual(result.blob[0], BLOB_FORMAT_VERSION)
        ciphertext, file_nonce = parse_encrypted_file_blob(result.blob)
        self.assertEqual(len(file_nonce), NONCE_LENGTH_BYTES)
        self.assertEqual(len(ciphertext), len(plaintext) + TAG_LENGTH_BYTES)
        self.assertEqual(result.blob[1:HEADER_BYTES], file_nonce)
        self.assertEqual(result.blob[HEADER_BYTES:], ciphertext)

        # Separate wrapped DEK, encrypted filename, and filename nonce.
        self.assertEqual(len(result.wrapped_dek), WRAPPED_DEK_LENGTH_BYTES)
        self.assertNotIn(result.wrapped_dek, result.blob)
        self.assertEqual(len(result.encrypted_filename_nonce), NONCE_LENGTH_BYTES)
        self.assertNotEqual(result.encrypted_filename_nonce, file_nonce)
        self.assertNotIn(filename.encode("utf-8"), result.encrypted_filename)
        self.assertNotIn(filename.encode("utf-8"), result.blob)
        self.assertNotIn(plaintext, result.blob)

        # Sizes and SHA-256 hash.
        self.assertEqual(result.original_size_bytes, len(plaintext))
        self.assertEqual(result.encrypted_size_bytes, len(result.blob))
        self.assertEqual(result.file_hash, hashlib.sha256(result.blob).hexdigest())
        self.assertRegex(result.file_hash, re.compile(r"^[0-9a-f]{64}$"))
        self.assertTrue(verify_file_blob_hash(result.blob, result.file_hash))

        # Recipient recovers both content and filename with the single unwrapped DEK.
        dek = unwrap_dek(result.wrapped_dek, self.alice.private_key_pem)
        self.assertEqual(decrypt_file_data(ciphertext, file_nonce, dek), plaintext)
        self.assertEqual(
            decrypt_filename(
                result.encrypted_filename, result.encrypted_filename_nonce, dek
            ),
            filename,
        )

    def test_generates_single_dek_per_call(self) -> None:
        with patch(
            "app.crypto.secure_file_workflow.generate_file_dek",
            wraps=__import__(
                "app.crypto.file_encryption", fromlist=["generate_file_dek"]
            ).generate_file_dek,
        ) as spy_gen:
            prepare_secure_file(b"single dek check", "notes.txt", self.alice.public_key_pem)
            self.assertEqual(spy_gen.call_count, 1)

    def test_wrong_private_key_fails(self) -> None:
        result = prepare_secure_file(b"secret", "secret.txt", self.alice.public_key_pem)
        with self.assertRaises(DEKWrappingError):
            unwrap_dek(result.wrapped_dek, self.bob.private_key_pem)

    def test_modified_blob_filename_ciphertext_and_nonce_fail(self) -> None:
        result = prepare_secure_file(b"integrity", "file.txt", self.alice.public_key_pem)
        dek = unwrap_dek(result.wrapped_dek, self.alice.private_key_pem)

        bad_blob = bytearray(result.blob)
        bad_blob[-1] ^= 0x01
        self.assertFalse(verify_file_blob_hash(bytes(bad_blob), result.file_hash))

        bad_fname_ct = bytearray(result.encrypted_filename)
        bad_fname_ct[0] ^= 0x01
        with self.assertRaises(FilenameEncryptionError):
            decrypt_filename(
                bytes(bad_fname_ct), result.encrypted_filename_nonce, dek
            )

        bad_fname_nonce = bytearray(result.encrypted_filename_nonce)
        bad_fname_nonce[-1] ^= 0x80
        with self.assertRaises(FilenameEncryptionError):
            decrypt_filename(
                result.encrypted_filename, bytes(bad_fname_nonce), dek
            )

    def test_invalid_filenames_rejected(self) -> None:
        for bad_name in ("", ".", "..", "a/b.txt", "a\\b.txt", "x\x00.txt", "a" * 256):
            with self.subTest(bad_name=repr(bad_name)):
                with self.assertRaises(SecureFileWorkflowError) as ctx:
                    prepare_secure_file(b"data", bad_name, self.alice.public_key_pem)
                self.assertIsNone(ctx.exception.__cause__)

    def test_invalid_file_size_and_input_types_rejected(self) -> None:
        with self.assertRaises(SecureFileWorkflowError):
            prepare_secure_file(
                b"\x00" * (MAX_PLAINTEXT_BYTES + 1),
                "too-big.bin",
                self.alice.public_key_pem,
            )

        for bad_bytes in (None, "str", 123, bytearray(b"abc")):
            with self.assertRaises(SecureFileWorkflowError):
                prepare_secure_file(
                    bad_bytes, "ok.txt", self.alice.public_key_pem  # type: ignore[arg-type]
                )
            with self.assertRaises(SecureFileWorkflowError):
                prepare_secure_file(b"abc", "ok.txt", bad_bytes)  # type: ignore[arg-type]

        for bad_name in (None, b"ok.txt", 123):
            with self.assertRaises(SecureFileWorkflowError):
                prepare_secure_file(
                    b"abc", bad_name, self.alice.public_key_pem  # type: ignore[arg-type]
                )

    def test_empty_file_support(self) -> None:
        result = prepare_secure_file(b"", "empty.txt", self.alice.public_key_pem)
        self.assertEqual(result.original_size_bytes, 0)
        self.assertEqual(result.encrypted_size_bytes, MIN_BLOB_BYTES)
        self.assertTrue(verify_file_blob_hash(result.blob, result.file_hash))

        dek = unwrap_dek(result.wrapped_dek, self.alice.private_key_pem)
        ciphertext, file_nonce = parse_encrypted_file_blob(result.blob)
        self.assertEqual(decrypt_file_data(ciphertext, file_nonce, dek), b"")
        self.assertEqual(
            decrypt_filename(
                result.encrypted_filename, result.encrypted_filename_nonce, dek
            ),
            "empty.txt",
        )

    def test_maximum_5_mib_file_support(self) -> None:
        plaintext = b"\x3c" * MAX_PLAINTEXT_BYTES
        result = prepare_secure_file(plaintext, "max.bin", self.alice.public_key_pem)
        self.assertEqual(result.original_size_bytes, MAX_PLAINTEXT_BYTES)
        self.assertEqual(result.encrypted_size_bytes, MAX_BLOB_BYTES)
        self.assertTrue(verify_file_blob_hash(result.blob, result.file_hash))

        dek = unwrap_dek(result.wrapped_dek, self.alice.private_key_pem)
        ciphertext, file_nonce = parse_encrypted_file_blob(result.blob)
        self.assertEqual(decrypt_file_data(ciphertext, file_nonce, dek), plaintext)
        self.assertEqual(
            decrypt_filename(
                result.encrypted_filename, result.encrypted_filename_nonce, dek
            ),
            "max.bin",
        )

    def test_repr_redacts_sensitive_binary_fields(self) -> None:
        result = prepare_secure_file(b"hidden", "secret-name.txt", self.alice.public_key_pem)
        rendered = repr(result)
        self.assertIn("bytes>", rendered)
        self.assertNotIn(result.wrapped_dek.hex(), rendered)
        self.assertNotIn(result.encrypted_filename.hex(), rendered)
        self.assertNotIn(result.encrypted_filename_nonce.hex(), rendered)
        self.assertNotIn("secret-name.txt", rendered)

    def test_expected_lower_level_errors_converted_safely(self) -> None:
        marker = "SENSITIVE-BACKEND-DETAIL-123"
        patches = [
            ("app.crypto.secure_file_workflow.generate_file_dek", FileEncryptionError(marker)),
            ("app.crypto.secure_file_workflow.encrypt_filename", FilenameEncryptionError(marker)),
            ("app.crypto.secure_file_workflow.encrypt_file_data", FileEncryptionError(marker)),
            ("app.crypto.secure_file_workflow.wrap_dek", DEKWrappingError(marker)),
            ("app.crypto.secure_file_workflow.package_encrypted_file", FilePackagingError(marker)),
            ("app.crypto.secure_file_workflow.wrap_dek", OSError(marker)),
            ("app.crypto.secure_file_workflow.encrypt_file_data", MemoryError(marker)),
        ]
        for target, exc in patches:
            with self.subTest(target=target, exc=type(exc).__name__):
                with patch(target, side_effect=exc):
                    with self.assertRaises(SecureFileWorkflowError) as ctx:
                        prepare_secure_file(b"data", "ok.txt", self.alice.public_key_pem)
                    self.assertNotIn(marker, str(ctx.exception))
                    self.assertIsNone(ctx.exception.__cause__)

    def test_unexpected_programming_error_not_suppressed(self) -> None:
        with patch(
            "app.crypto.secure_file_workflow.encrypt_file_data",
            side_effect=KeyError("bug"),
        ):
            with self.assertRaises(KeyError):
                prepare_secure_file(b"data", "ok.txt", self.alice.public_key_pem)

    def test_nonce_collision_rejected_safely(self) -> None:
        same_nonce = b"\xaa" * NONCE_LENGTH_BYTES
        with (
            patch(
                "app.crypto.secure_file_workflow.encrypt_filename",
                return_value=(b"\x01" * 20, same_nonce),
            ),
            patch(
                "app.crypto.secure_file_workflow.encrypt_file_data",
                return_value=(b"\x02" * 20, same_nonce),
            ),
        ):
            with self.assertRaises(SecureFileWorkflowError):
                prepare_secure_file(b"data", "ok.txt", self.alice.public_key_pem)


if __name__ == "__main__":
    unittest.main()
