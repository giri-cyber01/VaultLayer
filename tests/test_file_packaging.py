"""Unit tests for VaultLayer encrypted file blob packaging and integrity checks."""

import hashlib
import re
import unittest
from unittest.mock import patch

from app.crypto.file_encryption import (
    MAX_PLAINTEXT_BYTES,
    NONCE_LENGTH_BYTES,
    TAG_LENGTH_BYTES,
)
from app.crypto.file_packaging import (
    BLOB_FORMAT_VERSION,
    HEADER_BYTES,
    MAX_BLOB_BYTES,
    MIN_BLOB_BYTES,
    FilePackagingError,
    PreparedFileArtifact,
    package_encrypted_file,
    parse_encrypted_file_blob,
    verify_file_blob_hash,
)
from app.crypto.file_workflow import (
    EncryptedFilePackage,
    decrypt_file_for_user,
    encrypt_file_for_user,
)
from app.crypto.keys import generate_rsa_keypair


class FilePackagingTests(unittest.TestCase):
    """Verify versioned blob layout, metadata calculation, parsing, and hashing."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.user = generate_rsa_keypair()

    def test_successful_packaging_and_header_layout(self) -> None:
        plaintext = b"VaultLayer packaged artifact payload."
        package = encrypt_file_for_user(plaintext, self.user.public_key_pem)

        artifact = package_encrypted_file(package, len(plaintext))
        self.assertIsInstance(artifact, PreparedFileArtifact)
        self.assertEqual(artifact.blob[0], BLOB_FORMAT_VERSION)
        self.assertEqual(artifact.blob[1:HEADER_BYTES], package.nonce)
        self.assertEqual(artifact.blob[HEADER_BYTES:], package.ciphertext)
        self.assertEqual(artifact.original_size_bytes, len(plaintext))
        self.assertEqual(artifact.encrypted_size_bytes, len(artifact.blob))
        self.assertEqual(
            artifact.encrypted_size_bytes,
            1 + NONCE_LENGTH_BYTES + len(plaintext) + TAG_LENGTH_BYTES,
        )

    def test_wrapped_dek_remains_separate_from_blob(self) -> None:
        plaintext = b"separate key wrapping test"
        package = encrypt_file_for_user(plaintext, self.user.public_key_pem)
        artifact = package_encrypted_file(package, len(plaintext))

        self.assertEqual(artifact.wrapped_dek, package.wrapped_dek)
        self.assertNotIn(package.wrapped_dek, artifact.blob)

    def test_sha256_digest_format_and_verification(self) -> None:
        plaintext = b"digest verification payload"
        package = encrypt_file_for_user(plaintext, self.user.public_key_pem)
        artifact = package_encrypted_file(package, len(plaintext))

        expected = hashlib.sha256(artifact.blob).hexdigest()
        self.assertEqual(artifact.file_hash, expected)
        self.assertRegex(artifact.file_hash, re.compile(r"^[0-9a-f]{64}$"))
        self.assertTrue(verify_file_blob_hash(artifact.blob, artifact.file_hash))

    def test_modified_blob_fails_hash_verification(self) -> None:
        plaintext = b"tamper detection"
        package = encrypt_file_for_user(plaintext, self.user.public_key_pem)
        artifact = package_encrypted_file(package, len(plaintext))

        tampered = bytearray(artifact.blob)
        tampered[-1] ^= 0x01
        self.assertFalse(verify_file_blob_hash(bytes(tampered), artifact.file_hash))

    def test_parse_blob_and_decrypt_roundtrip(self) -> None:
        plaintext = b"end-to-end package parse decrypt"
        package = encrypt_file_for_user(plaintext, self.user.public_key_pem)
        artifact = package_encrypted_file(package, len(plaintext))

        ciphertext, nonce = parse_encrypted_file_blob(artifact.blob)
        self.assertEqual(ciphertext, package.ciphertext)
        self.assertEqual(nonce, package.nonce)

        rebuilt = EncryptedFilePackage(
            ciphertext=ciphertext, nonce=nonce, wrapped_dek=artifact.wrapped_dek
        )
        self.assertEqual(
            decrypt_file_for_user(rebuilt, self.user.private_key_pem), plaintext
        )

    def test_invalid_hash_formats_rejected(self) -> None:
        package = encrypt_file_for_user(b"x", self.user.public_key_pem)
        artifact = package_encrypted_file(package, 1)

        invalid_hashes = (
            "",
            "abc",
            "0" * 63,
            "0" * 65,
            artifact.file_hash.upper(),
            "g" * 64,
            f" {artifact.file_hash}",
            None,
            b"0" * 64,
        )
        for bad_hash in invalid_hashes:
            with self.subTest(bad_hash=repr(bad_hash)):
                with self.assertRaises(FilePackagingError):
                    verify_file_blob_hash(artifact.blob, bad_hash)  # type: ignore[arg-type]

    def test_unsupported_version_and_truncated_blobs_rejected(self) -> None:
        package = encrypt_file_for_user(b"version test", self.user.public_key_pem)
        artifact = package_encrypted_file(package, len(b"version test"))

        bad_version = bytes([0x02]) + artifact.blob[1:]
        with self.assertRaises(FilePackagingError):
            parse_encrypted_file_blob(bad_version)

        for short_blob in (b"", b"\x01", artifact.blob[: MIN_BLOB_BYTES - 1]):
            with self.subTest(length=len(short_blob)):
                with self.assertRaises(FilePackagingError):
                    parse_encrypted_file_blob(short_blob)

    def test_oversized_blob_rejected(self) -> None:
        oversized = bytes([BLOB_FORMAT_VERSION]) + (b"\x00" * MAX_BLOB_BYTES)
        self.assertEqual(len(oversized), MAX_BLOB_BYTES + 1)

        with self.assertRaises(FilePackagingError):
            parse_encrypted_file_blob(oversized)
        with self.assertRaises(FilePackagingError):
            verify_file_blob_hash(oversized, "0" * 64)

    def test_invalid_input_types_rejected(self) -> None:
        package = encrypt_file_for_user(b"abc", self.user.public_key_pem)
        artifact = package_encrypted_file(package, 3)

        for bad_pkg in (None, "pkg", {"blob": artifact.blob}):
            with self.subTest(bad_pkg=type(bad_pkg).__name__):
                with self.assertRaises(FilePackagingError):
                    package_encrypted_file(bad_pkg, 3)  # type: ignore[arg-type]

        for bad_field in (
            ("not-bytes", package.nonce, package.wrapped_dek),
            (package.ciphertext, bytearray(package.nonce), package.wrapped_dek),
            (package.ciphertext, package.nonce, None),
        ):
            with self.assertRaises(FilePackagingError):
                package_encrypted_file(
                    EncryptedFilePackage(*bad_field),  # type: ignore[arg-type]
                    3,
                )

        for bad_blob in (None, "blob", bytearray(artifact.blob), 123):
            with self.subTest(bad_blob=type(bad_blob).__name__):
                with self.assertRaises(FilePackagingError):
                    parse_encrypted_file_blob(bad_blob)  # type: ignore[arg-type]
                with self.assertRaises(FilePackagingError):
                    verify_file_blob_hash(bad_blob, artifact.file_hash)  # type: ignore[arg-type]

    def test_invalid_original_sizes_and_field_lengths_rejected(self) -> None:
        package = encrypt_file_for_user(b"abc", self.user.public_key_pem)

        for bad_size in (-1, MAX_PLAINTEXT_BYTES + 1, 2, 4, True, "3", 3.0):
            with self.subTest(bad_size=repr(bad_size)):
                with self.assertRaises(FilePackagingError):
                    package_encrypted_file(package, bad_size)  # type: ignore[arg-type]

        # Bad nonce length, wrapped DEK length, and truncated ciphertext.
        with self.assertRaises(FilePackagingError):
            package_encrypted_file(
                EncryptedFilePackage(package.ciphertext, b"\x00" * 11, package.wrapped_dek),
                3,
            )
        with self.assertRaises(FilePackagingError):
            package_encrypted_file(
                EncryptedFilePackage(package.ciphertext, package.nonce, b"\x00" * 128),
                3,
            )
        with self.assertRaises(FilePackagingError):
            package_encrypted_file(
                EncryptedFilePackage(b"\x00" * 15, package.nonce, package.wrapped_dek),
                0,
            )

    def test_empty_plaintext_file_packaging(self) -> None:
        package = encrypt_file_for_user(b"", self.user.public_key_pem)
        artifact = package_encrypted_file(package, 0)

        self.assertEqual(artifact.original_size_bytes, 0)
        self.assertEqual(artifact.encrypted_size_bytes, MIN_BLOB_BYTES)
        self.assertTrue(verify_file_blob_hash(artifact.blob, artifact.file_hash))
        ciphertext, nonce = parse_encrypted_file_blob(artifact.blob)
        self.assertEqual(len(ciphertext), TAG_LENGTH_BYTES)
        self.assertEqual(nonce, package.nonce)

    def test_maximum_allowed_file_size_packaging(self) -> None:
        plaintext = b"\x5a" * MAX_PLAINTEXT_BYTES
        package = encrypt_file_for_user(plaintext, self.user.public_key_pem)
        artifact = package_encrypted_file(package, MAX_PLAINTEXT_BYTES)

        self.assertEqual(artifact.original_size_bytes, MAX_PLAINTEXT_BYTES)
        self.assertEqual(artifact.encrypted_size_bytes, MAX_BLOB_BYTES)
        self.assertTrue(verify_file_blob_hash(artifact.blob, artifact.file_hash))
        ciphertext, nonce = parse_encrypted_file_blob(artifact.blob)
        self.assertEqual(ciphertext, package.ciphertext)
        self.assertEqual(nonce, package.nonce)

    def test_resource_errors_handled_safely_and_repr_redacted(self) -> None:
        package = encrypt_file_for_user(b"resource check", self.user.public_key_pem)
        artifact = package_encrypted_file(package, len(b"resource check"))

        for exc in (OSError("backend error"), MemoryError("oom")):
            with self.subTest(stage="package", exc=type(exc).__name__):
                with patch(
                    "app.crypto.file_packaging.hashlib.sha256",
                    side_effect=exc,
                ):
                    with self.assertRaises(FilePackagingError) as ctx:
                        package_encrypted_file(package, len(b"resource check"))
                    self.assertIsNone(ctx.exception.__cause__)

            with self.subTest(stage="verify", exc=type(exc).__name__):
                with patch(
                    "app.crypto.file_packaging.hashlib.sha256",
                    side_effect=exc,
                ):
                    with self.assertRaises(FilePackagingError) as ctx:
                        verify_file_blob_hash(artifact.blob, artifact.file_hash)
                    self.assertIsNone(ctx.exception.__cause__)

        rendered = repr(artifact)
        self.assertIn("bytes>", rendered)
        self.assertNotIn(artifact.wrapped_dek.hex(), rendered)


if __name__ == "__main__":
    unittest.main()
