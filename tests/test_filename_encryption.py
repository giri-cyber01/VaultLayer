"""Unit tests for VaultLayer AES-256-GCM encrypted filename protection."""

import secrets
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto.filename_encryption import (
    DEK_LENGTH_BYTES,
    FILENAME_AAD,
    MAX_ENCRYPTED_FILENAME_BYTES,
    MAX_FILENAME_UTF8_BYTES,
    MIN_ENCRYPTED_FILENAME_BYTES,
    NONCE_LENGTH_BYTES,
    TAG_LENGTH_BYTES,
    FilenameEncryptionError,
    decrypt_filename,
    encrypt_filename,
)


class FilenameEncryptionTests(unittest.TestCase):
    """Verify AES-256-GCM filename encryption, domain separation, and validation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.dek = secrets.token_bytes(DEK_LENGTH_BYTES)

    def test_ascii_filename_roundtrip(self) -> None:
        name = "report_2026.pdf"
        enc, nonce = encrypt_filename(name, self.dek)
        self.assertIsInstance(enc, bytes)
        self.assertIsInstance(nonce, bytes)
        self.assertEqual(len(nonce), NONCE_LENGTH_BYTES)
        self.assertEqual(len(enc), len(name.encode("utf-8")) + TAG_LENGTH_BYTES)
        self.assertNotIn(name.encode("utf-8"), enc)
        self.assertEqual(decrypt_filename(enc, nonce, self.dek), name)

    def test_unicode_filename_roundtrip(self) -> None:
        name = "документ_秘密_🔐_résumé.txt"
        enc, nonce = encrypt_filename(name, self.dek)
        self.assertEqual(decrypt_filename(enc, nonce, self.dek), name)

    def test_spaces_and_permitted_punctuation_roundtrip(self) -> None:
        name = "My Project Notes (v2) - final [2026].tar.gz"
        enc, nonce = encrypt_filename(name, self.dek)
        self.assertEqual(decrypt_filename(enc, nonce, self.dek), name)

    def test_repeated_encryption_uses_distinct_nonces(self) -> None:
        name = "same-file.txt"
        enc1, nonce1 = encrypt_filename(name, self.dek)
        enc2, nonce2 = encrypt_filename(name, self.dek)
        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(enc1, enc2)
        self.assertEqual(decrypt_filename(enc1, nonce1, self.dek), name)
        self.assertEqual(decrypt_filename(enc2, nonce2, self.dek), name)

    def test_empty_dot_and_dotdot_rejected(self) -> None:
        for bad_name in ("", ".", ".."):
            with self.subTest(bad_name=repr(bad_name)):
                with self.assertRaises(FilenameEncryptionError):
                    encrypt_filename(bad_name, self.dek)

    def test_path_separators_null_and_control_chars_rejected(self) -> None:
        invalid_names = (
            "dir/file.txt",
            "dir\\file.txt",
            "../secret.txt",
            "bad\x00name.txt",
            "bad\nname.txt",
            "bad\rname.txt",
            "bad\tname.txt",
            "bad\x1fname.txt",
            "bad\x7fname.txt",
            "bad\x85name.txt",  # C1 Unicode control character
        )
        for bad_name in invalid_names:
            with self.subTest(bad_name=repr(bad_name)):
                with self.assertRaises(FilenameEncryptionError):
                    encrypt_filename(bad_name, self.dek)

    def test_filename_utf8_byte_length_limit(self) -> None:
        exact_max = "a" * MAX_FILENAME_UTF8_BYTES
        enc, nonce = encrypt_filename(exact_max, self.dek)
        self.assertEqual(len(enc), MAX_ENCRYPTED_FILENAME_BYTES)
        self.assertEqual(decrypt_filename(enc, nonce, self.dek), exact_max)

        one_over = "a" * (MAX_FILENAME_UTF8_BYTES + 1)
        with self.assertRaises(FilenameEncryptionError):
            encrypt_filename(one_over, self.dek)

        # Multi-byte UTF-8: 64 * 4 bytes = 256 bytes > 255 bytes.
        emoji_over = "🔐" * 64
        with self.assertRaises(FilenameEncryptionError):
            encrypt_filename(emoji_over, self.dek)

    def test_invalid_dek_and_nonce_lengths_rejected(self) -> None:
        enc, nonce = encrypt_filename("valid.txt", self.dek)

        for bad_dek in (b"", b"\x00" * 16, b"\x00" * 31, b"\x00" * 33):
            with self.subTest(dek_len=len(bad_dek)):
                with self.assertRaises(FilenameEncryptionError):
                    encrypt_filename("valid.txt", bad_dek)
                with self.assertRaises(FilenameEncryptionError):
                    decrypt_filename(enc, nonce, bad_dek)

        for bad_nonce in (b"", b"\x00" * 11, b"\x00" * 13, b"\x00" * 16):
            with self.subTest(nonce_len=len(bad_nonce)):
                with self.assertRaises(FilenameEncryptionError):
                    decrypt_filename(enc, bad_nonce, self.dek)

    def test_wrong_dek_modified_ciphertext_and_modified_nonce_rejected(self) -> None:
        enc, nonce = encrypt_filename("secret.doc", self.dek)
        wrong_dek = secrets.token_bytes(DEK_LENGTH_BYTES)

        with self.assertRaises(FilenameEncryptionError) as ctx:
            decrypt_filename(enc, nonce, wrong_dek)
        self.assertIsNone(ctx.exception.__cause__)

        tampered_ct = bytearray(enc)
        tampered_ct[0] ^= 0x01
        with self.assertRaises(FilenameEncryptionError) as ctx:
            decrypt_filename(bytes(tampered_ct), nonce, self.dek)
        self.assertIsNone(ctx.exception.__cause__)

        tampered_nonce = bytearray(nonce)
        tampered_nonce[-1] ^= 0x80
        with self.assertRaises(FilenameEncryptionError) as ctx:
            decrypt_filename(enc, bytes(tampered_nonce), self.dek)
        self.assertIsNone(ctx.exception.__cause__)

    def test_domain_separation_aad_rejects_ciphertext_without_aad(self) -> None:
        nonce = secrets.token_bytes(NONCE_LENGTH_BYTES)
        no_aad_ct = AESGCM(self.dek).encrypt(nonce, b"valid.txt", None)
        with self.assertRaises(FilenameEncryptionError):
            decrypt_filename(no_aad_ct, nonce, self.dek)

    def test_invalid_utf8_and_invalid_rules_after_authenticated_decrypt_rejected(self) -> None:
        nonce = secrets.token_bytes(NONCE_LENGTH_BYTES)
        bad_utf8_ct = AESGCM(self.dek).encrypt(nonce, b"\xff\xfe\xfd", FILENAME_AAD)
        with self.assertRaises(FilenameEncryptionError) as ctx:
            decrypt_filename(bad_utf8_ct, nonce, self.dek)
        self.assertIsNone(ctx.exception.__cause__)

        # Valid UTF-8 but violates filename rules (path separator).
        bad_name_ct = AESGCM(self.dek).encrypt(nonce, b"../escape.txt", FILENAME_AAD)
        with self.assertRaises(FilenameEncryptionError):
            decrypt_filename(bad_name_ct, nonce, self.dek)

    def test_invalid_ciphertext_lengths_and_input_types_rejected(self) -> None:
        enc, nonce = encrypt_filename("ok.txt", self.dek)

        for bad_ct in (
            b"",
            b"\x00" * (MIN_ENCRYPTED_FILENAME_BYTES - 1),
            b"\x00" * (MAX_ENCRYPTED_FILENAME_BYTES + 1),
        ):
            with self.subTest(ct_len=len(bad_ct)):
                with self.assertRaises(FilenameEncryptionError):
                    decrypt_filename(bad_ct, nonce, self.dek)

        for bad_name in (None, b"bytes.txt", 123, ["a.txt"]):
            with self.assertRaises(FilenameEncryptionError):
                encrypt_filename(bad_name, self.dek)  # type: ignore[arg-type]

        for bad_bytes in (None, "str", 123, bytearray(self.dek)):
            with self.assertRaises(FilenameEncryptionError):
                encrypt_filename("ok.txt", bad_bytes)  # type: ignore[arg-type]
            with self.assertRaises(FilenameEncryptionError):
                decrypt_filename(bad_bytes, nonce, self.dek)  # type: ignore[arg-type]
            with self.assertRaises(FilenameEncryptionError):
                decrypt_filename(enc, bad_bytes, self.dek)  # type: ignore[arg-type]
            with self.assertRaises(FilenameEncryptionError):
                decrypt_filename(enc, nonce, bad_bytes)  # type: ignore[arg-type]

    def test_resource_errors_handled_safely(self) -> None:
        enc, nonce = encrypt_filename("resource.txt", self.dek)

        for exc in (OSError("backend error"), MemoryError("oom")):
            with self.subTest(stage="encrypt", exc=type(exc).__name__):
                with patch(
                    "app.crypto.filename_encryption.AESGCM.encrypt",
                    side_effect=exc,
                ):
                    with self.assertRaises(FilenameEncryptionError) as ctx:
                        encrypt_filename("resource.txt", self.dek)
                    self.assertIsNone(ctx.exception.__cause__)

            with self.subTest(stage="decrypt", exc=type(exc).__name__):
                with patch(
                    "app.crypto.filename_encryption.AESGCM.decrypt",
                    side_effect=exc,
                ):
                    with self.assertRaises(FilenameEncryptionError) as ctx:
                        decrypt_filename(enc, nonce, self.dek)
                    self.assertIsNone(ctx.exception.__cause__)


if __name__ == "__main__":
    unittest.main()
