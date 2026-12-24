"""Unit tests for VaultLayer AES-256-GCM file encryption and decryption."""

import unittest
from unittest.mock import patch

from app.crypto.file_encryption import (
    DEK_LENGTH_BYTES,
    MAX_PLAINTEXT_BYTES,
    NONCE_LENGTH_BYTES,
    TAG_LENGTH_BYTES,
    FileEncryptionError,
    decrypt_file_data,
    encrypt_file_data,
    generate_file_dek,
)


class FileEncryptionTests(unittest.TestCase):
    """Verify AES-256-GCM DEK generation, round-trip, tamper checks, and bounds."""

    def test_generate_file_dek_returns_32_random_bytes(self) -> None:
        dek1 = generate_file_dek()
        dek2 = generate_file_dek()
        self.assertIsInstance(dek1, bytes)
        self.assertEqual(len(dek1), DEK_LENGTH_BYTES)
        self.assertEqual(len(dek2), DEK_LENGTH_BYTES)
        self.assertNotEqual(dek1, dek2)

    def test_encrypt_and_decrypt_roundtrip(self) -> None:
        dek = generate_file_dek()
        plaintext = b"VaultLayer confidential test payload.\nLine 2.\x00\xff"
        ciphertext, nonce = encrypt_file_data(plaintext, dek)

        self.assertIsInstance(ciphertext, bytes)
        self.assertIsInstance(nonce, bytes)
        self.assertEqual(len(nonce), NONCE_LENGTH_BYTES)
        self.assertEqual(len(ciphertext), len(plaintext) + TAG_LENGTH_BYTES)
        self.assertNotIn(plaintext, ciphertext)

        recovered = decrypt_file_data(ciphertext, nonce, dek)
        self.assertEqual(recovered, plaintext)

    def test_repeated_encryptions_use_distinct_nonces_and_ciphertexts(self) -> None:
        dek = generate_file_dek()
        plaintext = b"identical plaintext repeated"
        ct1, nonce1 = encrypt_file_data(plaintext, dek)
        ct2, nonce2 = encrypt_file_data(plaintext, dek)

        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(decrypt_file_data(ct1, nonce1, dek), plaintext)
        self.assertEqual(decrypt_file_data(ct2, nonce2, dek), plaintext)

    def test_empty_plaintext_encrypt_and_decrypt(self) -> None:
        dek = generate_file_dek()
        ciphertext, nonce = encrypt_file_data(b"", dek)

        self.assertEqual(len(nonce), NONCE_LENGTH_BYTES)
        self.assertEqual(len(ciphertext), TAG_LENGTH_BYTES)
        self.assertEqual(decrypt_file_data(ciphertext, nonce, dek), b"")

    def test_incorrect_dek_length_rejected(self) -> None:
        valid_dek = generate_file_dek()
        ciphertext, nonce = encrypt_file_data(b"data", valid_dek)

        for bad_dek in (b"", b"\x00" * 16, b"\x00" * 31, b"\x00" * 33, b"\x00" * 64):
            with self.subTest(length=len(bad_dek)):
                with self.assertRaises(FileEncryptionError):
                    encrypt_file_data(b"data", bad_dek)
                with self.assertRaises(FileEncryptionError):
                    decrypt_file_data(ciphertext, nonce, bad_dek)

    def test_incorrect_nonce_length_rejected(self) -> None:
        dek = generate_file_dek()
        ciphertext, _nonce = encrypt_file_data(b"data", dek)

        for bad_nonce in (b"", b"\x00" * 11, b"\x00" * 13, b"\x00" * 16):
            with self.subTest(length=len(bad_nonce)):
                with self.assertRaises(FileEncryptionError):
                    decrypt_file_data(ciphertext, bad_nonce, dek)

    def test_incorrect_input_types_rejected(self) -> None:
        dek = generate_file_dek()
        ciphertext, nonce = encrypt_file_data(b"data", dek)

        for bad in (None, "text", 123, bytearray(b"data"), ["x"]):
            with self.subTest(bad_type=type(bad).__name__):
                with self.assertRaises(FileEncryptionError):
                    encrypt_file_data(bad, dek)  # type: ignore[arg-type]
                with self.assertRaises(FileEncryptionError):
                    encrypt_file_data(b"data", bad)  # type: ignore[arg-type]
                with self.assertRaises(FileEncryptionError):
                    decrypt_file_data(bad, nonce, dek)  # type: ignore[arg-type]
                with self.assertRaises(FileEncryptionError):
                    decrypt_file_data(ciphertext, bad, dek)  # type: ignore[arg-type]
                with self.assertRaises(FileEncryptionError):
                    decrypt_file_data(ciphertext, nonce, bad)  # type: ignore[arg-type]

    def test_modified_ciphertext_fails_authentication(self) -> None:
        dek = generate_file_dek()
        ciphertext, nonce = encrypt_file_data(b"integrity check payload", dek)

        tampered_body = bytearray(ciphertext)
        tampered_body[0] ^= 0x01
        with self.assertRaises(FileEncryptionError) as ctx:
            decrypt_file_data(bytes(tampered_body), nonce, dek)
        self.assertIsNone(ctx.exception.__cause__)

        tampered_tag = bytearray(ciphertext)
        tampered_tag[-1] ^= 0x80
        with self.assertRaises(FileEncryptionError):
            decrypt_file_data(bytes(tampered_tag), nonce, dek)

    def test_modified_nonce_fails_authentication(self) -> None:
        dek = generate_file_dek()
        ciphertext, nonce = encrypt_file_data(b"nonce check payload", dek)

        tampered_nonce = bytearray(nonce)
        tampered_nonce[0] ^= 0x01
        with self.assertRaises(FileEncryptionError) as ctx:
            decrypt_file_data(ciphertext, bytes(tampered_nonce), dek)
        self.assertIsNone(ctx.exception.__cause__)

    def test_wrong_dek_fails_authentication(self) -> None:
        dek1 = generate_file_dek()
        dek2 = generate_file_dek()
        ciphertext, nonce = encrypt_file_data(b"wrong key payload", dek1)

        with self.assertRaises(FileEncryptionError) as ctx:
            decrypt_file_data(ciphertext, nonce, dek2)
        self.assertIsNone(ctx.exception.__cause__)

    def test_empty_and_malformed_ciphertext_rejected(self) -> None:
        dek = generate_file_dek()
        _ct, nonce = encrypt_file_data(b"data", dek)

        for bad_ct in (b"", b"\x00", b"\x00" * (TAG_LENGTH_BYTES - 1)):
            with self.subTest(length=len(bad_ct)):
                with self.assertRaises(FileEncryptionError):
                    decrypt_file_data(bad_ct, nonce, dek)

    def test_oversized_plaintext_and_ciphertext_rejected(self) -> None:
        dek = generate_file_dek()
        _ct, nonce = encrypt_file_data(b"data", dek)

        with self.assertRaises(FileEncryptionError):
            encrypt_file_data(b"\x00" * (MAX_PLAINTEXT_BYTES + 1), dek)

        oversized_ct = b"\x00" * (MAX_PLAINTEXT_BYTES + TAG_LENGTH_BYTES + 1)
        with self.assertRaises(FileEncryptionError):
            decrypt_file_data(oversized_ct, nonce, dek)

    def test_resource_errors_handled_safely(self) -> None:
        dek = generate_file_dek()
        ciphertext, nonce = encrypt_file_data(b"resource check", dek)

        for exc in (OSError("rng error"), MemoryError("oom")):
            with self.subTest(stage="generate_dek", exc=type(exc).__name__):
                with patch(
                    "app.crypto.file_encryption.secrets.token_bytes",
                    side_effect=exc,
                ):
                    with self.assertRaises(FileEncryptionError) as ctx:
                        generate_file_dek()
                    self.assertIsNone(ctx.exception.__cause__)

            with self.subTest(stage="encrypt", exc=type(exc).__name__):
                with patch(
                    "app.crypto.file_encryption.AESGCM.encrypt",
                    side_effect=exc,
                ):
                    with self.assertRaises(FileEncryptionError) as ctx:
                        encrypt_file_data(b"hello", dek)
                    self.assertIsNone(ctx.exception.__cause__)

            with self.subTest(stage="decrypt", exc=type(exc).__name__):
                with patch(
                    "app.crypto.file_encryption.AESGCM.decrypt",
                    side_effect=exc,
                ):
                    with self.assertRaises(FileEncryptionError) as ctx:
                        decrypt_file_data(ciphertext, nonce, dek)
                    self.assertIsNone(ctx.exception.__cause__)


if __name__ == "__main__":
    unittest.main()
