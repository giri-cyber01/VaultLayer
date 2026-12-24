"""End-to-end integration tests across all VaultLayer cryptographic modules.

Exercises the approved modules together without duplicating crypto logic:
    passwords, keys, private_key_protection, key_wrapping, file_encryption,
    file_workflow, file_packaging, filename_encryption, secure_file_workflow.
"""

import hashlib
import unittest

from app.crypto.file_encryption import (
    DEK_LENGTH_BYTES,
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
from app.crypto.passwords import hash_password, verify_password
from app.crypto.private_key_protection import (
    PrivateKeyDecryptionError,
    decrypt_private_key,
    encrypt_private_key,
)
from app.crypto.secure_file_workflow import (
    PreparedSecureFile,
    SecureFileWorkflowError,
    prepare_secure_file,
)


class CryptoIntegrationTests(unittest.TestCase):
    """Verify combined behavior and security boundaries across app/crypto/."""

    @classmethod
    def setUpClass(cls) -> None:
        # Simulate two independent users with password-protected RSA-2048 keys.
        cls.alice_password = "Alice-Integration-Passphrase!2026"
        cls.bob_password = "Bob-Integration-Passphrase!2026"

        cls.alice_pw_hash = hash_password(cls.alice_password)
        cls.alice_keys = generate_rsa_keypair()
        cls.alice_encrypted_priv = encrypt_private_key(
            cls.alice_keys.private_key_pem, cls.alice_password
        )

        cls.bob_keys = generate_rsa_keypair()
        cls.bob_encrypted_priv = encrypt_private_key(
            cls.bob_keys.private_key_pem, cls.bob_password
        )

    def _alice_unlocked_private_key(self) -> bytes:
        self.assertTrue(verify_password(self.alice_password, self.alice_pw_hash))
        return decrypt_private_key(self.alice_encrypted_priv, self.alice_password)

    def _bob_unlocked_private_key(self) -> bytes:
        return decrypt_private_key(self.bob_encrypted_priv, self.bob_password)

    def test_01_and_02_complete_roundtrip_with_single_unwrapped_dek(self) -> None:
        plaintext = b"VaultLayer integration document content.\x00\x01\xfe\xff"
        filename = "Integration Report — 2026 (final).pdf"

        artifact = prepare_secure_file(
            plaintext, filename, self.alice_keys.public_key_pem
        )
        self.assertIsInstance(artifact, PreparedSecureFile)

        # Unlock Alice's RSA private key using her password (never stored plaintext).
        alice_priv = self._alice_unlocked_private_key()
        self.assertTrue(verify_file_blob_hash(artifact.blob, artifact.file_hash))

        ciphertext, file_nonce = parse_encrypted_file_blob(artifact.blob)
        dek = unwrap_dek(artifact.wrapped_dek, alice_priv)
        self.assertEqual(len(dek), DEK_LENGTH_BYTES)

        # Both file content and filename decrypt under the exact same unwrapped DEK.
        self.assertEqual(decrypt_file_data(ciphertext, file_nonce, dek), plaintext)
        self.assertEqual(
            decrypt_filename(
                artifact.encrypted_filename, artifact.encrypted_filename_nonce, dek
            ),
            filename,
        )

    def test_03_wrong_recipient_private_key_rejected(self) -> None:
        artifact = prepare_secure_file(
            b"alice only data", "private.txt", self.alice_keys.public_key_pem
        )
        bob_priv = self._bob_unlocked_private_key()

        with self.assertRaises(DEKWrappingError) as ctx:
            unwrap_dek(artifact.wrapped_dek, bob_priv)
        self.assertIsNone(ctx.exception.__cause__)

        # Wrong password cannot unlock Alice's private key either.
        with self.assertRaises(PrivateKeyDecryptionError):
            decrypt_private_key(self.alice_encrypted_priv, "wrong-password")

    def test_04_modified_file_ciphertext_rejected_by_aes_gcm(self) -> None:
        artifact = prepare_secure_file(
            b"authenticated file payload", "auth.bin", self.alice_keys.public_key_pem
        )
        alice_priv = self._alice_unlocked_private_key()
        dek = unwrap_dek(artifact.wrapped_dek, alice_priv)

        tampered_blob = bytearray(artifact.blob)
        tampered_blob[HEADER_BYTES] ^= 0x01
        tampered_ct, file_nonce = parse_encrypted_file_blob(bytes(tampered_blob))

        with self.assertRaises(FileEncryptionError) as ctx:
            decrypt_file_data(tampered_ct, file_nonce, dek)
        self.assertIsNone(ctx.exception.__cause__)

    def test_05_modified_filename_ciphertext_rejected(self) -> None:
        artifact = prepare_secure_file(
            b"payload", "secret.docx", self.alice_keys.public_key_pem
        )
        dek = unwrap_dek(artifact.wrapped_dek, self._alice_unlocked_private_key())

        tampered_name = bytearray(artifact.encrypted_filename)
        tampered_name[0] ^= 0x01
        with self.assertRaises(FilenameEncryptionError) as ctx:
            decrypt_filename(
                bytes(tampered_name), artifact.encrypted_filename_nonce, dek
            )
        self.assertIsNone(ctx.exception.__cause__)

    def test_06_modified_filename_nonce_rejected(self) -> None:
        artifact = prepare_secure_file(
            b"payload", "nonce-check.txt", self.alice_keys.public_key_pem
        )
        dek = unwrap_dek(artifact.wrapped_dek, self._alice_unlocked_private_key())

        tampered_nonce = bytearray(artifact.encrypted_filename_nonce)
        tampered_nonce[-1] ^= 0x80
        with self.assertRaises(FilenameEncryptionError) as ctx:
            decrypt_filename(
                artifact.encrypted_filename, bytes(tampered_nonce), dek
            )
        self.assertIsNone(ctx.exception.__cause__)

    def test_07_blob_hash_mismatch_detected(self) -> None:
        artifact = prepare_secure_file(
            b"hash check payload", "hash.bin", self.alice_keys.public_key_pem
        )
        self.assertEqual(
            artifact.file_hash, hashlib.sha256(artifact.blob).hexdigest()
        )

        tampered_blob = bytearray(artifact.blob)
        tampered_blob[-1] ^= 0x01
        self.assertFalse(verify_file_blob_hash(bytes(tampered_blob), artifact.file_hash))

    def test_08_successful_empty_file_processing(self) -> None:
        artifact = prepare_secure_file(
            b"", "empty.txt", self.alice_keys.public_key_pem
        )
        self.assertEqual(artifact.original_size_bytes, 0)
        self.assertEqual(artifact.encrypted_size_bytes, MIN_BLOB_BYTES)
        self.assertTrue(verify_file_blob_hash(artifact.blob, artifact.file_hash))

        ciphertext, file_nonce = parse_encrypted_file_blob(artifact.blob)
        self.assertEqual(len(ciphertext), TAG_LENGTH_BYTES)
        dek = unwrap_dek(artifact.wrapped_dek, self._alice_unlocked_private_key())
        self.assertEqual(decrypt_file_data(ciphertext, file_nonce, dek), b"")
        self.assertEqual(
            decrypt_filename(
                artifact.encrypted_filename, artifact.encrypted_filename_nonce, dek
            ),
            "empty.txt",
        )

    def test_09_successful_maximum_5_mib_file_processing(self) -> None:
        plaintext = b"\x7e" * MAX_PLAINTEXT_BYTES
        artifact = prepare_secure_file(
            plaintext, "max-5mib.bin", self.alice_keys.public_key_pem
        )
        self.assertEqual(artifact.original_size_bytes, MAX_PLAINTEXT_BYTES)
        self.assertEqual(artifact.encrypted_size_bytes, MAX_BLOB_BYTES)
        self.assertTrue(verify_file_blob_hash(artifact.blob, artifact.file_hash))

        ciphertext, file_nonce = parse_encrypted_file_blob(artifact.blob)
        dek = unwrap_dek(artifact.wrapped_dek, self._alice_unlocked_private_key())
        self.assertEqual(decrypt_file_data(ciphertext, file_nonce, dek), plaintext)
        self.assertEqual(
            decrypt_filename(
                artifact.encrypted_filename, artifact.encrypted_filename_nonce, dek
            ),
            "max-5mib.bin",
        )

    def test_10_different_nonces_for_file_content_and_filename(self) -> None:
        artifact = prepare_secure_file(
            b"nonce separation", "separate.txt", self.alice_keys.public_key_pem
        )
        _ct, file_nonce = parse_encrypted_file_blob(artifact.blob)
        self.assertEqual(len(file_nonce), NONCE_LENGTH_BYTES)
        self.assertEqual(len(artifact.encrypted_filename_nonce), NONCE_LENGTH_BYTES)
        self.assertNotEqual(file_nonce, artifact.encrypted_filename_nonce)

    def test_11_invalid_filename_rejected(self) -> None:
        for bad_name in ("", ".", "..", "../escape.txt", "dir\\file", "nul\x00.txt", "x" * 256):
            with self.subTest(bad_name=repr(bad_name)):
                with self.assertRaises(SecureFileWorkflowError):
                    prepare_secure_file(
                        b"data", bad_name, self.alice_keys.public_key_pem
                    )

    def test_12_invalid_public_key_rejected(self) -> None:
        for bad_key in (b"", b"not-a-pem", self.alice_keys.private_key_pem):
            with self.subTest(bad_key_len=len(bad_key)):
                with self.assertRaises(SecureFileWorkflowError):
                    prepare_secure_file(b"data", "valid.txt", bad_key)

    def test_13_wrapped_dek_integrity_and_length_checks(self) -> None:
        artifact = prepare_secure_file(
            b"dek check", "dek.txt", self.alice_keys.public_key_pem
        )
        alice_priv = self._alice_unlocked_private_key()
        self.assertEqual(len(artifact.wrapped_dek), WRAPPED_DEK_LENGTH_BYTES)

        with self.assertRaises(DEKWrappingError):
            unwrap_dek(artifact.wrapped_dek[:-1], alice_priv)
        with self.assertRaises(DEKWrappingError):
            unwrap_dek(artifact.wrapped_dek + b"\x00", alice_priv)

        tampered_wrapped = bytearray(artifact.wrapped_dek)
        tampered_wrapped[10] ^= 0x40
        with self.assertRaises(DEKWrappingError):
            unwrap_dek(bytes(tampered_wrapped), alice_priv)

    def test_14_unsupported_blob_version_rejected(self) -> None:
        artifact = prepare_secure_file(
            b"version check", "ver.txt", self.alice_keys.public_key_pem
        )
        self.assertEqual(artifact.blob[0], BLOB_FORMAT_VERSION)

        bad_version_blob = bytes([0x02]) + artifact.blob[1:]
        with self.assertRaises(FilePackagingError):
            parse_encrypted_file_blob(bad_version_blob)

    def test_15_no_plaintext_filename_content_or_raw_dek_in_artifacts(self) -> None:
        plaintext = b"UNIQUE-PLAINTEXT-BODY-CONTENT-98765"
        filename = "unique-secret-filename-12345.pdf"
        artifact = prepare_secure_file(
            plaintext, filename, self.alice_keys.public_key_pem
        )
        dek = unwrap_dek(artifact.wrapped_dek, self._alice_unlocked_private_key())

        self.assertNotIn(filename.encode("utf-8"), artifact.encrypted_filename)
        self.assertNotIn(filename.encode("utf-8"), artifact.blob)
        self.assertNotIn(plaintext, artifact.blob)
        self.assertNotIn(dek, artifact.blob)
        self.assertNotIn(dek, artifact.wrapped_dek)
        self.assertNotIn(dek, artifact.encrypted_filename)

        # Cross-domain separation: file ciphertext cannot decrypt as a filename.
        ciphertext, file_nonce = parse_encrypted_file_blob(artifact.blob)
        with self.assertRaises(FilenameEncryptionError):
            decrypt_filename(ciphertext, file_nonce, dek)

    def test_16_sensitive_data_redacted_in_repr(self) -> None:
        artifact = prepare_secure_file(
            b"sensitive body", "classified-name.txt", self.alice_keys.public_key_pem
        )
        rendered_artifact = repr(artifact)
        rendered_keys = repr(self.alice_keys)

        self.assertIn("bytes>", rendered_artifact)
        self.assertNotIn("classified-name.txt", rendered_artifact)
        self.assertNotIn(artifact.wrapped_dek.hex(), rendered_artifact)
        self.assertNotIn(artifact.encrypted_filename.hex(), rendered_artifact)
        self.assertNotIn(artifact.encrypted_filename_nonce.hex(), rendered_artifact)

        self.assertIn("<REDACTED>", rendered_keys)
        self.assertNotIn("BEGIN PRIVATE KEY", rendered_keys)


if __name__ == "__main__":
    unittest.main()
