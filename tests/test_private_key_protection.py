"""Unit tests for VaultLayer password-based RSA private-key protection."""

import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization

from app.crypto.keys import generate_rsa_keypair
from app.crypto.private_key_protection import (
    FORMAT_VERSION,
    GCM_NONCE_BYTES,
    HEADER_BYTES,
    MAX_ENCRYPTED_DATA_BYTES,
    MAX_PASSWORD_BYTES,
    MAX_PRIVATE_KEY_PEM_BYTES,
    MIN_ENCRYPTED_DATA_BYTES,
    SCRYPT_SALT_BYTES,
    PrivateKeyDecryptionError,
    decrypt_private_key,
    encrypt_private_key,
)


class PrivateKeyProtectionTests(unittest.TestCase):
    """Verify AES-256-GCM + scrypt wrapping, tamper detection, and input bounds."""

    @classmethod
    def setUpClass(cls) -> None:
        # Keep generated RSA key strictly in memory across tests in this class.
        cls.keypair = generate_rsa_keypair()
        cls.password = "VaultLayer-Strong-Passphrase!2026"

    def test_encrypt_and_decrypt_rsa_private_key_roundtrip(self) -> None:
        encrypted = encrypt_private_key(self.keypair.private_key_pem, self.password)
        self.assertIsInstance(encrypted, bytes)
        self.assertEqual(encrypted[0], FORMAT_VERSION)
        self.assertGreaterEqual(len(encrypted), MIN_ENCRYPTED_DATA_BYTES)

        decrypted = decrypt_private_key(encrypted, self.password)
        self.assertEqual(decrypted, self.keypair.private_key_pem)

        loaded = serialization.load_pem_private_key(decrypted, password=None)
        self.assertEqual(loaded.key_size, 2048)

    def test_repeated_encryptions_use_distinct_salt_nonce_and_ciphertext(self) -> None:
        e1 = encrypt_private_key(self.keypair.private_key_pem, self.password)
        e2 = encrypt_private_key(self.keypair.private_key_pem, self.password)

        self.assertNotEqual(e1, e2)
        salt1, salt2 = e1[1 : 1 + SCRYPT_SALT_BYTES], e2[1 : 1 + SCRYPT_SALT_BYTES]
        nonce_start = 1 + SCRYPT_SALT_BYTES
        nonce1 = e1[nonce_start : nonce_start + GCM_NONCE_BYTES]
        nonce2 = e2[nonce_start : nonce_start + GCM_NONCE_BYTES]
        ct1, ct2 = e1[HEADER_BYTES:], e2[HEADER_BYTES:]

        self.assertNotEqual(salt1, salt2)
        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(ct1, ct2)

    def test_wrong_password_fails_safely(self) -> None:
        encrypted = encrypt_private_key(self.keypair.private_key_pem, self.password)
        with self.assertRaises(PrivateKeyDecryptionError) as ctx:
            decrypt_private_key(encrypted, "wrong-passphrase-123")
        self.assertNotIn(self.password, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_modified_ciphertext_fails_authentication(self) -> None:
        encrypted = bytearray(
            encrypt_private_key(self.keypair.private_key_pem, self.password)
        )
        encrypted[HEADER_BYTES] ^= 0x01
        with self.assertRaises(PrivateKeyDecryptionError):
            decrypt_private_key(bytes(encrypted), self.password)

    def test_modified_auth_tag_fails_authentication(self) -> None:
        encrypted = bytearray(
            encrypt_private_key(self.keypair.private_key_pem, self.password)
        )
        encrypted[-1] ^= 0x80
        with self.assertRaises(PrivateKeyDecryptionError):
            decrypt_private_key(bytes(encrypted), self.password)

    def test_modified_nonce_fails_authentication(self) -> None:
        encrypted = bytearray(
            encrypt_private_key(self.keypair.private_key_pem, self.password)
        )
        nonce_index = 1 + SCRYPT_SALT_BYTES
        encrypted[nonce_index] ^= 0x01
        with self.assertRaises(PrivateKeyDecryptionError):
            decrypt_private_key(bytes(encrypted), self.password)

    def test_modified_salt_fails_authentication(self) -> None:
        encrypted = bytearray(
            encrypt_private_key(self.keypair.private_key_pem, self.password)
        )
        encrypted[1] ^= 0x01
        with self.assertRaises(PrivateKeyDecryptionError):
            decrypt_private_key(bytes(encrypted), self.password)

    def test_malformed_and_unsupported_versions_rejected_before_scrypt(self) -> None:
        valid = encrypt_private_key(self.keypair.private_key_pem, self.password)
        bad_version = bytes([0x02]) + valid[1:]
        too_short = valid[: MIN_ENCRYPTED_DATA_BYTES - 1]

        with patch("app.crypto.private_key_protection.hashlib.scrypt") as mock_scrypt:
            with self.assertRaises(ValueError):
                decrypt_private_key(bad_version, self.password)
            with self.assertRaises(ValueError):
                decrypt_private_key(too_short, self.password)
            with self.assertRaises(ValueError):
                decrypt_private_key(b"", self.password)
            mock_scrypt.assert_not_called()

    def test_oversized_serialized_data_rejected_before_scrypt(self) -> None:
        oversized = bytes([FORMAT_VERSION]) + (b"\x00" * MAX_ENCRYPTED_DATA_BYTES)
        self.assertEqual(len(oversized), MAX_ENCRYPTED_DATA_BYTES + 1)

        with patch("app.crypto.private_key_protection.hashlib.scrypt") as mock_scrypt:
            with self.assertRaises(ValueError):
                decrypt_private_key(oversized, self.password)
            mock_scrypt.assert_not_called()

    def test_empty_and_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            encrypt_private_key(b"", self.password)
        with self.assertRaises(ValueError):
            encrypt_private_key(b"x" * (MAX_PRIVATE_KEY_PEM_BYTES + 1), self.password)
        with self.assertRaises(ValueError):
            encrypt_private_key(self.keypair.private_key_pem, "")
        with self.assertRaises(ValueError):
            encrypt_private_key(
                self.keypair.private_key_pem, "a" * (MAX_PASSWORD_BYTES + 1)
            )
        with self.assertRaises(TypeError):
            encrypt_private_key("not-bytes", self.password)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            encrypt_private_key(self.keypair.private_key_pem, b"bytes-pw")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            decrypt_private_key("not-bytes", self.password)  # type: ignore[arg-type]

        valid = encrypt_private_key(self.keypair.private_key_pem, self.password)
        with self.assertRaises(ValueError):
            decrypt_private_key(valid, "")
        with self.assertRaises(TypeError):
            decrypt_private_key(valid, None)  # type: ignore[arg-type]

    def test_memory_error_handled_safely_on_decrypt(self) -> None:
        valid = encrypt_private_key(self.keypair.private_key_pem, self.password)
        with patch(
            "app.crypto.private_key_protection.hashlib.scrypt",
            side_effect=MemoryError("oom"),
        ):
            with self.assertRaises(PrivateKeyDecryptionError):
                decrypt_private_key(valid, self.password)

    def test_aesgcm_memory_error_handled_safely_on_decrypt(self) -> None:
        valid = encrypt_private_key(self.keypair.private_key_pem, self.password)
        with patch(
            "app.crypto.private_key_protection.AESGCM.decrypt",
            side_effect=MemoryError("oom"),
        ):
            with self.assertRaises(PrivateKeyDecryptionError) as ctx:
                decrypt_private_key(valid, self.password)
            self.assertIsNone(ctx.exception.__cause__)

    def test_aesgcm_os_error_handled_safely_on_decrypt(self) -> None:
        valid = encrypt_private_key(self.keypair.private_key_pem, self.password)
        with patch(
            "app.crypto.private_key_protection.AESGCM.decrypt",
            side_effect=OSError("crypto backend error"),
        ):
            with self.assertRaises(PrivateKeyDecryptionError) as ctx:
                decrypt_private_key(valid, self.password)
            self.assertIsNone(ctx.exception.__cause__)

    def test_serialized_envelope_excludes_plaintext_private_key_pem(self) -> None:
        encrypted = encrypt_private_key(self.keypair.private_key_pem, self.password)
        self.assertNotIn(self.keypair.private_key_pem, encrypted)
        self.assertNotIn(b"BEGIN PRIVATE KEY", encrypted)
        self.assertNotIn(b"END PRIVATE KEY", encrypted)


if __name__ == "__main__":
    unittest.main()
