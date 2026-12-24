"""Unit tests for VaultLayer RSA-OAEP (SHA-256) DEK wrapping and unwrapping."""

import secrets
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.crypto.key_wrapping import (
    DEK_LENGTH_BYTES,
    WRAPPED_DEK_LENGTH_BYTES,
    DEKWrappingError,
    unwrap_dek,
    wrap_dek,
)
from app.crypto.keys import generate_rsa_keypair


class KeyWrappingTests(unittest.TestCase):
    """Verify RSA-2048 OAEP-SHA256 DEK wrapping, validation, and safe failures."""

    @classmethod
    def setUpClass(cls) -> None:
        # All keys and DEKs stay strictly in memory during tests.
        cls.alice = generate_rsa_keypair()
        cls.bob = generate_rsa_keypair()
        cls.dek = secrets.token_bytes(DEK_LENGTH_BYTES)

        # Non-RSA (EC) key pair for rejection tests.
        ec_priv = ec.generate_private_key(ec.SECP256R1())
        cls.ec_private_pem = ec_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cls.ec_public_pem = ec_priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        # Unsupported RSA key size (3072-bit) for strict RSA-2048 rejection tests.
        rsa_3072_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.rsa_3072_private_pem = rsa_3072_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cls.rsa_3072_public_pem = rsa_3072_priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        # Encrypted private PEM (must be rejected when password=None).
        cls.encrypted_private_pem = serialization.load_pem_private_key(
            cls.alice.private_key_pem, password=None
        ).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"test-passphrase"),
        )

    def test_wrap_and_unwrap_dek_roundtrip(self) -> None:
        wrapped = wrap_dek(self.dek, self.alice.public_key_pem)
        self.assertIsInstance(wrapped, bytes)
        self.assertEqual(len(wrapped), WRAPPED_DEK_LENGTH_BYTES)
        self.assertNotIn(self.dek, wrapped)

        recovered = unwrap_dek(wrapped, self.alice.private_key_pem)
        self.assertEqual(recovered, self.dek)
        self.assertEqual(len(recovered), DEK_LENGTH_BYTES)

    def test_repeated_wrapping_produces_distinct_ciphertexts(self) -> None:
        w1 = wrap_dek(self.dek, self.alice.public_key_pem)
        w2 = wrap_dek(self.dek, self.alice.public_key_pem)
        self.assertNotEqual(w1, w2)
        self.assertEqual(unwrap_dek(w1, self.alice.private_key_pem), self.dek)
        self.assertEqual(unwrap_dek(w2, self.alice.private_key_pem), self.dek)

    def test_wrong_private_key_is_rejected(self) -> None:
        wrapped = wrap_dek(self.dek, self.alice.public_key_pem)
        with self.assertRaises(DEKWrappingError) as ctx:
            unwrap_dek(wrapped, self.bob.private_key_pem)
        self.assertIsNone(ctx.exception.__cause__)

    def test_malformed_pems_are_rejected(self) -> None:
        wrapped = wrap_dek(self.dek, self.alice.public_key_pem)
        for bad_pem in (b"", b"not-a-pem", b"-----BEGIN PUBLIC KEY-----\nbad\n-----END PUBLIC KEY-----"):
            with self.subTest(bad_pem=bad_pem):
                with self.assertRaises(DEKWrappingError):
                    wrap_dek(self.dek, bad_pem)
                with self.assertRaises(DEKWrappingError):
                    unwrap_dek(wrapped, bad_pem)

        with self.assertRaises(DEKWrappingError):
            unwrap_dek(wrapped, self.encrypted_private_pem)

    def test_non_rsa_keys_are_rejected(self) -> None:
        wrapped = wrap_dek(self.dek, self.alice.public_key_pem)
        with self.assertRaises(DEKWrappingError):
            wrap_dek(self.dek, self.ec_public_pem)
        with self.assertRaises(DEKWrappingError):
            unwrap_dek(wrapped, self.ec_private_pem)

    def test_unsupported_rsa_key_sizes_are_rejected(self) -> None:
        wrapped = wrap_dek(self.dek, self.alice.public_key_pem)
        with self.assertRaises(DEKWrappingError):
            wrap_dek(self.dek, self.rsa_3072_public_pem)
        with self.assertRaises(DEKWrappingError):
            unwrap_dek(wrapped, self.rsa_3072_private_pem)

    def test_invalid_dek_lengths_are_rejected(self) -> None:
        for bad_dek in (b"", b"\x00" * 16, b"\x00" * 31, b"\x00" * 33, b"\x00" * 64):
            with self.subTest(length=len(bad_dek)):
                with self.assertRaises(DEKWrappingError):
                    wrap_dek(bad_dek, self.alice.public_key_pem)

    def test_invalid_wrapped_dek_lengths_are_rejected(self) -> None:
        for bad_len in (0, 32, 255, 257, 512):
            with self.subTest(length=bad_len):
                with self.assertRaises(DEKWrappingError):
                    unwrap_dek(b"\x01" * bad_len, self.alice.private_key_pem)

    def test_incorrect_input_types_are_rejected(self) -> None:
        wrapped = wrap_dek(self.dek, self.alice.public_key_pem)
        for bad in (None, "string", 123, bytearray(self.dek)):
            with self.subTest(bad_type=type(bad).__name__):
                with self.assertRaises(DEKWrappingError):
                    wrap_dek(bad, self.alice.public_key_pem)  # type: ignore[arg-type]
                with self.assertRaises(DEKWrappingError):
                    wrap_dek(self.dek, bad)  # type: ignore[arg-type]
                with self.assertRaises(DEKWrappingError):
                    unwrap_dek(bad, self.alice.private_key_pem)  # type: ignore[arg-type]
                with self.assertRaises(DEKWrappingError):
                    unwrap_dek(wrapped, bad)  # type: ignore[arg-type]

    def test_modified_ciphertext_is_rejected_safely(self) -> None:
        wrapped = bytearray(wrap_dek(self.dek, self.alice.public_key_pem))
        wrapped[0] ^= 0x01
        with self.assertRaises(DEKWrappingError) as ctx:
            unwrap_dek(bytes(wrapped), self.alice.private_key_pem)
        self.assertIsNone(ctx.exception.__cause__)

        wrapped2 = bytearray(wrap_dek(self.dek, self.alice.public_key_pem))
        wrapped2[-1] ^= 0x80
        with self.assertRaises(DEKWrappingError):
            unwrap_dek(bytes(wrapped2), self.alice.private_key_pem)

    def test_public_key_loader_os_and_memory_errors_raise_dek_error(self) -> None:
        for exc in (OSError("backend error"), MemoryError("oom")):
            with self.subTest(exc=type(exc).__name__):
                with patch(
                    "app.crypto.key_wrapping.serialization.load_pem_public_key",
                    side_effect=exc,
                ):
                    with self.assertRaises(DEKWrappingError) as ctx:
                        wrap_dek(self.dek, self.alice.public_key_pem)
                    self.assertEqual(
                        str(ctx.exception), "Invalid or unsupported RSA public key."
                    )
                    self.assertIsNone(ctx.exception.__cause__)

    def test_private_key_loader_os_and_memory_errors_raise_dek_error(self) -> None:
        wrapped = wrap_dek(self.dek, self.alice.public_key_pem)
        for exc in (OSError("backend error"), MemoryError("oom")):
            with self.subTest(exc=type(exc).__name__):
                with patch(
                    "app.crypto.key_wrapping.serialization.load_pem_private_key",
                    side_effect=exc,
                ):
                    with self.assertRaises(DEKWrappingError) as ctx:
                        unwrap_dek(wrapped, self.alice.private_key_pem)
                    self.assertEqual(
                        str(ctx.exception), "Invalid or unsupported RSA private key."
                    )
                    self.assertIsNone(ctx.exception.__cause__)


if __name__ == "__main__":
    unittest.main()
