"""Unit tests for VaultLayer RSA-2048 key-pair generation."""

import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.keys import (
    RSA_KEY_SIZE,
    RSA_PUBLIC_EXPONENT,
    RSAKeyPair,
    generate_rsa_keypair,
)


class RSAKeyGenerationTests(unittest.TestCase):
    """Verify fixed RSA-2048 key-pair generation, PEM formats, and safety."""

    def test_constants_enforce_rsa_2048_and_exponent_65537(self) -> None:
        self.assertEqual(RSA_KEY_SIZE, 2048)
        self.assertEqual(RSA_PUBLIC_EXPONENT, 65537)

    def test_callers_cannot_override_key_parameters(self) -> None:
        with self.assertRaises(TypeError):
            generate_rsa_keypair(key_size=4096)  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            generate_rsa_keypair(public_exponent=3)  # type: ignore[call-arg]

    def test_generates_valid_public_and_private_pem_values(self) -> None:
        pair = generate_rsa_keypair()
        self.assertIsInstance(pair, RSAKeyPair)
        self.assertIsInstance(pair.public_key_pem, bytes)
        self.assertIsInstance(pair.private_key_pem, bytes)
        self.assertTrue(pair.public_key_pem.startswith(b"-----BEGIN PUBLIC KEY-----"))
        self.assertTrue(pair.private_key_pem.startswith(b"-----BEGIN PRIVATE KEY-----"))

    def test_pem_values_load_with_2048_bits_and_exponent_65537(self) -> None:
        pair = generate_rsa_keypair()

        private_key = serialization.load_pem_private_key(
            pair.private_key_pem, password=None
        )
        public_key = serialization.load_pem_public_key(pair.public_key_pem)

        self.assertIsInstance(private_key, rsa.RSAPrivateKey)
        self.assertIsInstance(public_key, rsa.RSAPublicKey)
        self.assertEqual(private_key.key_size, 2048)
        self.assertEqual(public_key.key_size, 2048)
        self.assertEqual(private_key.public_key().public_numbers().e, 65537)
        self.assertEqual(public_key.public_numbers().e, 65537)

    def test_public_key_matches_private_key(self) -> None:
        pair = generate_rsa_keypair()
        private_key = serialization.load_pem_private_key(
            pair.private_key_pem, password=None
        )
        public_key = serialization.load_pem_public_key(pair.public_key_pem)

        self.assertEqual(
            private_key.public_key().public_numbers(),
            public_key.public_numbers(),
        )

    def test_two_calls_generate_distinct_keypairs(self) -> None:
        first = generate_rsa_keypair()
        second = generate_rsa_keypair()

        self.assertNotEqual(first.public_key_pem, second.public_key_pem)
        self.assertNotEqual(first.private_key_pem, second.private_key_pem)

        first_pub = serialization.load_pem_public_key(first.public_key_pem)
        second_pub = serialization.load_pem_public_key(second.public_key_pem)
        self.assertNotEqual(
            first_pub.public_numbers().n, second_pub.public_numbers().n
        )

    def test_repr_redacts_private_key_material(self) -> None:
        pair = generate_rsa_keypair()
        rendered = repr(pair)
        self.assertIn("<REDACTED>", rendered)
        self.assertNotIn("BEGIN PRIVATE KEY", rendered)


if __name__ == "__main__":
    unittest.main()
