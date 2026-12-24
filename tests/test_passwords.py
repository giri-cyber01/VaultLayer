"""Focused unit tests for VaultLayer's scrypt password hashing utility."""

import unittest
from unittest.mock import patch

from app.crypto.passwords import (
    MAX_ENCODED_HASH_LENGTH,
    MAX_PASSWORD_BYTES,
    SALT_BYTES,
    SCRYPT_DKLEN,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    _b64url_encode,
    hash_password,
    needs_rehash,
    parse_password_hash,
    verify_password,
)


class PasswordHashingTests(unittest.TestCase):
    """Verify hashing, constant-time checks, validation, and safe failures."""

    def test_hash_password_returns_self_describing_format(self) -> None:
        encoded = hash_password("correct-horse-battery-staple")
        self.assertIsInstance(encoded, str)
        self.assertTrue(encoded.startswith("$scrypt$"))
        self.assertNotIn("correct-horse-battery-staple", encoded)

        parsed = parse_password_hash(encoded)
        self.assertEqual(parsed.n, SCRYPT_N)
        self.assertEqual(parsed.r, SCRYPT_R)
        self.assertEqual(parsed.p, SCRYPT_P)
        self.assertEqual(parsed.dklen, SCRYPT_DKLEN)
        self.assertEqual(len(parsed.salt), SALT_BYTES)
        self.assertEqual(len(parsed.digest), SCRYPT_DKLEN)
        self.assertFalse(needs_rehash(encoded))

    def test_verify_correct_password_succeeds(self) -> None:
        pw = "V@ultL@yer!2026-🔐"
        encoded = hash_password(pw)
        self.assertTrue(verify_password(pw, encoded))

    def test_verify_incorrect_password_fails(self) -> None:
        encoded = hash_password("right-password-123")
        self.assertFalse(verify_password("wrong-password-123", encoded))
        self.assertFalse(verify_password("right-password-124", encoded))
        self.assertFalse(verify_password("right-password-123 ", encoded))

    def test_same_password_produces_distinct_salts_and_hashes(self) -> None:
        pw = "repeatable-input-value"
        h1 = hash_password(pw)
        h2 = hash_password(pw)
        self.assertNotEqual(h1, h2)
        p1 = parse_password_hash(h1)
        p2 = parse_password_hash(h2)
        self.assertNotEqual(p1.salt, p2.salt)
        self.assertNotEqual(p1.digest, p2.digest)
        self.assertTrue(verify_password(pw, h1))
        self.assertTrue(verify_password(pw, h2))

    def test_malformed_hashes_fail_safely(self) -> None:
        valid = hash_password("valid-password")
        parts = valid.split("$")
        short_salt = "$".join(parts[:3] + [_b64url_encode(b"short"), parts[4]])
        bad_dklen = valid.replace("dklen=32", "dklen=16")
        non_pow2_n = valid.replace("n=16384", "n=16385")
        huge_mem = valid.replace("n=16384", "n=1048576").replace("r=8", "r=32")
        bad_padding = valid + "=="
        truncated_digest = valid[:-2]

        malformed_samples = [
            "",
            "not-a-hash",
            "$bcrypt$n=16384,r=8,p=1,dklen=32$aaaa$bbbb",
            "$scrypt$n=16384,r=8,p=1$aaaa$bbbb",
            "$scrypt$n=16384,r=8,p=1,dklen=32,extra=1$aaaa$bbbb",
            "$scrypt$n=16384,r=8,p=1,dklen=32,n=16384$aaaa$bbbb",
            "$scrypt$n=abc,r=8,p=1,dklen=32$aaaa$bbbb",
            short_salt,
            bad_dklen,
            non_pow2_n,
            huge_mem,
            bad_padding,
            truncated_digest,
            None,
            12345,
        ]
        for sample in malformed_samples:
            with self.subTest(sample=sample):
                self.assertFalse(verify_password("valid-password", sample))  # type: ignore[arg-type]
                self.assertTrue(needs_rehash(sample))  # type: ignore[arg-type]

    def test_empty_non_string_and_oversized_passwords_rejected(self) -> None:
        with self.assertRaises(ValueError):
            hash_password("")

        for invalid in (None, b"bytes-password", 42, ["secret"]):
            with self.subTest(invalid=type(invalid).__name__):
                with self.assertRaises(TypeError):
                    hash_password(invalid)  # type: ignore[arg-type]

        # Exact max UTF-8 byte boundary succeeds; 1 byte over fails (no truncation).
        exact_max = "a" * MAX_PASSWORD_BYTES
        one_over = "a" * (MAX_PASSWORD_BYTES + 1)
        encoded = hash_password(exact_max)
        self.assertTrue(verify_password(exact_max, encoded))
        self.assertFalse(verify_password(one_over, encoded))
        with self.assertRaises(ValueError):
            hash_password(one_over)

        # Multi-byte UTF-8 check: 4-byte emoji counts by UTF-8 byte length.
        emoji_over = "🔐" * ((MAX_PASSWORD_BYTES // 4) + 1)
        with self.assertRaises(ValueError):
            hash_password(emoji_over)

        # verify_password returns False cleanly for empty/invalid inputs.
        self.assertFalse(verify_password("", encoded))
        self.assertFalse(verify_password(None, encoded))  # type: ignore[arg-type]
        self.assertFalse(verify_password(b"bytes", encoded))  # type: ignore[arg-type]

    def test_parameters_encoded_and_parsed_for_future_upgrades(self) -> None:
        # Simulate a legacy hash generated with smaller valid cost parameters.
        import hashlib

        legacy_salt = b"\x01" * SALT_BYTES
        legacy_dk = hashlib.scrypt(
            b"upgrade-me", salt=legacy_salt, n=2**12, r=8, p=1, dklen=32
        )
        legacy_encoded = (
            f"$scrypt$n={2**12},r=8,p=1,dklen=32"
            f"${_b64url_encode(legacy_salt)}${_b64url_encode(legacy_dk)}"
        )

        self.assertTrue(verify_password("upgrade-me", legacy_encoded))
        self.assertFalse(verify_password("wrong", legacy_encoded))
        self.assertTrue(needs_rehash(legacy_encoded))

    def test_oversized_encoded_hash_is_rejected(self) -> None:
        valid = hash_password("valid-password")
        oversized = valid + ("A" * (MAX_ENCODED_HASH_LENGTH - len(valid) + 1))
        self.assertEqual(len(oversized), MAX_ENCODED_HASH_LENGTH + 1)

        with self.assertRaises(ValueError):
            parse_password_hash(oversized)
        self.assertFalse(verify_password("valid-password", oversized))
        self.assertTrue(needs_rehash(oversized))

    def test_verify_password_handles_memory_error_safely(self) -> None:
        encoded = hash_password("valid-password")
        with patch("app.crypto.passwords.hashlib.scrypt", side_effect=MemoryError("oom")):
            self.assertFalse(verify_password("valid-password", encoded))


if __name__ == "__main__":
    unittest.main()
