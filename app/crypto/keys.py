"""RSA-2048 key-pair generation utility using the cryptography library.

Private keys returned by this module are unencrypted PKCS#8 PEM bytes ONLY
for in-memory handoff to the key-wrapping layer (to be implemented in a later
task). Never write, log, print, or persist unencrypted private keys.
"""

from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537


@dataclass(frozen=True)
class RSAKeyPair:
    """In-memory container for a freshly generated RSA-2048 key pair."""

    public_key_pem: bytes
    private_key_pem: bytes

    def __repr__(self) -> str:
        """Prevent accidental leakage of private-key material in logs/tracebacks."""
        return (
            f"RSAKeyPair(public_key_pem=<{len(self.public_key_pem)} bytes>, "
            "private_key_pem=<REDACTED>)"
        )


def generate_rsa_keypair() -> RSAKeyPair:
    """Generate a new RSA-2048 key pair (exponent 65537) in PEM format.

    Returns:
        RSAKeyPair:
            - public_key_pem: PEM SubjectPublicKeyInfo bytes.
            - private_key_pem: PEM PKCS#8 bytes serialized with NoEncryption()
              for immediate in-memory wrapping in a later task only.
    """
    # cryptography delegates key generation to OpenSSL's CSPRNG.
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )
    public_key = private_key.public_key()

    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    return RSAKeyPair(
        public_key_pem=public_key_pem,
        private_key_pem=private_key_pem,
    )
