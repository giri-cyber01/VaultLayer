"""RSA-OAEP (SHA-256) wrapping and unwrapping for 32-byte DEKs.

Uses RSA-2048 exclusively with OAEP (MGF1-SHA-256, SHA-256, label=None).
Never logs, prints, persists, or exposes keys, DEKs, or wrapped ciphertext
in error messages.
"""

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


DEK_LENGTH_BYTES = 32
REQUIRED_RSA_KEY_SIZE = 2048
WRAPPED_DEK_LENGTH_BYTES = 256  # RSA-2048 modulus output size in bytes
MAX_PEM_BYTES = 16 * 1024


class DEKWrappingError(Exception):
    """Safe, generic error raised for any DEK wrapping or unwrapping failure."""


def _oaep_padding() -> padding.OAEP:
    """Return the approved RSA-OAEP padding configuration."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _require_bytes(value: object, message: str) -> bytes:
    """Strictly require a bytes instance."""
    if not isinstance(value, bytes):
        raise DEKWrappingError(message)
    return value


def _load_rsa_2048_public_key(public_key_pem: bytes) -> rsa.RSAPublicKey:
    """Load and validate a PEM-encoded RSA-2048 public key."""
    pem = _require_bytes(public_key_pem, "Invalid public key input.")
    if not pem or len(pem) > MAX_PEM_BYTES:
        raise DEKWrappingError("Invalid or unsupported RSA public key.")

    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError, UnsupportedAlgorithm, OSError, MemoryError):
        raise DEKWrappingError("Invalid or unsupported RSA public key.") from None

    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != REQUIRED_RSA_KEY_SIZE:
        raise DEKWrappingError("Invalid or unsupported RSA public key.")

    return key


def _load_rsa_2048_private_key(private_key_pem: bytes) -> rsa.RSAPrivateKey:
    """Load and validate an unencrypted PEM-encoded RSA-2048 private key."""
    pem = _require_bytes(private_key_pem, "Invalid private key input.")
    if not pem or len(pem) > MAX_PEM_BYTES:
        raise DEKWrappingError("Invalid or unsupported RSA private key.")

    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm, OSError, MemoryError):
        raise DEKWrappingError("Invalid or unsupported RSA private key.") from None

    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != REQUIRED_RSA_KEY_SIZE:
        raise DEKWrappingError("Invalid or unsupported RSA private key.")

    return key


def wrap_dek(dek: bytes, public_key_pem: bytes) -> bytes:
    """Wrap a 32-byte DEK using an RSA-2048 public key and RSA-OAEP (SHA-256).

    Args:
        dek: Exactly 32 bytes representing the Data Encryption Key.
        public_key_pem: PEM-encoded RSA-2048 SubjectPublicKeyInfo public key.

    Returns:
        256-byte RSA-OAEP wrapped DEK ciphertext.

    Raises:
        DEKWrappingError: If inputs, key type/size, or wrapping fail.
    """
    raw_dek = _require_bytes(dek, "Invalid DEK input.")
    if len(raw_dek) != DEK_LENGTH_BYTES:
        raise DEKWrappingError("Invalid DEK length.")

    public_key = _load_rsa_2048_public_key(public_key_pem)

    try:
        wrapped = public_key.encrypt(raw_dek, _oaep_padding())
    except (ValueError, TypeError, OSError, MemoryError):
        raise DEKWrappingError("Unable to wrap DEK.") from None

    if len(wrapped) != WRAPPED_DEK_LENGTH_BYTES:
        raise DEKWrappingError("Unable to wrap DEK.")

    return wrapped


def unwrap_dek(wrapped_dek: bytes, private_key_pem: bytes) -> bytes:
    """Unwrap a 256-byte RSA-OAEP wrapped DEK using an RSA-2048 private key.

    Args:
        wrapped_dek: 256-byte wrapped DEK ciphertext.
        private_key_pem: Unencrypted PEM-encoded RSA-2048 PKCS#8 private key.

    Returns:
        Exactly 32 bytes representing the recovered DEK.

    Raises:
        DEKWrappingError: If inputs, key type/size, or decryption fail.
    """
    ciphertext = _require_bytes(wrapped_dek, "Invalid wrapped DEK input.")
    if len(ciphertext) != WRAPPED_DEK_LENGTH_BYTES:
        raise DEKWrappingError("Invalid wrapped DEK length.")

    private_key = _load_rsa_2048_private_key(private_key_pem)

    try:
        dek = private_key.decrypt(ciphertext, _oaep_padding())
    except (ValueError, TypeError, OSError, MemoryError):
        raise DEKWrappingError("Unable to unwrap DEK.") from None

    if len(dek) != DEK_LENGTH_BYTES:
        raise DEKWrappingError("Unable to unwrap DEK.")

    return dek
