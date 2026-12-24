"""S3-compatible private object storage adapter for VaultLayer.

Uses ``boto3`` against persistent S3-compatible providers (such as Neon Object
Storage). Never writes uploaded files to the local filesystem, never stores
plaintext file contents, and never logs credentials, endpoints, or object data.
"""

from dataclasses import dataclass
import os
from typing import Protocol
from urllib.parse import urlsplit

from flask import current_app, has_app_context


OPAQUE_BINARY_CONTENT_TYPE = "application/octet-stream"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class ObjectStorageError(Exception):
    """Safe, generic error raised when object storage operations fail."""


class ObjectStorageConfigError(ObjectStorageError):
    """Raised when required S3-compatible storage settings are missing/invalid."""


class ObjectStorageBackend(Protocol):
    """Minimal protocol implemented by S3 storage adapters and test fakes."""

    def put_object(
        self,
        object_key: str,
        data: bytes,
        *,
        content_type: str = OPAQUE_BINARY_CONTENT_TYPE,
    ) -> None: ...

    def delete_object(self, object_key: str) -> None: ...


@dataclass(frozen=True)
class S3StorageConfig:
    """Validated S3-compatible storage configuration."""

    endpoint_url: str
    bucket_name: str
    region: str
    access_key_id: str
    secret_access_key: str

    def __repr__(self) -> str:
        """Redact storage credentials and endpoint details from logs."""
        return (
            "S3StorageConfig(endpoint_url=<REDACTED>, "
            "bucket_name=<REDACTED>, region=<REDACTED>, "
            "access_key_id=<REDACTED>, secret_access_key=<REDACTED>)"
        )


def _read_setting(name: str) -> str:
    value = None
    if has_app_context():
        value = current_app.config.get(name)
    if value is None:
        value = os.environ.get(name)
    return (value or "").strip() if isinstance(value, str) else ""


def load_s3_config() -> S3StorageConfig:
    """Load and strictly validate S3-compatible storage environment variables."""
    endpoint_url = _read_setting("S3_ENDPOINT_URL")
    bucket_name = _read_setting("S3_BUCKET_NAME")
    region = _read_setting("S3_REGION") or "auto"
    access_key_id = _read_setting("S3_ACCESS_KEY_ID")
    secret_access_key = _read_setting("S3_SECRET_ACCESS_KEY")

    if not endpoint_url or not bucket_name or not access_key_id or not secret_access_key:
        raise ObjectStorageConfigError("Object storage is not configured.")

    parsed = urlsplit(endpoint_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("https", "http") or not host:
        raise ObjectStorageConfigError("Object storage endpoint configuration is invalid.")
    if parsed.scheme != "https" and host not in LOOPBACK_HOSTS:
        raise ObjectStorageConfigError(
            "Object storage endpoint must use HTTPS for remote hosts."
        )

    return S3StorageConfig(
        endpoint_url=endpoint_url,
        bucket_name=bucket_name,
        region=region,
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
    )


def _validate_object_key(object_key: object) -> str:
    if (
        not isinstance(object_key, str)
        or not object_key
        or len(object_key) > 512
        or object_key.startswith("/")
        or ".." in object_key.split("/")
        or "\\" in object_key
        or "\x00" in object_key
    ):
        raise ObjectStorageError("Invalid object storage key.")
    return object_key


class S3ObjectStorage:
    """Persistent S3-compatible private bucket client backed by boto3."""

    def __init__(self, config: S3StorageConfig, *, client=None) -> None:
        self._config = config
        self._client = client

    def _get_client(self):
        if self._client is not None:
            return self._client

        try:
            import boto3
            from botocore.config import Config
        except ImportError:
            raise ObjectStorageConfigError(
                "Object storage SDK (boto3) is not installed."
            ) from None

        try:
            self._client = boto3.client(
                "s3",
                endpoint_url=self._config.endpoint_url,
                region_name=self._config.region,
                aws_access_key_id=self._config.access_key_id,
                aws_secret_access_key=self._config.secret_access_key,
                config=Config(
                    signature_version="s3v4",
                    connect_timeout=10,
                    read_timeout=20,
                    retries={"max_attempts": 2, "mode": "standard"},
                ),
            )
        except Exception:
            raise ObjectStorageError("Unable to initialize object storage client.") from None
        return self._client

    def put_object(
        self,
        object_key: str,
        data: bytes,
        *,
        content_type: str = OPAQUE_BINARY_CONTENT_TYPE,
    ) -> None:
        """Upload opaque encrypted bytes to the private S3-compatible bucket."""
        key = _validate_object_key(object_key)
        if not isinstance(data, bytes):
            raise ObjectStorageError("Invalid encrypted object data.")

        client = self._get_client()
        try:
            client.put_object(
                Bucket=self._config.bucket_name,
                Key=key,
                Body=data,
                ContentType=OPAQUE_BINARY_CONTENT_TYPE,
            )
        except Exception:
            raise ObjectStorageError("Unable to store encrypted object.") from None

    def delete_object(self, object_key: str) -> None:
        """Delete an object from the private bucket (e.g., compensating cleanup)."""
        key = _validate_object_key(object_key)
        client = self._get_client()
        try:
            client.delete_object(
                Bucket=self._config.bucket_name,
                Key=key,
            )
        except Exception:
            raise ObjectStorageError("Unable to delete encrypted object.") from None


def get_object_storage() -> S3ObjectStorage:
    """Construct a configured S3ObjectStorage instance from environment/app config."""
    return S3ObjectStorage(load_s3_config())
