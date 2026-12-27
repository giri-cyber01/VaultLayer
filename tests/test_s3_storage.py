"""Offline unit tests for VaultLayer's Neon Object Storage S3 adapter.

Isolates environment variables and patches ``boto3.client`` so no real network
requests, Neon operations, or developer-machine credentials are ever touched.
"""

from contextlib import contextmanager
import io
import os
import unittest
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

from app import create_app
from app.storage.s3_storage import (
    OPAQUE_BINARY_CONTENT_TYPE,
    ObjectNotFoundError,
    ObjectStorageConfigError,
    ObjectStorageError,
    ObjectTooLargeError,
    S3ObjectStorage,
    S3StorageConfig,
    get_object_storage,
    load_s3_config,
)


_STORAGE_ENV_KEYS = (
    "S3_ENDPOINT_URL",
    "S3_BUCKET_NAME",
    "S3_REGION",
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
    "AWS_ENDPOINT_URL_S3",
    "AWS_REGION",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
)

_NEON_AWS_ENV = {
    "S3_BUCKET_NAME": "vaultlayer-private",
    "AWS_ENDPOINT_URL_S3": "https://br-example.storage.c-2.us-east-2.aws.neon.tech",
    "AWS_REGION": "us-east-2",
    "AWS_ACCESS_KEY_ID": "neon-access-key-id",
    "AWS_SECRET_ACCESS_KEY": "neon-secret-access-key",
}

_S3_OVERRIDE_ENV = {
    "S3_BUCKET_NAME": "vaultlayer-override-bucket",
    "S3_ENDPOINT_URL": "https://override.storage.example.com",
    "S3_REGION": "eu-central-1",
    "S3_ACCESS_KEY_ID": "override-access-key-id",
    "S3_SECRET_ACCESS_KEY": "override-secret-access-key",
}


class S3StorageCompatibilityTests(unittest.TestCase):
    """Verify Neon Object Storage config resolution, URL checks, and boto3 client."""

    @contextmanager
    def _isolated_env(self, env_updates: dict[str, str], *, app_config: dict | None = None):
        """Run inside an isolated Flask app context with cleared S3_*/AWS_* env vars."""
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("S3_") and not k.startswith("AWS_")
        }
        clean_env.update(env_updates)

        with patch.dict(os.environ, clean_env, clear=True):
            app = create_app("testing")
            for key in _STORAGE_ENV_KEYS:
                app.config[key] = None
            if app_config:
                app.config.update(app_config)
            with app.app_context():
                yield app

    def test_aws_fallback_configuration_loads_neon_env_vars(self) -> None:
        with self._isolated_env(_NEON_AWS_ENV):
            cfg = load_s3_config()

        self.assertEqual(cfg.endpoint_url, _NEON_AWS_ENV["AWS_ENDPOINT_URL_S3"])
        self.assertEqual(cfg.bucket_name, _NEON_AWS_ENV["S3_BUCKET_NAME"])
        self.assertEqual(cfg.region, _NEON_AWS_ENV["AWS_REGION"])
        self.assertEqual(cfg.access_key_id, _NEON_AWS_ENV["AWS_ACCESS_KEY_ID"])
        self.assertEqual(cfg.secret_access_key, _NEON_AWS_ENV["AWS_SECRET_ACCESS_KEY"])

    def test_s3_settings_take_precedence_over_aws_env_vars(self) -> None:
        combined = {**_NEON_AWS_ENV, **_S3_OVERRIDE_ENV}
        with self._isolated_env(combined):
            cfg = load_s3_config()

        self.assertEqual(cfg.endpoint_url, _S3_OVERRIDE_ENV["S3_ENDPOINT_URL"])
        self.assertEqual(cfg.bucket_name, _S3_OVERRIDE_ENV["S3_BUCKET_NAME"])
        self.assertEqual(cfg.region, _S3_OVERRIDE_ENV["S3_REGION"])
        self.assertEqual(cfg.access_key_id, _S3_OVERRIDE_ENV["S3_ACCESS_KEY_ID"])
        self.assertEqual(cfg.secret_access_key, _S3_OVERRIDE_ENV["S3_SECRET_ACCESS_KEY"])

    def test_empty_or_whitespace_s3_overrides_fall_back_to_aws_env_vars(self) -> None:
        env = {
            **_NEON_AWS_ENV,
            "S3_ENDPOINT_URL": "   ",
            "S3_REGION": "",
            "S3_ACCESS_KEY_ID": "  ",
            "S3_SECRET_ACCESS_KEY": "",
        }
        with self._isolated_env(env):
            cfg = load_s3_config()

        self.assertEqual(cfg.endpoint_url, _NEON_AWS_ENV["AWS_ENDPOINT_URL_S3"])
        self.assertEqual(cfg.region, _NEON_AWS_ENV["AWS_REGION"])
        self.assertEqual(cfg.access_key_id, _NEON_AWS_ENV["AWS_ACCESS_KEY_ID"])
        self.assertEqual(cfg.secret_access_key, _NEON_AWS_ENV["AWS_SECRET_ACCESS_KEY"])

    def test_missing_or_empty_region_fails_safely_without_auto_default(self) -> None:
        for override in (
            {},
            {"AWS_REGION": ""},
            {"AWS_REGION": "   "},
            {"S3_REGION": "", "AWS_REGION": ""},
            {"S3_REGION": "   ", "AWS_REGION": "   "},
        ):
            env = {k: v for k, v in _NEON_AWS_ENV.items() if k != "AWS_REGION"}
            env.update(override)
            with self.subTest(override=override):
                with self._isolated_env(env):
                    with self.assertRaises(ObjectStorageConfigError) as ctx:
                        load_s3_config()
                    self.assertEqual(str(ctx.exception), "Object storage is not configured.")

    def test_missing_endpoint_bucket_or_credentials_fail_safely(self) -> None:
        required_keys = (
            "S3_BUCKET_NAME",
            "AWS_ENDPOINT_URL_S3",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
        )
        for missing_key in required_keys:
            env = {k: v for k, v in _NEON_AWS_ENV.items() if k != missing_key}
            with self.subTest(missing_key=missing_key):
                with self._isolated_env(env):
                    with self.assertRaises(ObjectStorageConfigError) as ctx:
                        load_s3_config()
                    self.assertEqual(str(ctx.exception), "Object storage is not configured.")

        # AWS_BUCKET_NAME / bucket-less AWS env must NOT satisfy S3_BUCKET_NAME.
        env_with_aws_bucket = {
            k: v for k, v in _NEON_AWS_ENV.items() if k != "S3_BUCKET_NAME"
        }
        env_with_aws_bucket["AWS_BUCKET_NAME"] = "should-not-be-used"
        with self._isolated_env(env_with_aws_bucket):
            with self.assertRaises(ObjectStorageConfigError):
                load_s3_config()

    def test_invalid_endpoint_urls_are_rejected_without_leaking_details(self) -> None:
        bad_urls = (
            "http://br-example.storage.aws.neon.tech",
            "ftp://br-example.storage.aws.neon.tech",
            "https://",
            "not-a-url",
            "https://user:supersecret@storage.example.com",
            "https://user@storage.example.com",
            "https://@storage.example.com",
            "https://storage.example.com?X-Amz-Signature=abc",
            "https://storage.example.com?",
            "https://storage.example.com#section",
            "https://storage.example.com#",
            "https://storage.example.com:notaport",
            "https://storage.example.com/with space",
            "https://storage.example.com/\x00bad",
        )
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url):
                if "\x00" in bad_url:
                    # Windows os.environ rejects embedded NUL bytes; inject via Flask config.
                    ctx_mgr = self._isolated_env(
                        _NEON_AWS_ENV,
                        app_config={"S3_ENDPOINT_URL": bad_url},
                    )
                else:
                    ctx_mgr = self._isolated_env(
                        {**_NEON_AWS_ENV, "AWS_ENDPOINT_URL_S3": bad_url}
                    )
                with ctx_mgr:
                    with self.assertRaises(ObjectStorageConfigError) as ctx:
                        load_s3_config()
                    msg = str(ctx.exception)
                    self.assertNotIn("supersecret", msg)
                    self.assertNotIn("storage.example.com", msg)
                    self.assertNotIn("neon.tech", msg)
                    self.assertNotIn("X-Amz-Signature", msg)
                    self.assertIsNone(ctx.exception.__cause__)

    def test_local_loopback_http_endpoints_remain_allowed(self) -> None:
        for loopback_url in (
            "http://localhost:9000",
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
        ):
            env = {**_NEON_AWS_ENV, "AWS_ENDPOINT_URL_S3": loopback_url}
            with self.subTest(loopback_url=loopback_url):
                with self._isolated_env(env):
                    cfg = load_s3_config()
                    self.assertEqual(cfg.endpoint_url, loopback_url)

    def test_boto3_client_uses_sigv4_path_style_and_resolved_config(self) -> None:
        mock_client = MagicMock()
        with patch("boto3.client", return_value=mock_client) as mock_boto_client:
            with self._isolated_env(_NEON_AWS_ENV):
                storage = get_object_storage()
                storage.put_object("blobs/u/f.bin", b"opaque-ciphertext")

        mock_boto_client.assert_called_once()
        args, kwargs = mock_boto_client.call_args
        self.assertEqual(args, ("s3",))
        self.assertEqual(kwargs["endpoint_url"], _NEON_AWS_ENV["AWS_ENDPOINT_URL_S3"])
        self.assertEqual(kwargs["region_name"], _NEON_AWS_ENV["AWS_REGION"])
        self.assertEqual(kwargs["aws_access_key_id"], _NEON_AWS_ENV["AWS_ACCESS_KEY_ID"])
        self.assertEqual(
            kwargs["aws_secret_access_key"],
            _NEON_AWS_ENV["AWS_SECRET_ACCESS_KEY"],
        )

        botocore_cfg = kwargs["config"]
        self.assertEqual(botocore_cfg.signature_version, "s3v4")
        self.assertEqual(botocore_cfg.s3, {"addressing_style": "path"})
        self.assertEqual(botocore_cfg.connect_timeout, 10)
        self.assertEqual(botocore_cfg.read_timeout, 20)
        self.assertEqual(botocore_cfg.retries, {"max_attempts": 2, "mode": "standard"})

        mock_client.put_object.assert_called_once_with(
            Bucket=_NEON_AWS_ENV["S3_BUCKET_NAME"],
            Key="blobs/u/f.bin",
            Body=b"opaque-ciphertext",
            ContentType=OPAQUE_BINARY_CONTENT_TYPE,
        )

    def test_put_get_delete_and_client_error_handling(self) -> None:
        cfg = S3StorageConfig(
            endpoint_url=_NEON_AWS_ENV["AWS_ENDPOINT_URL_S3"],
            bucket_name=_NEON_AWS_ENV["S3_BUCKET_NAME"],
            region=_NEON_AWS_ENV["AWS_REGION"],
            access_key_id=_NEON_AWS_ENV["AWS_ACCESS_KEY_ID"],
            secret_access_key=_NEON_AWS_ENV["AWS_SECRET_ACCESS_KEY"],
        )
        mock_client = MagicMock()
        storage = S3ObjectStorage(cfg, client=mock_client)

        # Put forces opaque content type and rejects non-bytes / invalid keys.
        storage.put_object("blobs/u/f.bin", b"cipher", content_type="text/html")
        mock_client.put_object.assert_called_with(
            Bucket=cfg.bucket_name,
            Key="blobs/u/f.bin",
            Body=b"cipher",
            ContentType=OPAQUE_BINARY_CONTENT_TYPE,
        )
        with self.assertRaises(ObjectStorageError):
            storage.put_object("blobs/u/f.bin", "not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(ObjectStorageError):
            storage.put_object("../escape.bin", b"cipher")

        # Get returns bounded bytes and closes stream.
        body = io.BytesIO(b"encrypted-data")
        mock_client.get_object.return_value = {"ContentLength": 14, "Body": body}
        self.assertEqual(storage.get_object("blobs/u/f.bin", max_bytes=20), b"encrypted-data")
        self.assertTrue(body.closed)

        # Delete calls boto3 delete_object with bucket and validated key.
        storage.delete_object("blobs/u/f.bin")
        mock_client.delete_object.assert_called_once_with(
            Bucket=cfg.bucket_name,
            Key="blobs/u/f.bin",
        )
        with self.assertRaises(ObjectStorageError):
            storage.delete_object("/leading-slash.bin")

        # Real botocore ClientError for missing object maps to ObjectNotFoundError.
        for error_response in (
            {"Error": {"Code": "NoSuchKey", "Message": "secret-key-detail"}},
            {"Error": {"Code": "NotFound", "Message": "secret-key-detail"}},
            {
                "Error": {"Code": "SomeCode", "Message": "secret-key-detail"},
                "ResponseMetadata": {"HTTPStatusCode": 404},
            },
        ):
            with self.subTest(error_response=error_response):
                mock_client.get_object.side_effect = ClientError(error_response, "GetObject")
                with self.assertRaises(ObjectNotFoundError) as ctx:
                    storage.get_object("blobs/u/missing.bin", max_bytes=100)
                self.assertNotIn("secret-key-detail", str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)

        # Non-404 ClientError on get/put/delete maps to sanitized ObjectStorageError.
        access_denied = ClientError(
            {
                "Error": {"Code": "AccessDenied", "Message": "secret-access-token"},
                "ResponseMetadata": {"HTTPStatusCode": 403},
            },
            "S3Op",
        )
        mock_client.get_object.side_effect = access_denied
        with self.assertRaises(ObjectStorageError) as get_ctx:
            storage.get_object("blobs/u/f.bin", max_bytes=100)
        self.assertNotIsInstance(get_ctx.exception, ObjectNotFoundError)
        self.assertNotIn("secret-access-token", str(get_ctx.exception))
        self.assertIsNone(get_ctx.exception.__cause__)

        mock_client.put_object.side_effect = access_denied
        with self.assertRaises(ObjectStorageError) as put_ctx:
            storage.put_object("blobs/u/f.bin", b"cipher")
        self.assertNotIn("secret-access-token", str(put_ctx.exception))
        self.assertIsNone(put_ctx.exception.__cause__)

        mock_client.delete_object.side_effect = access_denied
        with self.assertRaises(ObjectStorageError) as del_ctx:
            storage.delete_object("blobs/u/f.bin")
        self.assertNotIn("secret-access-token", str(del_ctx.exception))
        self.assertIsNone(del_ctx.exception.__cause__)

        # Oversized ContentLength raises ObjectTooLargeError.
        oversized_body = io.BytesIO(b"x" * 100)
        mock_client.get_object.side_effect = None
        mock_client.get_object.return_value = {"ContentLength": 100, "Body": oversized_body}
        with self.assertRaises(ObjectTooLargeError):
            storage.get_object("blobs/u/f.bin", max_bytes=10)
        self.assertTrue(oversized_body.closed)

    def test_config_repr_redacts_all_sensitive_fields(self) -> None:
        with self._isolated_env(_NEON_AWS_ENV):
            cfg = load_s3_config()

        rendered = repr(cfg)
        for value in _NEON_AWS_ENV.values():
            self.assertNotIn(value, rendered)
        self.assertEqual(rendered.count("<REDACTED>"), 5)

    def test_app_startup_does_not_require_storage_config(self) -> None:
        with self._isolated_env({}):
            app = create_app("testing")
            self.assertEqual(app.test_client().get("/health").status_code, 200)


if __name__ == "__main__":
    unittest.main()
