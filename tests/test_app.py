"""Automated tests for the VaultLayer Flask application foundation."""

import os
import unittest
from unittest.mock import patch

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from app import create_app


_STRONG_PROD_SECRET = "vL9kP2mQ7rT4wX8yZ1bN6cD3fH5jS0aE"
_FAKE_PROD_DATABASE_URL = "postgresql://user:pass@db.example.com/vaultlayer?sslmode=require"


class VaultLayerAppTests(unittest.TestCase):
    """Verify app factory, landing page, health endpoint, and config guards."""

    def setUp(self) -> None:
        self.app = create_app("testing")
        self.client = self.app.test_client()

    def test_create_app_returns_flask_instance(self) -> None:
        self.assertIsInstance(self.app, Flask)
        self.assertTrue(self.app.config["TESTING"])
        self.assertFalse(self.app.config["DEBUG"])
        self.assertFalse(isinstance(self.app.wsgi_app, ProxyFix))
        self.assertEqual(self.app.config["MAX_UPLOAD_BYTES"], 5 * 1024 * 1024)
        self.assertEqual(
            self.app.config["MAX_CONTENT_LENGTH"],
            5 * 1024 * 1024 + 64 * 1024,
        )

    def test_home_page_returns_200(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("VaultLayer", body)
        self.assertIn("Your Data. Your Keys.", body)
        self.assertIn("Your Control.", body)
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIsNone(response.headers.get("Strict-Transport-Security"))

    def test_health_endpoint_returns_200_and_valid_json(self) -> None:
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/json")
        data = response.get_json()
        self.assertEqual(data, {"status": "ok", "service": "VaultLayer"})

    def test_production_config_requires_strong_secret_key(self) -> None:
        bad_secrets = [
            "",
            "   ",
            "short-secret-under-32-chars",
            "a" * 32,
            "changeme-0123456789abcdef-987654321",
        ]
        for secret in bad_secrets:
            with self.subTest(secret_len=len(secret)):
                with patch.dict(
                    os.environ,
                    {
                        "SECRET_KEY": secret,
                        "DATABASE_URL": _FAKE_PROD_DATABASE_URL,
                    },
                    clear=False,
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        create_app("production")
                    if secret.strip():
                        self.assertNotIn(secret, str(ctx.exception))

    def test_production_config_requires_database_url(self) -> None:
        for bad_dsn in ("", "   "):
            with self.subTest(dsn_len=len(bad_dsn)):
                with patch.dict(
                    os.environ,
                    {
                        "SECRET_KEY": _STRONG_PROD_SECRET,
                        "DATABASE_URL": bad_dsn,
                    },
                    clear=False,
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        create_app("production")
                    self.assertIn("DATABASE_URL", str(ctx.exception))

    def test_production_config_hardening_proxyfix_and_hsts(self) -> None:
        with patch.dict(
            os.environ,
            {
                "SECRET_KEY": _STRONG_PROD_SECRET,
                "DATABASE_URL": _FAKE_PROD_DATABASE_URL,
            },
            clear=False,
        ):
            prod_app = create_app("production")

        self.assertFalse(prod_app.config["DEBUG"])
        self.assertFalse(prod_app.config["TESTING"])
        self.assertTrue(prod_app.config["SESSION_COOKIE_SECURE"])
        self.assertTrue(prod_app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(prod_app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        self.assertTrue(prod_app.config["WTF_CSRF_ENABLED"])
        self.assertEqual(prod_app.config["SECRET_KEY"], _STRONG_PROD_SECRET)
        self.assertEqual(prod_app.config["DATABASE_URL"], _FAKE_PROD_DATABASE_URL)

        self.assertIsInstance(prod_app.wsgi_app, ProxyFix)
        self.assertEqual(prod_app.wsgi_app.x_for, 1)
        self.assertEqual(prod_app.wsgi_app.x_proto, 1)
        self.assertEqual(prod_app.wsgi_app.x_host, 1)

        seen: dict[str, str | None] = {}

        @prod_app.get("/_proxy_probe")
        def _proxy_probe():
            from flask import request

            seen["remote_addr"] = request.remote_addr
            seen["scheme"] = request.scheme
            seen["host"] = request.host
            return "ok", 200

        client = prod_app.test_client()

        # Plain HTTP request does NOT receive HSTS.
        http_resp = client.get("/health")
        self.assertEqual(http_resp.status_code, 200)
        self.assertIsNone(http_resp.headers.get("Strict-Transport-Security"))

        # Proxied HTTPS request receives HSTS and resolves client IP/scheme/host.
        https_resp = client.get(
            "/health",
            headers={
                "X-Forwarded-For": "203.0.113.42",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "vaultlayer.onrender.com",
            },
        )
        self.assertEqual(https_resp.status_code, 200)
        self.assertEqual(
            https_resp.headers.get("Strict-Transport-Security"),
            "max-age=31536000",
        )
        self.assertEqual(https_resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(https_resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(https_resp.headers.get("Referrer-Policy"), "no-referrer")

        # Verify ProxyFix rewrites WSGI environ fields on a real request call.
        probe_resp = client.get(
            "/_proxy_probe",
            headers={
                "X-Forwarded-For": "198.51.100.7",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "vaultlayer.onrender.com",
            },
        )
        self.assertEqual(probe_resp.status_code, 200)
        self.assertEqual(seen["remote_addr"], "198.51.100.7")
        self.assertEqual(seen["scheme"], "https")
        self.assertEqual(seen["host"], "vaultlayer.onrender.com")

    def test_development_and_testing_skip_proxyfix_and_hsts(self) -> None:
        dev_app = create_app("development")
        self.assertFalse(isinstance(dev_app.wsgi_app, ProxyFix))
        self.assertTrue(dev_app.config["DEBUG"])
        dev_resp = dev_app.test_client().get("/health", base_url="https://localhost")
        self.assertEqual(dev_resp.status_code, 200)
        self.assertIsNone(dev_resp.headers.get("Strict-Transport-Security"))

        test_resp = self.client.get("/health", base_url="https://localhost")
        self.assertEqual(test_resp.status_code, 200)
        self.assertIsNone(test_resp.headers.get("Strict-Transport-Security"))


if __name__ == "__main__":
    unittest.main()
