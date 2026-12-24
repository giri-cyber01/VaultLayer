"""Automated tests for the VaultLayer Flask application foundation."""

import os
import unittest
from unittest.mock import patch

from flask import Flask

from app import create_app


class VaultLayerAppTests(unittest.TestCase):
    """Verify app factory, landing page, health endpoint, and config guards."""

    def setUp(self) -> None:
        self.app = create_app("testing")
        self.client = self.app.test_client()

    def test_create_app_returns_flask_instance(self) -> None:
        self.assertIsInstance(self.app, Flask)
        self.assertTrue(self.app.config["TESTING"])
        self.assertFalse(self.app.config["DEBUG"])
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

    def test_health_endpoint_returns_200_and_valid_json(self) -> None:
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/json")
        data = response.get_json()
        self.assertEqual(data, {"status": "ok", "service": "VaultLayer"})

    def test_production_config_requires_secret_key(self) -> None:
        with patch.dict(os.environ, {"SECRET_KEY": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                create_app("production")

    def test_production_config_with_secret_key(self) -> None:
        with patch.dict(os.environ, {"SECRET_KEY": "test-only-production-secret"}, clear=False):
            prod_app = create_app("production")
            self.assertFalse(prod_app.config["DEBUG"])
            self.assertTrue(prod_app.config["SESSION_COOKIE_SECURE"])


if __name__ == "__main__":
    unittest.main()
