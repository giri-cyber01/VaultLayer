"""Tests for VaultLayer Flask authentication routes, CSRF, sessions, and limits.

Uses Flask's test client with mocked ``register_user`` and ``authenticate_user``
services so no test accounts are ever written to production Neon PostgreSQL.
"""

from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
import os
import re
import unittest
from unittest.mock import patch
from uuid import uuid4

from app import create_app
from app.auth.authentication import (
    GENERIC_AUTH_FAILURE_MESSAGE,
    AuthenticatedUser,
    AuthenticationError,
    AuthenticationResult,
    InvalidCredentialsError,
)
from app.auth.registration import (
    RegistrationConflictError,
    RegistrationError,
    RegistrationResult,
    RegistrationValidationError,
)
from app.models.audit_repository import AuditRepositoryError
from app.models.user_repository import DEFAULT_STORAGE_QUOTA_BYTES, UserRecord


_CSRF_INPUT_RE = re.compile(
    r'name="csrf_token"\s+value="([^"]+)"'
)


def _extract_csrf_token(html: str) -> str:
    match = _CSRF_INPUT_RE.search(html)
    if not match:
        raise AssertionError("No CSRF token input found in HTML response.")
    return match.group(1)


class AuthRoutesTests(unittest.TestCase):
    """Verify registration, login, recovery notice, dashboard, logout, CSRF, and limits."""

    def setUp(self) -> None:
        self.app = create_app("testing")
        self.client = self.app.test_client()
        self.user_id = uuid4()
        self.created_at = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        self.user_record = UserRecord(
            id=self.user_id,
            username="alice_01",
            email="alice@example.com",
            rsa_public_key="-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n",
            storage_used_bytes=0,
            storage_quota_bytes=DEFAULT_STORAGE_QUOTA_BYTES,
            account_status="active",
            created_at=self.created_at,
        )
        self.auth_user = AuthenticatedUser(
            id=self.user_id,
            username="alice_01",
            email="alice@example.com",
            rsa_public_key=self.user_record.rsa_public_key,
            account_status="active",
        )
        self.fake_private_key_pem = b"-----BEGIN PRIVATE KEY-----\nFAKE-SECRET-KEY\n-----END PRIVATE KEY-----\n"
        self.recovery_credential = "UniqueOneTimeRecoveryCredential-TestValue-123456"

    def _get_csrf(self, path: str) -> str:
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200)
        return _extract_csrf_token(resp.get_data(as_text=True))

    def test_register_page_loads_with_csrf_and_no_store(self) -> None:
        resp = self.client.get("/register")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        body = resp.get_data(as_text=True)
        self.assertIn("Create your account", body)
        self.assertTrue(_extract_csrf_token(body))

    def test_successful_registration_displays_one_time_recovery_credential_only_once(self) -> None:
        token = self._get_csrf("/register")
        reg_result = RegistrationResult(
            user=self.user_record,
            recovery_credential=self.recovery_credential,
        )
        with (
            patch("app.auth.routes.register_user", return_value=reg_result) as mock_reg,
            patch("app.auth.routes.log_event") as mock_audit,
        ):
            resp = self.client.post(
                "/register",
                data={
                    "csrf_token": token,
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": "Strong-Password!2026",
                    "confirm_password": "Strong-Password!2026",
                },
            )

        mock_reg.assert_called_once_with(
            username="alice_01",
            email="alice@example.com",
            password="Strong-Password!2026",
        )
        # Success audit write happens atomically inside register_user(), never duplicated in route.
        mock_audit.assert_not_called()
        self.assertEqual(resp.status_code, 201)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        body = resp.get_data(as_text=True)
        self.assertIn(self.recovery_credential, body)
        self.assertIn("Save this credential now", body)

        # Credential is NEVER stored in the session or shown on subsequent pages.
        with self.client.session_transaction() as sess:
            self.assertNotIn(self.recovery_credential, str(dict(sess)))
            self.assertNotIn("recovery_credential", sess)

        for path in ("/login", "/register"):
            follow = self.client.get(path)
            self.assertEqual(follow.status_code, 200)
            self.assertNotIn(self.recovery_credential, follow.get_data(as_text=True))

    def test_registration_password_mismatch_rejected_before_service(self) -> None:
        token = self._get_csrf("/register")
        with patch("app.auth.routes.register_user") as mock_reg:
            resp = self.client.post(
                "/register",
                data={
                    "csrf_token": token,
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": "Password-One!2026",
                    "confirm_password": "Password-Two!2026",
                },
            )
        mock_reg.assert_not_called()
        self.assertEqual(resp.status_code, 400)
        body = resp.get_data(as_text=True)
        self.assertIn("Passwords do not match.", body)
        self.assertNotIn("Password-One!2026", body)

    def test_registration_invalid_conflict_and_service_errors(self) -> None:
        token = self._get_csrf("/register")

        # Missing fields
        with patch("app.auth.routes.register_user") as mock_reg:
            resp = self.client.post(
                "/register",
                data={"csrf_token": token, "username": "alice_01"},
            )
        mock_reg.assert_not_called()
        self.assertEqual(resp.status_code, 400)

        # Validation error from service
        with patch(
            "app.auth.routes.register_user",
            side_effect=RegistrationValidationError("Email address format is invalid."),
        ):
            resp = self.client.post(
                "/register",
                data={
                    "csrf_token": token,
                    "username": "alice_01",
                    "email": "bad-email",
                    "password": "Strong-Password!2026",
                    "confirm_password": "Strong-Password!2026",
                },
            )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Email address format is invalid.", resp.get_data(as_text=True))

        # Conflict error
        with (
            patch(
                "app.auth.routes.register_user",
                side_effect=RegistrationConflictError("exists"),
            ),
            patch("app.auth.routes.log_event") as mock_conflict_audit,
        ):
            resp = self.client.post(
                "/register",
                data={
                    "csrf_token": token,
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": "Strong-Password!2026",
                    "confirm_password": "Strong-Password!2026",
                },
            )
        self.assertEqual(resp.status_code, 409)
        mock_conflict_audit.assert_called_once_with(
            action="auth.register",
            result="failure",
            actor_user_id=None,
            file_id=None,
        )

        # Generic backend failure
        with (
            patch(
                "app.auth.routes.register_user",
                side_effect=RegistrationError("db detail"),
            ),
            patch("app.auth.routes.log_event") as mock_err_audit,
        ):
            resp = self.client.post(
                "/register",
                data={
                    "csrf_token": token,
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": "Strong-Password!2026",
                    "confirm_password": "Strong-Password!2026",
                },
            )
        self.assertEqual(resp.status_code, 503)
        self.assertNotIn("db detail", resp.get_data(as_text=True))
        mock_err_audit.assert_called_once_with(
            action="auth.register",
            result="failure",
            actor_user_id=None,
            file_id=None,
        )

    def test_login_page_loads_with_csrf_and_no_store(self) -> None:
        resp = self.client.get("/login")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        body = resp.get_data(as_text=True)
        self.assertIn("Sign in to VaultLayer", body)
        self.assertTrue(_extract_csrf_token(body))

    def test_successful_login_sets_minimal_session_without_private_key(self) -> None:
        token = self._get_csrf("/login")
        auth_result = AuthenticationResult(
            user=self.auth_user,
            private_key_pem=self.fake_private_key_pem,
        )
        with (
            patch("app.auth.routes.authenticate_user", return_value=auth_result),
            patch("app.auth.routes.log_event") as mock_audit,
        ):
            resp = self.client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "email": "alice@example.com",
                    "password": "Strong-Password!2026",
                },
                follow_redirects=False,
            )

        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/dashboard")
        mock_audit.assert_called_once_with(
            action="auth.login",
            result="success",
            actor_user_id=self.user_id,
            file_id=None,
        )

        # Verify session contains ONLY minimal identity info — never keys or hashes.
        with self.client.session_transaction() as sess:
            self.assertTrue(sess.get("_permanent"))
            self.assertEqual(
                set(sess.keys()) - {"csrf_token", "_permanent"},
                {"user_id", "username", "email", "account_status"},
            )
            self.assertEqual(sess["user_id"], str(self.user_id))
            self.assertEqual(sess["username"], "alice_01")
            self.assertEqual(sess["email"], "alice@example.com")
            self.assertEqual(sess["account_status"], "active")
            serialized = str(dict(sess))
            self.assertNotIn("PRIVATE KEY", serialized)
            self.assertNotIn("FAKE-SECRET-KEY", serialized)
            self.assertNotIn("Strong-Password!2026", serialized)
            self.assertNotIn("password_hash", serialized)

        # Authenticated dashboard renders profile and logout, never private key.
        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertIn("no-store", dash.headers.get("Cache-Control", ""))
        body = dash.get_data(as_text=True)
        self.assertIn("alice_01", body)
        self.assertIn("alice@example.com", body)
        self.assertIn("active", body)
        self.assertIn("Sign Out", body)
        self.assertIn("not yet available", body)
        self.assertNotIn("PRIVATE KEY", body)
        self.assertNotIn("FAKE-SECRET-KEY", body)
        self.assertNotIn(self.recovery_credential, body)

    def test_login_incorrect_credentials_and_backend_error(self) -> None:
        token = self._get_csrf("/login")
        with (
            patch(
                "app.auth.routes.authenticate_user",
                side_effect=InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE),
            ),
            patch("app.auth.routes.log_event") as mock_fail_audit,
        ):
            resp = self.client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "email": "alice@example.com",
                    "password": "wrong-password",
                },
            )
        self.assertEqual(resp.status_code, 401)
        body = resp.get_data(as_text=True)
        self.assertIn(GENERIC_AUTH_FAILURE_MESSAGE, body)
        self.assertNotIn("wrong-password", body)
        mock_fail_audit.assert_called_once_with(
            action="auth.login",
            result="failure",
            actor_user_id=None,
            file_id=None,
        )

        with (
            patch(
                "app.auth.routes.authenticate_user",
                side_effect=AuthenticationError("internal failure"),
            ),
            patch("app.auth.routes.log_event") as mock_err_audit,
        ):
            resp = self.client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "email": "alice@example.com",
                    "password": "Strong-Password!2026",
                },
            )
        self.assertEqual(resp.status_code, 503)
        self.assertNotIn("internal failure", resp.get_data(as_text=True))
        mock_err_audit.assert_called_once_with(
            action="auth.login",
            result="failure",
            actor_user_id=None,
            file_id=None,
        )

    def test_dashboard_requires_authentication(self) -> None:
        resp = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/login")

    def test_logout_is_post_only_clears_session_and_redirects(self) -> None:
        # GET /logout is rejected (POST-only).
        self.assertEqual(self.client.get("/logout").status_code, 405)

        # Log in first.
        login_token = self._get_csrf("/login")
        auth_result = AuthenticationResult(
            user=self.auth_user,
            private_key_pem=self.fake_private_key_pem,
        )
        with (
            patch("app.auth.routes.authenticate_user", return_value=auth_result),
            patch("app.auth.routes.log_event"),
        ):
            self.client.post(
                "/login",
                data={
                    "csrf_token": login_token,
                    "email": "alice@example.com",
                    "password": "Strong-Password!2026",
                },
            )

        dash_token = self._get_csrf("/dashboard")
        with patch("app.auth.routes.log_event") as mock_logout_audit:
            resp = self.client.post(
                "/logout",
                data={"csrf_token": dash_token},
                follow_redirects=False,
            )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/login")
        mock_logout_audit.assert_called_once_with(
            action="auth.logout",
            result="success",
            actor_user_id=str(self.user_id),
            file_id=None,
        )

        with self.client.session_transaction() as sess:
            self.assertNotIn("user_id", sess)

        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_csrf_protection_blocks_post_without_token(self) -> None:
        for path, data in (
            ("/register", {"username": "alice_01", "email": "a@b.co", "password": "x", "confirm_password": "x"}),
            ("/login", {"email": "alice@example.com", "password": "x"}),
            ("/logout", {}),
        ):
            with self.subTest(path=path):
                resp = self.client.post(path, data=data)
                self.assertEqual(resp.status_code, 400)
                self.assertIn("Invalid Request Token", resp.get_data(as_text=True))

    def test_rate_limits_enforced_on_login_and_register(self) -> None:
        # Override limits to low thresholds on this isolated test app.
        self.app.config["LOGIN_RATE_LIMIT"] = "2 per minute"
        self.app.config["REGISTER_RATE_LIMIT"] = "2 per minute"

        login_token = self._get_csrf("/login")
        with (
            patch(
                "app.auth.routes.authenticate_user",
                side_effect=InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE),
            ),
            patch("app.auth.routes.log_event"),
        ):
            self.assertEqual(
                self.client.post(
                    "/login",
                    data={"csrf_token": login_token, "email": "a@b.co", "password": "bad"},
                ).status_code,
                401,
            )
            self.assertEqual(
                self.client.post(
                    "/login",
                    data={"csrf_token": login_token, "email": "a@b.co", "password": "bad"},
                ).status_code,
                401,
            )
            limited_login = self.client.post(
                "/login",
                data={"csrf_token": login_token, "email": "a@b.co", "password": "bad"},
            )
            self.assertEqual(limited_login.status_code, 429)

        reg_token = self._get_csrf("/register")
        for _ in range(2):
            self.assertEqual(
                self.client.post(
                    "/register",
                    data={
                        "csrf_token": reg_token,
                        "username": "alice_01",
                        "email": "a@b.co",
                        "password": "one",
                        "confirm_password": "two",
                    },
                ).status_code,
                400,
            )
        limited_reg = self.client.post(
            "/register",
            data={
                "csrf_token": reg_token,
                "username": "alice_01",
                "email": "a@b.co",
                "password": "one",
                "confirm_password": "two",
            },
        )
        self.assertEqual(limited_reg.status_code, 429)

    def test_session_cookie_security_defaults_and_existing_routes(self) -> None:
        self.assertTrue(self.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(self.app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        self.assertEqual(self.app.config["PERMANENT_SESSION_LIFETIME"], timedelta(minutes=30))

        self.assertEqual(self.client.get("/").status_code, 200)
        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json(), {"status": "ok", "service": "VaultLayer"})

    def test_auth_audit_skips_form_errors_and_anonymous_logout(self) -> None:
        reg_token = self._get_csrf("/register")
        with (
            patch("app.auth.routes.register_user") as mock_reg,
            patch("app.auth.routes.log_event") as mock_audit,
        ):
            self.assertEqual(
                self.client.post(
                    "/register",
                    data={"csrf_token": reg_token, "username": "alice_01"},
                ).status_code,
                400,
            )
            self.assertEqual(
                self.client.post(
                    "/register",
                    data={
                        "csrf_token": reg_token,
                        "username": "alice_01",
                        "email": "alice@example.com",
                        "password": "pw1",
                        "confirm_password": "pw2",
                    },
                ).status_code,
                400,
            )
            mock_reg.assert_not_called()
            mock_audit.assert_not_called()

        with (
            patch(
                "app.auth.routes.register_user",
                side_effect=RegistrationValidationError("bad format"),
            ),
            patch("app.auth.routes.log_event") as mock_val_audit,
        ):
            self.assertEqual(
                self.client.post(
                    "/register",
                    data={
                        "csrf_token": reg_token,
                        "username": "alice_01",
                        "email": "bad-email",
                        "password": "pw1",
                        "confirm_password": "pw1",
                    },
                ).status_code,
                400,
            )
            mock_val_audit.assert_not_called()

        login_token = self._get_csrf("/login")
        with patch("app.auth.routes.log_event") as mock_login_empty_audit:
            self.assertEqual(
                self.client.post(
                    "/login",
                    data={"csrf_token": login_token, "email": "", "password": ""},
                ).status_code,
                400,
            )
            mock_login_empty_audit.assert_not_called()

        with patch("app.auth.routes.log_event") as mock_anon_logout_audit:
            resp = self.client.post(
                "/logout",
                data={"csrf_token": login_token},
                follow_redirects=False,
            )
            self.assertEqual(resp.status_code, 302)
            mock_anon_logout_audit.assert_not_called()

    def test_auth_audit_write_failure_logs_sanitized_warning_and_preserves_response(self) -> None:
        secret_email = "secret-user@example.com"
        secret_pw = "Super-Secret-Password!2026"
        secret_db = "postgresql://user:db-pass@neon.internal/db"

        # Failed login audit failure -> warning has only action/result/error class, 401 preserved.
        login_token = self._get_csrf("/login")
        with (
            patch(
                "app.auth.routes.authenticate_user",
                side_effect=InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE),
            ),
            patch(
                "app.auth.routes.log_event",
                side_effect=AuditRepositoryError(secret_db),
            ) as mock_audit,
            self.assertLogs("app.auth.routes", level="WARNING") as log_ctx,
        ):
            resp = self.client.post(
                "/login",
                data={
                    "csrf_token": login_token,
                    "email": secret_email,
                    "password": secret_pw,
                },
            )
        self.assertEqual(resp.status_code, 401)
        mock_audit.assert_called_once_with(
            action="auth.login",
            result="failure",
            actor_user_id=None,
            file_id=None,
        )
        joined = "\n".join(log_ctx.output)
        self.assertIn("action=auth.login", joined)
        self.assertIn("result=failure", joined)
        self.assertIn("error=AuditRepositoryError", joined)
        self.assertNotIn(secret_email, joined)
        self.assertNotIn(secret_pw, joined)
        self.assertNotIn(secret_db, joined)
        self.assertNotIn("db-pass", joined)

        # Successful login audit failure -> warning emitted, login redirect still succeeds.
        auth_result = AuthenticationResult(
            user=self.auth_user,
            private_key_pem=self.fake_private_key_pem,
        )
        with (
            patch("app.auth.routes.authenticate_user", return_value=auth_result),
            patch(
                "app.auth.routes.log_event",
                side_effect=AuditRepositoryError(secret_db),
            ),
            self.assertLogs("app.auth.routes", level="WARNING") as login_log,
        ):
            ok_resp = self.client.post(
                "/login",
                data={
                    "csrf_token": login_token,
                    "email": "alice@example.com",
                    "password": secret_pw,
                },
                follow_redirects=False,
            )
        self.assertEqual(ok_resp.status_code, 302)
        self.assertEqual(ok_resp.headers["Location"], "/dashboard")
        login_joined = "\n".join(login_log.output)
        self.assertIn("action=auth.login", login_joined)
        self.assertIn("result=success", login_joined)
        self.assertIn("error=AuditRepositoryError", login_joined)
        self.assertNotIn("alice@example.com", login_joined)
        self.assertNotIn(secret_pw, login_joined)
        self.assertNotIn("FAKE-SECRET-KEY", login_joined)
        self.assertNotIn(secret_db, login_joined)

        # Logout audit failure -> warning emitted, session still cleared and redirect preserved.
        dash_token = self._get_csrf("/dashboard")
        with (
            patch(
                "app.auth.routes.log_event",
                side_effect=AuditRepositoryError(secret_db),
            ),
            self.assertLogs("app.auth.routes", level="WARNING") as lo_log,
        ):
            lo_resp = self.client.post(
                "/logout",
                data={"csrf_token": dash_token},
                follow_redirects=False,
            )
        self.assertEqual(lo_resp.status_code, 302)
        self.assertEqual(lo_resp.headers["Location"], "/login")
        with self.client.session_transaction() as sess:
            self.assertNotIn("user_id", sess)
        lo_joined = "\n".join(lo_log.output)
        self.assertIn("action=auth.logout", lo_joined)
        self.assertIn("result=success", lo_joined)
        self.assertIn("error=AuditRepositoryError", lo_joined)
        self.assertNotIn(str(self.user_id), lo_joined)
        self.assertNotIn(secret_db, lo_joined)


class ProductionRegistrationCSRFTests(unittest.TestCase):
    """Regression tests for production HTTPS/proxy CSRF, cookies, and key rotation."""

    _SECRET_KEY_1 = "vL9kP2mQ7rT4wX8yZ1bN6cD3fH5jS0aE"
    _SECRET_KEY_2 = "mK4qR8tW2yB6nD0fH3jL7pS1vX5zC9gU"
    _FAKE_DATABASE_URL = "postgresql://user:pass@db.example.com/vaultlayer?sslmode=require"
    _PROXY_HEADERS = {
        "X-Forwarded-For": "203.0.113.42",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "vaultlayer.onrender.com",
    }

    def setUp(self) -> None:
        self.user_id = uuid4()
        self.created_at = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        self.user_record = UserRecord(
            id=self.user_id,
            username="alice_01",
            email="alice@example.com",
            rsa_public_key="-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n",
            storage_used_bytes=0,
            storage_quota_bytes=DEFAULT_STORAGE_QUOTA_BYTES,
            account_status="active",
            created_at=self.created_at,
        )
        self.recovery_credential = "UniqueOneTimeRecoveryCredential-ProdTest-987654"
        self.password = "Strong-Prod-Password!2026"

    def _create_prod_app(self, secret_key: str):
        with patch.dict(
            os.environ,
            {
                "SECRET_KEY": secret_key,
                "DATABASE_URL": self._FAKE_DATABASE_URL,
            },
            clear=False,
        ):
            return create_app("production")

    def _get_register_session(self, client):
        resp = client.get("/register", headers=self._PROXY_HEADERS)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("Referrer-Policy"), "same-origin")
        self.assertEqual(
            resp.headers.get("Strict-Transport-Security"),
            "max-age=31536000",
        )
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))

        set_cookies = resp.headers.getlist("Set-Cookie")
        self.assertTrue(set_cookies, "Expected Set-Cookie header on GET /register.")
        parsed = SimpleCookie()
        for header in set_cookies:
            parsed.load(header)
        self.assertIn("vaultlayer_session", parsed)
        morsel = parsed["vaultlayer_session"]
        self.assertTrue(morsel["secure"])
        self.assertTrue(morsel["httponly"])
        self.assertEqual(morsel["samesite"], "Lax")
        self.assertEqual(morsel["path"], "/")
        self.assertEqual(morsel["domain"], "")

        token = _extract_csrf_token(resp.get_data(as_text=True))
        cookie_value = morsel.value
        return token, cookie_value

    def _assert_log_sanitized(
        self,
        log_output: list[str],
        *,
        secrets_to_exclude: tuple[str, ...],
    ) -> str:
        joined = "\n".join(log_output)
        for value in secrets_to_exclude:
            if value:
                self.assertNotIn(value, joined)
        return joined

    def test_get_register_generates_csrf_token_and_hardened_cookie_under_proxy_https(self) -> None:
        prod_app = self._create_prod_app(self._SECRET_KEY_1)
        client = prod_app.test_client(use_cookies=False)

        token, cookie_value = self._get_register_session(client)
        self.assertTrue(token)
        self.assertTrue(cookie_value)
        self.assertTrue(prod_app.config["WTF_CSRF_ENABLED"])
        self.assertTrue(prod_app.config["WTF_CSRF_SSL_STRICT"])

    def test_post_register_with_valid_session_token_and_same_origin_referrer_succeeds(self) -> None:
        prod_app = self._create_prod_app(self._SECRET_KEY_1)
        client = prod_app.test_client(use_cookies=False)
        token, cookie_value = self._get_register_session(client)

        reg_result = RegistrationResult(
            user=self.user_record,
            recovery_credential=self.recovery_credential,
        )
        headers = {
            **self._PROXY_HEADERS,
            "Cookie": f"vaultlayer_session={cookie_value}",
            "Referer": "https://vaultlayer.onrender.com/register",
        }
        with patch("app.auth.routes.register_user", return_value=reg_result) as mock_reg:
            resp = client.post(
                "/register",
                headers=headers,
                data={
                    "csrf_token": token,
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": self.password,
                    "confirm_password": self.password,
                },
            )

        mock_reg.assert_called_once_with(
            username="alice_01",
            email="alice@example.com",
            password=self.password,
        )
        self.assertEqual(resp.status_code, 201)
        self.assertIn(self.recovery_credential, resp.get_data(as_text=True))

    def test_post_register_missing_csrf_token_rejected_and_logged_safely(self) -> None:
        prod_app = self._create_prod_app(self._SECRET_KEY_1)
        client = prod_app.test_client(use_cookies=False)
        token, cookie_value = self._get_register_session(client)

        headers = {
            **self._PROXY_HEADERS,
            "Cookie": f"vaultlayer_session={cookie_value}",
            "Referer": "https://vaultlayer.onrender.com/register",
        }
        with (
            patch("app.auth.routes.register_user") as mock_reg,
            self.assertLogs("app", level="WARNING") as log_ctx,
        ):
            resp = client.post(
                "/register",
                headers=headers,
                data={
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": self.password,
                    "confirm_password": self.password,
                },
            )

        mock_reg.assert_not_called()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid Request Token", resp.get_data(as_text=True))
        joined = self._assert_log_sanitized(
            log_ctx.output,
            secrets_to_exclude=(token, cookie_value, self.password, self._SECRET_KEY_1),
        )
        self.assertIn("category=missing_form_token", joined)
        self.assertIn("path=/register", joined)
        self.assertIn("is_secure=True", joined)
        self.assertIn("has_session_cookie=True", joined)
        self.assertIn("has_referrer=True", joined)

    def test_post_register_invalid_csrf_token_rejected_and_logged_safely(self) -> None:
        prod_app = self._create_prod_app(self._SECRET_KEY_1)
        client = prod_app.test_client(use_cookies=False)
        token, cookie_value = self._get_register_session(client)
        bad_token = "forged-or-corrupted-csrf-token"

        headers = {
            **self._PROXY_HEADERS,
            "Cookie": f"vaultlayer_session={cookie_value}",
            "Referer": "https://vaultlayer.onrender.com/register",
        }
        with (
            patch("app.auth.routes.register_user") as mock_reg,
            self.assertLogs("app", level="WARNING") as log_ctx,
        ):
            resp = client.post(
                "/register",
                headers=headers,
                data={
                    "csrf_token": bad_token,
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": self.password,
                    "confirm_password": self.password,
                },
            )

        mock_reg.assert_not_called()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid Request Token", resp.get_data(as_text=True))
        joined = self._assert_log_sanitized(
            log_ctx.output,
            secrets_to_exclude=(token, bad_token, cookie_value, self.password, self._SECRET_KEY_1),
        )
        self.assertIn("category=invalid_token", joined)
        self.assertIn("has_session_cookie=True", joined)
        self.assertIn("has_referrer=True", joined)

    def test_post_register_https_strict_referrer_checks_remain_enforced(self) -> None:
        prod_app = self._create_prod_app(self._SECRET_KEY_1)
        client = prod_app.test_client(use_cookies=False)
        token, cookie_value = self._get_register_session(client)

        cases = (
            ("missing_referrer", None, "False"),
            ("referrer_mismatch", "https://evil.example/register?secret=abc", "True"),
        )
        for expected_category, referrer, expected_has_referrer in cases:
            with self.subTest(category=expected_category):
                headers = {
                    **self._PROXY_HEADERS,
                    "Cookie": f"vaultlayer_session={cookie_value}",
                }
                if referrer is not None:
                    headers["Referer"] = referrer
                with (
                    patch("app.auth.routes.register_user") as mock_reg,
                    self.assertLogs("app", level="WARNING") as log_ctx,
                ):
                    resp = client.post(
                        "/register",
                        headers=headers,
                        data={
                            "csrf_token": token,
                            "username": "alice_01",
                            "email": "alice@example.com",
                            "password": self.password,
                            "confirm_password": self.password,
                        },
                    )
                mock_reg.assert_not_called()
                self.assertEqual(resp.status_code, 400)
                self.assertIn("Invalid Request Token", resp.get_data(as_text=True))
                joined = self._assert_log_sanitized(
                    log_ctx.output,
                    secrets_to_exclude=(
                        token,
                        cookie_value,
                        self.password,
                        self._SECRET_KEY_1,
                        referrer or "",
                        "evil.example",
                    ),
                )
                self.assertIn(f"category={expected_category}", joined)
                self.assertIn(f"has_referrer={expected_has_referrer}", joined)
                self.assertIn("is_secure=True", joined)

    def test_post_register_without_session_cookie_logs_missing_session_token(self) -> None:
        prod_app = self._create_prod_app(self._SECRET_KEY_1)
        get_client = prod_app.test_client(use_cookies=False)
        token, cookie_value = self._get_register_session(get_client)

        fresh_client = prod_app.test_client(use_cookies=False)
        headers = {
            **self._PROXY_HEADERS,
            "Referer": "https://vaultlayer.onrender.com/register",
        }
        with (
            patch("app.auth.routes.register_user") as mock_reg,
            self.assertLogs("app", level="WARNING") as log_ctx,
        ):
            resp = fresh_client.post(
                "/register",
                headers=headers,
                data={
                    "csrf_token": token,
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": self.password,
                    "confirm_password": self.password,
                },
            )

        mock_reg.assert_not_called()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid Request Token", resp.get_data(as_text=True))
        joined = self._assert_log_sanitized(
            log_ctx.output,
            secrets_to_exclude=(token, cookie_value, self.password, self._SECRET_KEY_1),
        )
        self.assertIn("category=missing_session_token", joined)
        self.assertIn("has_session_cookie=False", joined)
        self.assertIn("has_referrer=True", joined)

    def test_post_register_after_secret_key_change_rejected_and_logged_safely(self) -> None:
        app_old = self._create_prod_app(self._SECRET_KEY_1)
        client_old = app_old.test_client(use_cookies=False)
        token, cookie_value = self._get_register_session(client_old)

        app_new = self._create_prod_app(self._SECRET_KEY_2)
        client_new = app_new.test_client(use_cookies=False)
        headers = {
            **self._PROXY_HEADERS,
            "Cookie": f"vaultlayer_session={cookie_value}",
            "Referer": "https://vaultlayer.onrender.com/register",
        }
        with (
            patch("app.auth.routes.register_user") as mock_reg,
            self.assertLogs("app", level="WARNING") as log_ctx,
        ):
            resp = client_new.post(
                "/register",
                headers=headers,
                data={
                    "csrf_token": token,
                    "username": "alice_01",
                    "email": "alice@example.com",
                    "password": self.password,
                    "confirm_password": self.password,
                },
            )

        mock_reg.assert_not_called()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid Request Token", resp.get_data(as_text=True))
        joined = self._assert_log_sanitized(
            log_ctx.output,
            secrets_to_exclude=(
                token,
                cookie_value,
                self.password,
                self._SECRET_KEY_1,
                self._SECRET_KEY_2,
            ),
        )
        self.assertIn("category=missing_session_token", joined)
        self.assertIn("has_session_cookie=True", joined)
        self.assertIn("has_referrer=True", joined)
        self.assertIn("is_secure=True", joined)


if __name__ == "__main__":
    unittest.main()
