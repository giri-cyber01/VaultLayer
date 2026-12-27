"""Offline Flask route tests for POST /files/<file_id>/share.

Uses Flask's test client and mocked sharing/dashboard services so no data is
ever read from or written to production Neon or real cloud storage.
"""

from datetime import datetime, timezone
import logging
import re
import unittest
from unittest.mock import patch
from uuid import uuid4

from flask import render_template

from app import create_app
from app.files.download import DashboardFileItem
from app.files.sharing import (
    GENERIC_SHARE_AUTH_MESSAGE,
    GENERIC_SHARE_CONFLICT_MESSAGE,
    GENERIC_SHARE_NOT_FOUND_MESSAGE,
    GENERIC_SHARE_RECIPIENT_MESSAGE,
    GENERIC_SHARE_SELF_MESSAGE,
    ShareAuthenticationError,
    ShareConflictError,
    ShareError,
    ShareNotFoundOrDeniedError,
    ShareResult,
    ShareValidationError,
)
from app.models.audit_repository import AuditRepositoryError


_CSRF_INPUT_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


def _extract_csrf_token(html: str) -> str:
    match = _CSRF_INPUT_RE.search(html)
    if not match:
        raise AssertionError("No CSRF token input found.")
    return match.group(1)


class FileShareRouteTests(unittest.TestCase):
    """Verify auth, method, CSRF, rate limit, spoofing defense, and error mapping."""

    def setUp(self) -> None:
        self.app = create_app("testing")
        self.client = self.app.test_client()
        self.owner_id = str(uuid4())
        self.owner_email = "owner@example.com"
        self.file_id = uuid4()
        self.recipient_id = uuid4()
        self.dashboard_item = DashboardFileItem(
            id=str(self.file_id),
            short_id=str(self.file_id)[:8],
            original_size_display="1.5 KiB",
            encrypted_size_display="1.5 KiB",
            uploaded_at_display="2026-12-24 14:00 UTC",
            permission="owner",
            is_owner=True,
        )

    def _login_session(self) -> str:
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.owner_id
            sess["username"] = "owner_01"
            sess["email"] = self.owner_email
            sess["account_status"] = "active"
        with patch(
            "app.auth.routes.get_dashboard_file_items",
            return_value=[self.dashboard_item],
        ):
            dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        return _extract_csrf_token(dash.get_data(as_text=True))

    def test_share_requires_authentication_post_and_csrf(self) -> None:
        login_page = self.client.get("/login")
        csrf_token = _extract_csrf_token(login_page.get_data(as_text=True))

        # Unauthenticated POST redirects to /login
        unauth = self.client.post(
            f"/files/{self.file_id}/share",
            data={
                "csrf_token": csrf_token,
                "recipient_email": "recipient@example.com",
                "owner_password": "secret-password",
            },
            follow_redirects=False,
        )
        self.assertEqual(unauth.status_code, 302)
        self.assertEqual(unauth.headers["Location"], "/login")

        # GET rejected (POST-only so password is never in URL)
        self._login_session()
        self.assertEqual(
            self.client.get(f"/files/{self.file_id}/share").status_code,
            405,
        )

        # Missing CSRF token rejected
        no_csrf = self.client.post(
            f"/files/{self.file_id}/share",
            data={
                "recipient_email": "recipient@example.com",
                "owner_password": "secret-password",
            },
        )
        self.assertEqual(no_csrf.status_code, 400)
        self.assertIn("Invalid Request Token", no_csrf.get_data(as_text=True))

    def test_successful_share_ignores_spoofed_owner_fields_and_leaks_nothing(self) -> None:
        csrf_token = self._login_session()
        owner_password = "Owner-Share-Password!2026"
        fake_result = ShareResult(
            file_access_id=uuid4(),
            access_policy_id=uuid4(),
            file_id=self.file_id,
            recipient_user_id=self.recipient_id,
            permission="download",
            key_version=2,
            granted_at=datetime(2026, 12, 24, 15, 0, 0, tzinfo=timezone.utc),
        )
        spoofed_owner_id = str(uuid4())
        spoofed_owner_email = "attacker@example.com"

        with (
            patch(
                "app.files.routes.share_encrypted_file",
                return_value=fake_result,
            ) as mock_share,
            patch(
                "app.files.routes.get_dashboard_file_items",
                return_value=[self.dashboard_item],
            ),
            patch("app.files.routes.log_event") as mock_audit,
            self.assertNoLogs(level=logging.DEBUG),
        ):
            resp = self.client.post(
                f"/files/{self.file_id}/share",
                data={
                    "csrf_token": csrf_token,
                    "recipient_email": "recipient@example.com",
                    "owner_password": owner_password,
                    # Spoofed owner fields must be ignored.
                    "owner_id": spoofed_owner_id,
                    "owner_email": spoofed_owner_email,
                    "key_version": "99",
                },
            )

        self.assertEqual(resp.status_code, 201)
        # Success audit runs atomically inside create_file_share(), never duplicated in route.
        mock_audit.assert_not_called()
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        self.assertEqual(resp.headers.get("Pragma"), "no-cache")

        kwargs = mock_share.call_args.kwargs
        self.assertEqual(kwargs["file_id"], str(self.file_id))
        self.assertEqual(kwargs["owner_id"], self.owner_id)
        self.assertEqual(kwargs["owner_email"], self.owner_email)
        self.assertEqual(kwargs["owner_password"], owner_password)
        self.assertEqual(kwargs["recipient_email"], "recipient@example.com")
        self.assertNotIn("key_version", kwargs)

        body = resp.get_data(as_text=True)
        self.assertNotIn(owner_password, body)
        self.assertNotIn("PRIVATE KEY", body)
        self.assertNotIn("wrapped_dek", body)

        with self.client.session_transaction() as sess:
            sess_str = str(dict(sess))
            self.assertNotIn(owner_password, sess_str)
            self.assertNotIn("PRIVATE KEY", sess_str)
            self.assertNotIn("private_key", sess_str)
            self.assertNotIn("wrapped_dek", sess_str)

    def test_error_responses_and_missing_fields(self) -> None:
        csrf_token = self._login_session()

        # Missing fields -> 400 inline dashboard alert without echoing password
        missing_pw = "submitted-missing-email-password"
        expected_missing_msg = (
            "Please enter both the recipient&#39;s email address and your password."
        )
        with patch(
            "app.files.routes.get_dashboard_file_items",
            return_value=[self.dashboard_item],
        ):
            missing = self.client.post(
                f"/files/{self.file_id}/share",
                data={
                    "csrf_token": csrf_token,
                    "recipient_email": "",
                    "owner_password": missing_pw,
                },
            )
        self.assertEqual(missing.status_code, 400)
        self.assertIn("no-store", missing.headers.get("Cache-Control", ""))
        missing_body = missing.get_data(as_text=True)
        self.assertIn("Your Accessible Files", missing_body)
        self.assertIn('<div class="alert alert-error" role="alert">', missing_body)
        missing_alert_match = re.search(
            r'<div class="alert alert-error" role="alert">(.*?)</div>',
            missing_body,
            re.DOTALL,
        )
        self.assertIsNotNone(missing_alert_match, "Dashboard alert area not found.")
        self.assertIn(expected_missing_msg, missing_alert_match.group(1))
        missing_pw_input_match = re.search(
            r'<input\b[^>]*name="owner_password"[^>]*>',
            missing_body,
            re.IGNORECASE,
        )
        self.assertIsNotNone(missing_pw_input_match)
        self.assertNotIn("value=", missing_pw_input_match.group(0).lower())
        self.assertNotIn(missing_pw, missing_body)

        cases = [
            (
                ShareNotFoundOrDeniedError(GENERIC_SHARE_NOT_FOUND_MESSAGE),
                404,
                GENERIC_SHARE_NOT_FOUND_MESSAGE,
            ),
            (
                ShareAuthenticationError(GENERIC_SHARE_AUTH_MESSAGE),
                401,
                GENERIC_SHARE_AUTH_MESSAGE,
            ),
            (
                ShareValidationError(GENERIC_SHARE_RECIPIENT_MESSAGE),
                400,
                GENERIC_SHARE_RECIPIENT_MESSAGE,
            ),
            (
                ShareValidationError(GENERIC_SHARE_SELF_MESSAGE),
                400,
                GENERIC_SHARE_SELF_MESSAGE,
            ),
            (
                ShareConflictError(GENERIC_SHARE_CONFLICT_MESSAGE),
                409,
                GENERIC_SHARE_CONFLICT_MESSAGE,
            ),
            (
                ShareValidationError("<script>alert('xss')</script> Invalid recipient."),
                400,
                "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt; Invalid recipient.",
            ),
            (
                ShareError("raw db secret leak"),
                500,
                "Unable to share this file right now. Please try again later.",
            ),
        ]

        with patch(
            "app.files.routes.get_dashboard_file_items",
            return_value=[self.dashboard_item],
        ):
            for exc, expected_status, expected_text in cases:
                with self.subTest(exc=type(exc).__name__, status=expected_status):
                    with (
                        patch("app.files.routes.share_encrypted_file", side_effect=exc),
                        patch("app.files.routes.log_event") as mock_case_audit,
                    ):
                        resp = self.client.post(
                            f"/files/{self.file_id}/share",
                            data={
                                "csrf_token": csrf_token,
                                "recipient_email": "recipient@example.com",
                                "owner_password": "secret-pw-value",
                            },
                        )
                    self.assertEqual(resp.status_code, expected_status)
                    if isinstance(exc, ShareNotFoundOrDeniedError):
                        mock_case_audit.assert_called_once_with(
                            action="share.grant",
                            result="denied",
                            actor_user_id=self.owner_id,
                            file_id=None,
                        )
                    elif isinstance(exc, ShareConflictError):
                        mock_case_audit.assert_called_once_with(
                            action="share.grant",
                            result="denied",
                            actor_user_id=self.owner_id,
                            file_id=str(self.file_id),
                        )
                    elif isinstance(exc, ShareAuthenticationError):
                        mock_case_audit.assert_called_once_with(
                            action="share.grant",
                            result="failure",
                            actor_user_id=self.owner_id,
                            file_id=str(self.file_id),
                        )
                    else:
                        mock_case_audit.assert_called_once_with(
                            action="share.grant",
                            result="failure",
                            actor_user_id=self.owner_id,
                            file_id=None,
                        )
                    self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
                    body = resp.get_data(as_text=True)
                    self.assertIn("Your Accessible Files", body)
                    alert_match = re.search(
                        r'<div class="alert alert-error" role="alert">(.*?)</div>',
                        body,
                        re.DOTALL,
                    )
                    self.assertIsNotNone(alert_match, "Dashboard alert area not found.")
                    self.assertIn(expected_text, alert_match.group(1))
                    self.assertNotIn("<script>alert('xss')</script>", body)
                    self.assertNotIn("raw db secret leak", body)
                    self.assertNotIn("secret-pw-value", body)
                    self.assertNotIn("PRIVATE KEY", body)
                    self.assertNotIn("wrapped_dek", body)
                    pw_input_match = re.search(
                        r'<input\b[^>]*name="owner_password"[^>]*>',
                        body,
                        re.IGNORECASE,
                    )
                    self.assertIsNotNone(pw_input_match)
                    self.assertNotIn("value=", pw_input_match.group(0).lower())

    def test_unexpected_exception_returns_generic_500_without_leaks(self) -> None:
        csrf_token = self._login_session()
        submitted_password = "Owner-Unexpected-Error-Password!2026"
        sensitive_text = "SENSITIVE_DB_PASSWORD_AND_PRIVATE_KEY_TRACEBACK"

        with (
            patch(
                "app.files.routes.share_encrypted_file",
                side_effect=RuntimeError(sensitive_text),
            ),
            patch(
                "app.files.routes.get_dashboard_file_items",
                return_value=[self.dashboard_item],
            ),
            patch("app.files.routes.log_event") as mock_unexp_audit,
            self.assertNoLogs(level=logging.DEBUG),
        ):
            resp = self.client.post(
                f"/files/{self.file_id}/share",
                data={
                    "csrf_token": csrf_token,
                    "recipient_email": "recipient@example.com",
                    "owner_password": submitted_password,
                },
            )

        self.assertEqual(resp.status_code, 500)
        mock_unexp_audit.assert_called_once_with(
            action="share.grant",
            result="failure",
            actor_user_id=self.owner_id,
            file_id=None,
        )
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        body = resp.get_data(as_text=True)
        self.assertIn("Your Accessible Files", body)
        alert_match = re.search(
            r'<div class="alert alert-error" role="alert">(.*?)</div>',
            body,
            re.DOTALL,
        )
        self.assertIsNotNone(alert_match, "Dashboard alert area not found.")
        self.assertIn(
            "Unable to share this file right now. Please try again later.",
            alert_match.group(1),
        )
        self.assertNotIn(sensitive_text, body)
        self.assertNotIn(submitted_password, body)
        self.assertNotIn("Traceback", body)
        self.assertNotIn("PRIVATE KEY", body)
        self.assertNotIn("wrapped_dek", body)

    def test_share_rate_limit_enforced(self) -> None:
        self.app.config["SHARE_RATE_LIMIT"] = "2 per minute"
        csrf_token = self._login_session()

        with (
            patch(
                "app.files.routes.share_encrypted_file",
                side_effect=ShareAuthenticationError(GENERIC_SHARE_AUTH_MESSAGE),
            ),
            patch("app.files.routes.log_event"),
        ):
            for _ in range(2):
                resp = self.client.post(
                    f"/files/{self.file_id}/share",
                    data={
                        "csrf_token": csrf_token,
                        "recipient_email": "recipient@example.com",
                        "owner_password": "wrong",
                    },
                )
                self.assertEqual(resp.status_code, 401)

            limited = self.client.post(
                f"/files/{self.file_id}/share",
                data={
                    "csrf_token": csrf_token,
                    "recipient_email": "recipient@example.com",
                    "owner_password": "wrong",
                },
            )
            self.assertEqual(limited.status_code, 429)

    def test_dashboard_share_form_shown_only_for_owner_and_configured_safely(self) -> None:
        shared_file_id = uuid4()
        shared_item = DashboardFileItem(
            id=str(shared_file_id),
            short_id=str(shared_file_id)[:8],
            original_size_display="2.0 KiB",
            encrypted_size_display="2.0 KiB",
            uploaded_at_display="2026-12-24 14:30 UTC",
            permission="download",
            is_owner=False,
        )
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.owner_id
            sess["username"] = "owner_01"
            sess["email"] = self.owner_email
            sess["account_status"] = "active"

        with patch(
            "app.auth.routes.get_dashboard_file_items",
            return_value=[self.dashboard_item, shared_item],
        ):
            resp = self.client.get("/dashboard")

        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)

        # Owner file has a POST share form targeting /files/<owner_file_id>/share
        owner_action = f"/files/{self.file_id}/share"
        shared_action = f"/files/{shared_file_id}/share"
        self.assertIn(owner_action, body)
        self.assertNotIn(shared_action, body)
        self.assertIn("Shared access only", body)
        self.assertIn("Encrypted filename", body)
        self.assertEqual(body.count('class="share-form"'), 1)

        form_match = re.search(
            rf'<form\b[^>]*action="{re.escape(owner_action)}"[^>]*>(.*?)</form>',
            body,
            re.DOTALL | re.IGNORECASE,
        )
        self.assertIsNotNone(form_match, "Owner share form not found on dashboard.")
        form_tag_match = re.search(
            rf'<form\b[^>]*action="{re.escape(owner_action)}"[^>]*>',
            body,
            re.IGNORECASE,
        )
        self.assertIsNotNone(form_tag_match)
        self.assertIn('method="post"', form_tag_match.group(0).lower())

        form_html = form_match.group(1)
        self.assertTrue(_extract_csrf_token(form_html))
        self.assertIn('name="recipient_email"', form_html)
        self.assertIn('type="email"', form_html)
        self.assertIn('name="owner_password"', form_html)
        self.assertIn('type="password"', form_html)
        self.assertIn(">Share File<", form_html)

        # Owner password input must not prepopulate or retain a value.
        pw_input_match = re.search(
            r'<input\b[^>]*name="owner_password"[^>]*>',
            form_html,
            re.IGNORECASE,
        )
        self.assertIsNotNone(pw_input_match)
        self.assertNotIn("value=", pw_input_match.group(0).lower())

        # No hidden identity, key version, object key, or crypto fields in the form.
        for forbidden in (
            'name="owner_id"',
            'name="owner_email"',
            'name="key_version"',
            'name="object_key"',
            'name="wrapped_dek"',
            'name="private_key"',
            "PRIVATE KEY",
        ):
            self.assertNotIn(forbidden, form_html)

    def test_dashboard_share_success_and_error_messages_render_safely(self) -> None:
        csrf_token = self._login_session()
        submitted_password = "Owner-UI-Password!2026"
        fake_result = ShareResult(
            file_access_id=uuid4(),
            access_policy_id=uuid4(),
            file_id=self.file_id,
            recipient_user_id=self.recipient_id,
            permission="download",
            key_version=2,
            granted_at=datetime(2026, 12, 24, 15, 0, 0, tzinfo=timezone.utc),
        )

        with (
            patch(
                "app.files.routes.share_encrypted_file",
                return_value=fake_result,
            ),
            patch(
                "app.files.routes.get_dashboard_file_items",
                return_value=[self.dashboard_item],
            ),
            patch("app.files.routes.log_event"),
        ):
            resp = self.client.post(
                f"/files/{self.file_id}/share",
                data={
                    "csrf_token": csrf_token,
                    "recipient_email": "recipient@example.com",
                    "owner_password": submitted_password,
                },
            )

        self.assertEqual(resp.status_code, 201)
        body = resp.get_data(as_text=True)
        self.assertIn("File shared successfully", body)
        self.assertIn(str(self.file_id), body)
        self.assertIn("download", body)
        self.assertNotIn(submitted_password, body)
        self.assertNotIn("key_version", body)
        self.assertNotIn("wrapped_dek", body)
        self.assertNotIn("PRIVATE KEY", body)

        # Password input stays empty after submission.
        pw_input_match = re.search(
            r'<input\b[^>]*name="owner_password"[^>]*>',
            body,
            re.IGNORECASE,
        )
        self.assertIsNotNone(pw_input_match)
        self.assertNotIn("value=", pw_input_match.group(0).lower())

        # share_error renders cleanly and escapes HTML.
        with self.app.test_request_context("/dashboard"):
            with self.client.session_transaction() as sess:
                sess["user_id"] = self.owner_id
            error_html = render_template(
                "dashboard.html",
                username="owner_01",
                email=self.owner_email,
                account_status="active",
                share_error="<script>alert('xss')</script> Unable to share file.",
                accessible_files=[self.dashboard_item],
            )
        self.assertIn("Unable to share file.", error_html)
        self.assertIn("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;", error_html)
        self.assertNotIn("<script>alert('xss')</script>", error_html)

    def test_dashboard_non_owner_never_sees_decrypted_filename_or_share_form(self) -> None:
        shared_file_id = uuid4()
        shared_item = DashboardFileItem(
            id=str(shared_file_id),
            short_id=str(shared_file_id)[:8],
            original_size_display="3.0 KiB",
            encrypted_size_display="3.1 KiB",
            uploaded_at_display="2026-12-24 16:00 UTC",
            permission="download",
            is_owner=False,
        )
        with self.client.session_transaction() as sess:
            sess["user_id"] = str(self.recipient_id)
            sess["username"] = "bob_02"
            sess["email"] = "bob@example.com"
            sess["account_status"] = "active"

        with patch(
            "app.auth.routes.get_dashboard_file_items",
            return_value=[shared_item],
        ):
            resp = self.client.get("/dashboard")

        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertIn("Encrypted filename", body)
        self.assertIn(shared_item.short_id, body)
        self.assertIn(f"/files/{shared_file_id}/download", body)
        self.assertNotIn(f"/files/{shared_file_id}/share", body)
        self.assertNotIn('class="share-form"', body)
        self.assertNotIn(">Share File<", body)
        self.assertIn("Shared access only", body)

    def test_share_audit_failure_logs_sanitized_warning_without_recipient_data(self) -> None:
        csrf_token = self._login_session()
        secret_recipient = "secret-recipient@example.com"
        secret_pw = "Owner-Pw-Secret!2026"
        with (
            patch(
                "app.files.routes.share_encrypted_file",
                side_effect=ShareConflictError(GENERIC_SHARE_CONFLICT_MESSAGE),
            ),
            patch(
                "app.files.routes.log_event",
                side_effect=AuditRepositoryError("postgresql://secret-dsn"),
            ),
            patch(
                "app.files.routes.get_dashboard_file_items",
                return_value=[self.dashboard_item],
            ),
            self.assertLogs("app.files.routes", level="WARNING") as log_ctx,
        ):
            resp = self.client.post(
                f"/files/{self.file_id}/share",
                data={
                    "csrf_token": csrf_token,
                    "recipient_email": secret_recipient,
                    "owner_password": secret_pw,
                },
            )
        self.assertEqual(resp.status_code, 409)
        joined = "\n".join(log_ctx.output)
        self.assertIn("action=share.grant", joined)
        self.assertIn("result=denied", joined)
        self.assertIn("error=AuditRepositoryError", joined)
        self.assertNotIn(secret_recipient, joined)
        self.assertNotIn(secret_pw, joined)
        self.assertNotIn("secret-dsn", joined)


if __name__ == "__main__":
    unittest.main()
