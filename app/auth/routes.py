"""Flask authentication routes for VaultLayer.

Connects the existing ``register_user()`` and ``authenticate_user()`` services
to browser routes without duplicating cryptographic or database logic.

Security rules:
    - All POST routes require a valid CSRF token (global ``CSRFProtect``).
    - ``register_user()``'s one-time recovery credential is rendered directly
      in the POST response with ``Cache-Control: no-store`` and is NEVER saved
      in the session, URL, flash messages, database, or logs.
    - Flask sessions store ONLY non-sensitive identity fields (``user_id``,
      ``username``, ``email``, ``account_status``). Decrypted private keys,
      passwords, and password hashes NEVER enter sessions, templates, or JS.
"""

from collections.abc import Callable
from functools import wraps
import hmac
import logging

from flask import (
    Blueprint,
    current_app,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.auth.authentication import (
    GENERIC_AUTH_FAILURE_MESSAGE,
    AuthenticationError,
    InvalidCredentialsError,
    authenticate_user,
)
from app.auth.registration import (
    RegistrationConflictError,
    RegistrationError,
    RegistrationValidationError,
    register_user,
)
from app.extensions import limiter
from app.files.download import get_dashboard_file_items
from app.models.audit_repository import AuditRepositoryError, log_event
from app.models.file_repository import FileRepositoryError


logger = logging.getLogger(__name__)
auth_bp = Blueprint("auth", __name__)


def _safe_log_auth_event(
    *,
    action: str,
    result: str,
    actor_user_id: object = None,
) -> None:
    """Append an auth audit event in its own transaction without failing routes."""
    try:
        log_event(
            action=action,
            result=result,
            actor_user_id=actor_user_id,  # type: ignore[arg-type]
            file_id=None,
        )
    except (AuditRepositoryError, ValueError) as exc:
        # Emit only safe metadata — never credentials, identities, or raw DB errors.
        logger.warning(
            "Audit log write failed: action=%s result=%s error=%s",
            action,
            result,
            type(exc).__name__,
        )


def _apply_no_store(response):
    """Prevent browsers or proxies from caching sensitive auth/recovery pages."""
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


def _is_authenticated() -> bool:
    """Return True when the session holds an authenticated user identifier."""
    user_id = session.get("user_id")
    return isinstance(user_id, str) and bool(user_id)


def login_required(view: Callable) -> Callable:
    """Redirect unauthenticated visitors to the login page."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not _is_authenticated():
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def _register_limit() -> str:
    return current_app.config["REGISTER_RATE_LIMIT"]


def _login_limit() -> str:
    return current_app.config["LOGIN_RATE_LIMIT"]


@auth_bp.get("/register")
def register_page():
    if _is_authenticated():
        return redirect(url_for("auth.dashboard"))
    return _apply_no_store(make_response(render_template("register.html", form_data={})))


@auth_bp.post("/register")
@limiter.limit(_register_limit)
def register_submit():
    if _is_authenticated():
        return redirect(url_for("auth.dashboard"))

    username = request.form.get("username", "")
    email = request.form.get("email", "")
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    form_data = {"username": username, "email": email}

    # Server-side required checks without stripping passwords.
    if not username or not email or not password or not confirm_password:
        return (
            _apply_no_store(
                make_response(
                    render_template(
                        "register.html",
                        error="All fields are required.",
                        form_data=form_data,
                    ),
                    400,
                )
            )
        )

    if not hmac.compare_digest(password.encode("utf-8"), confirm_password.encode("utf-8")):
        return (
            _apply_no_store(
                make_response(
                    render_template(
                        "register.html",
                        error="Passwords do not match.",
                        form_data=form_data,
                    ),
                    400,
                )
            )
        )

    try:
        result = register_user(username=username, email=email, password=password)
    except RegistrationValidationError as exc:
        return _apply_no_store(
            make_response(
                render_template(
                    "register.html", error=str(exc), form_data=form_data
                ),
                400,
            )
        )
    except RegistrationConflictError:
        _safe_log_auth_event(
            action="auth.register",
            result="failure",
            actor_user_id=None,
        )
        return _apply_no_store(
            make_response(
                render_template(
                    "register.html",
                    error="An account with that username or email already exists.",
                    form_data=form_data,
                ),
                409,
            )
        )
    except RegistrationError:
        _safe_log_auth_event(
            action="auth.register",
            result="failure",
            actor_user_id=None,
        )
        return _apply_no_store(
            make_response(
                render_template(
                    "register.html",
                    error="Unable to create your account right now. Please try again later.",
                    form_data=form_data,
                ),
                503,
            )
        )

    recovery_credential = result.recovery_credential
    registered_username = result.user.username
    del result

    # Display recovery credential strictly once in this direct POST response.
    return _apply_no_store(
        make_response(
            render_template(
                "register_success.html",
                username=registered_username,
                recovery_credential=recovery_credential,
            ),
            201,
        )
    )


@auth_bp.get("/login")
def login():
    if _is_authenticated():
        return redirect(url_for("auth.dashboard"))
    return _apply_no_store(make_response(render_template("login.html", email="")))


@auth_bp.post("/login")
@limiter.limit(_login_limit)
def login_submit():
    if _is_authenticated():
        return redirect(url_for("auth.dashboard"))

    email = request.form.get("email", "")
    password = request.form.get("password", "")

    if not email or not password:
        return _apply_no_store(
            make_response(
                render_template(
                    "login.html",
                    error=GENERIC_AUTH_FAILURE_MESSAGE,
                    email=email,
                ),
                400,
            )
        )

    try:
        auth_result = authenticate_user(email=email, password=password)
    except InvalidCredentialsError:
        _safe_log_auth_event(
            action="auth.login",
            result="failure",
            actor_user_id=None,
        )
        return _apply_no_store(
            make_response(
                render_template(
                    "login.html",
                    error=GENERIC_AUTH_FAILURE_MESSAGE,
                    email=email,
                ),
                401,
            )
        )
    except AuthenticationError:
        _safe_log_auth_event(
            action="auth.login",
            result="failure",
            actor_user_id=None,
        )
        return _apply_no_store(
            make_response(
                render_template(
                    "login.html",
                    error="Unable to sign in right now. Please try again later.",
                    email=email,
                ),
                503,
            )
        )

    authenticated_user_id = auth_result.user.id

    # Clear any prior session to prevent session fixation, then store only the
    # minimum non-sensitive identity fields (never private keys or hashes).
    session.clear()
    session.permanent = True
    session["user_id"] = str(authenticated_user_id)
    session["username"] = auth_result.user.username
    session["email"] = auth_result.user.email
    session["account_status"] = auth_result.user.account_status
    del auth_result

    _safe_log_auth_event(
        action="auth.login",
        result="success",
        actor_user_id=authenticated_user_id,
    )

    return redirect(url_for("auth.dashboard"))


@auth_bp.post("/logout")
def logout():
    user_id = session.get("user_id")
    is_authenticated = isinstance(user_id, str) and bool(user_id)
    session.clear()
    if is_authenticated:
        _safe_log_auth_event(
            action="auth.logout",
            result="success",
            actor_user_id=user_id,
        )
    return redirect(url_for("auth.login"))


@auth_bp.get("/dashboard")
@login_required
def dashboard():
    accessible_files = []
    files_error = None
    try:
        accessible_files = get_dashboard_file_items(session["user_id"])
    except (FileRepositoryError, ValueError):
        files_error = "Unable to load your accessible files right now."

    return _apply_no_store(
        make_response(
            render_template(
                "dashboard.html",
                username=session.get("username", ""),
                email=session.get("email", ""),
                account_status=session.get("account_status", ""),
                accessible_files=accessible_files,
                files_error=files_error,
            )
        )
    )
