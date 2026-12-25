"""VaultLayer Flask application factory."""

from flask import Flask, jsonify, render_template, request
from flask_wtf.csrf import CSRFError
from werkzeug.middleware.proxy_fix import ProxyFix

from app.auth.routes import auth_bp
from app.extensions import csrf, limiter
from app.files.routes import files_bp
from app.models.database import init_db
from config import get_config


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    config_cls = get_config(config_name)
    config_cls.validate()

    app = Flask(__name__)
    app.config.from_object(config_cls)

    if app.config.get("ENV_NAME") == "production":
        # Trust Render's single reverse-proxy hop for client IP, scheme, and host
        # so rate limiting (get_remote_address) and HTTPS checks behave accurately.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    init_db(app)
    csrf.init_app(app)
    limiter.init_app(app)

    register_security_headers(app)
    register_error_handlers(app)
    register_routes(app)
    app.register_blueprint(auth_bp)
    app.register_blueprint(files_bp)

    return app


def register_security_headers(app: Flask) -> None:
    """Attach baseline HTTP security headers to every response."""

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if app.config.get("ENV_NAME") == "production" and request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000",
            )
        return response


def register_error_handlers(app: Flask) -> None:
    """Return safe, generic HTTP error responses without internal details."""

    @app.errorhandler(CSRFError)
    def handle_csrf_error(_exc: CSRFError):
        return (
            render_template(
                "error.html",
                status_code=400,
                title="Invalid Request Token",
                message="Your form session expired or the security token was invalid. Please reload the page and try again.",
            ),
            400,
        )

    @app.errorhandler(413)
    def handle_file_too_large(_exc):
        return (
            render_template(
                "error.html",
                status_code=413,
                title="File Too Large",
                message="Uploaded files must not exceed the 5 MiB limit.",
            ),
            413,
        )

    @app.errorhandler(429)
    def handle_rate_limit(_exc):
        return (
            render_template(
                "error.html",
                status_code=429,
                title="Too Many Requests",
                message="Too many attempts in a short time. Please wait a moment and try again.",
            ),
            429,
        )


def register_routes(app: Flask) -> None:
    """Register foundational public routes."""

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "VaultLayer"}), 200
