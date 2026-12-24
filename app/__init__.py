"""VaultLayer Flask application factory."""

from flask import Flask, jsonify, render_template

from config import get_config


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    config_cls = get_config(config_name)
    config_cls.validate()

    app = Flask(__name__)
    app.config.from_object(config_cls)

    register_security_headers(app)
    register_routes(app)

    # Future Blueprints (e.g., auth_bp, files_bp) will be registered here.

    return app


def register_security_headers(app: Flask) -> None:
    """Attach baseline HTTP security headers to every response."""

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response


def register_routes(app: Flask) -> None:
    """Register foundational public routes."""

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "VaultLayer"}), 200
