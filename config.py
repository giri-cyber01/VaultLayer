"""Application configuration classes for VaultLayer."""

from datetime import timedelta
import os
from pathlib import Path
import secrets

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent


def load_local_env() -> list[str]:
    """Load local env files outside production without overriding real env vars.

    Precedence (highest to lowest):
      1. Existing process environment variables (override=False)
      2. .env.local (e.g., Neon CLI deployment values)
      3. .env (general local development values)
    """
    if os.environ.get("FLASK_ENV", "development").strip().lower() == "production":
        return []

    loaded: list[str] = []
    for filename in (".env.local", ".env"):
        env_path = BASE_DIR / filename
        if env_path.is_file():
            load_dotenv(dotenv_path=env_path, override=False)
            loaded.append(filename)
    return loaded


load_local_env()


class BaseConfig:
    """Shared defaults across all environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY")

    # Neon PostgreSQL connection settings (never hardcoded; read from env).
    DATABASE_URL = os.environ.get("DATABASE_URL")
    DB_CONNECT_TIMEOUT = int(os.environ.get("DB_CONNECT_TIMEOUT", "10"))

    # S3-compatible private object storage settings (e.g., Neon Object Storage).
    S3_ENDPOINT_URL = os.environ.get("S3_ENDPOINT_URL")
    S3_BUCKET_NAME = os.environ.get("S3_BUCKET_NAME")
    S3_REGION = os.environ.get("S3_REGION")
    S3_ACCESS_KEY_ID = os.environ.get("S3_ACCESS_KEY_ID")
    S3_SECRET_ACCESS_KEY = os.environ.get("S3_SECRET_ACCESS_KEY")

    # Approved security & storage defaults (bytes / bits).
    # Allow 64 KiB for multipart/form-data headers, boundaries, and CSRF field
    # while routes keep enforcing MAX_UPLOAD_BYTES (5 MiB) on actual file data.
    MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", 5 * 1024 * 1024))
    MULTIPART_OVERHEAD_BYTES = 64 * 1024
    MAX_CONTENT_LENGTH = MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES
    USER_QUOTA_BYTES = int(os.environ.get("USER_QUOTA_BYTES", 25 * 1024 * 1024))
    GLOBAL_QUOTA_BYTES = int(os.environ.get("GLOBAL_QUOTA_BYTES", 4 * 1024 * 1024 * 1024))
    RSA_KEY_SIZE = 2048
    AES_KEY_SIZE = 256

    # Session & cookie security defaults.
    SESSION_COOKIE_NAME = "vaultlayer_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=int(os.environ.get("SESSION_LIFETIME_MINUTES", "30"))
    )

    # CSRF protection (Flask-WTF).
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Rate limiting (Flask-Limiter).
    # Note: "memory://" is safe only for local development or single-worker
    # prototypes. For multi-worker production deployments, set
    # RATELIMIT_STORAGE_URI to a shared backend (e.g., Redis).
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    RATELIMIT_SWALLOW_ERRORS = False
    REGISTER_RATE_LIMIT = os.environ.get("REGISTER_RATE_LIMIT", "5 per minute;20 per hour")
    LOGIN_RATE_LIMIT = os.environ.get("LOGIN_RATE_LIMIT", "10 per minute;60 per hour")
    UPLOAD_RATE_LIMIT = os.environ.get("UPLOAD_RATE_LIMIT", "10 per minute;30 per hour")
    DOWNLOAD_RATE_LIMIT = os.environ.get("DOWNLOAD_RATE_LIMIT", "10 per minute;30 per hour")
    SHARE_RATE_LIMIT = os.environ.get("SHARE_RATE_LIMIT", "10 per minute;30 per hour")
    REVOKE_RATE_LIMIT = os.environ.get("REVOKE_RATE_LIMIT", "10 per minute;30 per hour")

    DEBUG = False
    TESTING = False

    @classmethod
    def validate(cls) -> None:
        """Override in subclasses that require strict environment checks."""


class DevelopmentConfig(BaseConfig):
    """Local development settings."""

    ENV_NAME = "development"
    DEBUG = True
    SESSION_COOKIE_SECURE = False
    # Generate an ephemeral key when unset locally; never hardcode a static secret.
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)


class TestingConfig(BaseConfig):
    """Automated test suite settings."""

    ENV_NAME = "testing"
    TESTING = True
    DEBUG = False
    SESSION_COOKIE_SECURE = False
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    RATELIMIT_STORAGE_URI = "memory://"


class ProductionConfig(BaseConfig):
    """Production settings — must never fall back to default or generated secrets."""

    ENV_NAME = "production"
    DEBUG = False
    SESSION_COOKIE_SECURE = True
    MIN_SECRET_KEY_LENGTH = 32
    _MIN_SECRET_KEY_UNIQUE_CHARS = 8
    _WEAK_SECRET_KEY_MARKERS = (
        "changeme",
        "change-me",
        "replace-me",
        "placeholder",
        "your-secret",
        "example-secret",
        "default-secret",
    )

    @classmethod
    def validate(cls) -> None:
        secret_key = os.environ.get("SECRET_KEY", "").strip()
        if not secret_key:
            raise RuntimeError(
                "Missing required SECRET_KEY environment variable for production."
            )
        if len(secret_key) < cls.MIN_SECRET_KEY_LENGTH:
            raise RuntimeError(
                "SECRET_KEY environment variable must be at least 32 characters in production."
            )
        lowered = secret_key.lower()
        if len(set(secret_key)) < cls._MIN_SECRET_KEY_UNIQUE_CHARS or any(
            marker in lowered for marker in cls._WEAK_SECRET_KEY_MARKERS
        ):
            raise RuntimeError(
                "SECRET_KEY environment variable is too weak for production."
            )

        database_url = os.environ.get("DATABASE_URL", "").strip()
        if not database_url:
            raise RuntimeError(
                "Missing required DATABASE_URL environment variable for production."
            )

        cls.SECRET_KEY = secret_key
        cls.DATABASE_URL = database_url


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(config_name: str | None = None) -> type[BaseConfig]:
    """Return the configuration class for the given environment name."""
    selected = (config_name or os.environ.get("FLASK_ENV") or "development").strip().lower()
    if selected not in CONFIG_MAP:
        valid_names = ", ".join(sorted(CONFIG_MAP))
        raise ValueError(f"Unknown configuration '{selected}'. Choose one of: {valid_names}.")
    return CONFIG_MAP[selected]
