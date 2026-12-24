"""Application configuration classes for VaultLayer."""

import os
import secrets

from dotenv import load_dotenv


# Load a local .env file only outside production.
# Existing environment variables always take precedence (override=False).
if os.environ.get("FLASK_ENV", "development").strip().lower() != "production":
    load_dotenv(override=False)


class BaseConfig:
    """Shared defaults across all environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY")

    # Approved security & storage defaults (bytes / bits).
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_BYTES", 5 * 1024 * 1024))
    USER_QUOTA_BYTES = int(os.environ.get("USER_QUOTA_BYTES", 25 * 1024 * 1024))
    GLOBAL_QUOTA_BYTES = int(os.environ.get("GLOBAL_QUOTA_BYTES", 4 * 1024 * 1024 * 1024))
    RSA_KEY_SIZE = 2048
    AES_KEY_SIZE = 256

    # Safe cookie defaults.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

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


class ProductionConfig(BaseConfig):
    """Production settings — must never fall back to default or generated secrets."""

    ENV_NAME = "production"
    DEBUG = False
    SESSION_COOKIE_SECURE = True

    @classmethod
    def validate(cls) -> None:
        secret_key = os.environ.get("SECRET_KEY", "").strip()
        if not secret_key:
            raise RuntimeError(
                "Missing required SECRET_KEY environment variable for production."
            )
        cls.SECRET_KEY = secret_key
        # Future tasks will also require DATABASE_URL and Neon Object Storage
        # credentials here before connecting those services.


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
