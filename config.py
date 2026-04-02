"""
config.py — Environment-based configuration
Swap DATABASE_URL in .env to use PostgreSQL in production.
"""
import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


class Config:
    # ── Core ──────────────────────────────────────────────────────────────
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-key-change-me")
    WTF_CSRF_SECRET_KEY = SECRET_KEY  # Flask-WTF uses same key

    # ── Database ──────────────────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///auth_app.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

    # ── Sessions ──────────────────────────────────────────────────────────
    SESSION_COOKIE_HTTPONLY   = True
    SESSION_COOKIE_SAMESITE   = "Lax"      # "Strict" in production with HTTPS
    SESSION_COOKIE_SECURE     = False       # True in production (HTTPS only)
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=int(os.environ.get("SESSION_LIFETIME_MINUTES", 30))
    )

    # ── CSRF ──────────────────────────────────────────────────────────────
    WTF_CSRF_ENABLED       = True
    WTF_CSRF_TIME_LIMIT    = 3600  # 1 hour

    # ── Rate Limiting ──────────────────────────────────────────────────────
    RATELIMIT_DEFAULT        = "200 per day;50 per hour"
    RATELIMIT_STORAGE_URI    = os.environ.get("REDIS_URL", "memory://")
    RATELIMIT_HEADERS_ENABLED = True

    # ── Auth Settings ──────────────────────────────────────────────────────
    MAX_LOGIN_ATTEMPTS    = int(os.environ.get("MAX_LOGIN_ATTEMPTS", 5))
    LOCKOUT_MINUTES       = int(os.environ.get("LOCKOUT_MINUTES", 15))
    REMEMBER_ME_DAYS      = int(os.environ.get("REMEMBER_ME_DAYS", 7))
    JWT_ACCESS_EXPIRES    = timedelta(hours=1)
    JWT_REFRESH_EXPIRES   = timedelta(days=7)

    # ── Redis (optional) ───────────────────────────────────────────────────
    REDIS_URL = os.environ.get("REDIS_URL", None)


class DevelopmentConfig(Config):
    DEBUG = True
    SQLALCHEMY_ECHO = False  # set True to log SQL queries


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE   = True
    SESSION_COOKIE_SAMESITE = "Strict"
    WTF_CSRF_SSL_STRICT     = True


class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False


config = {
    "development": DevelopmentConfig,
    "production":  ProductionConfig,
    "testing":     TestingConfig,
    "default":     DevelopmentConfig,
}
