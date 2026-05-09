import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # Flask
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-change-in-production")
    DEBUG = os.environ.get("DEBUG", "false").lower() == "true"

    # Database — SQLite by default, PostgreSQL when DATABASE_URL is set
    DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///waf.db")
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
    SQLALCHEMY_DATABASE_URI = DATABASE_URL
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Admin credentials (override via env in production)
    ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")

    # Rate limiting
    RATE_LIMIT_THRESHOLD = int(os.environ.get("RATE_LIMIT_THRESHOLD", "100"))  # requests per minute before block
    RATE_LIMIT_BLOCK_DURATION = int(os.environ.get("RATE_LIMIT_BLOCK_DURATION", "300"))  # seconds

    # Reverse proxy target (the backend app the WAF protects)
    PROXY_TARGET = os.environ.get("PROXY_TARGET", "http://localhost:8001")

    # Port
    PORT = int(os.environ.get("PORT", 8000))
