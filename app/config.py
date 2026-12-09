from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str
    redis_url: str = "redis://localhost:6379"
    jwt_secret: str
    jwt_expire_minutes: int = 60
    groq_api_key: str
    agent_model: str = "openai/gpt-oss-120b"
    agent_max_steps: int = 8
    virustotal_api_key: str | None = None
    urlscan_api_key: str | None = None
    cors_origins: list[str] = ["http://localhost:5173"]
    max_upload_bytes: int = 5_000_000


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()  # type: ignore[call-arg]
