"""Settings from environment / .env (pydantic-settings)."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # WHY sqlite default: zero-setup local run; production/CI use Postgres via DATABASE_URL.
    database_url: str = "sqlite:///./sentinel.db"
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    embedding_provider: str = "hash"
    tool_transport: str = "mcp"
    max_steps: int = 8
    # Signs login tokens. Empty => a random per-process key (everyone is logged out on restart).
    secret_key: str = ""
    # Rough USD per 1M tokens, only for the audit-log cost estimate.
    price_in_per_m: float = 3.0
    price_out_per_m: float = 15.0


@lru_cache
def get_settings() -> Settings:
    return Settings()
