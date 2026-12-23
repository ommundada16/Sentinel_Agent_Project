"""Settings from environment / .env (pydantic-settings)."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


# All settings (database URL, Groq key, model, secret key...), read from environment variables or the .env
# file.
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # WHY sqlite default: zero-setup local run; production/CI use Postgres via DATABASE_URL.
    database_url: str = "sqlite:///./sentinel.db"
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    embedding_provider: str = "hash"
    tool_transport: str = "mcp"
    max_steps: int = 8
    provenance_enabled: bool = True  # the gate that ties every write to the user's own words
    writes_frozen: bool = False  # emergency stop: no tool may change anything
    # Signs login tokens. Empty => a random per-process key (everyone is logged out on restart).
    secret_key: str = ""
    # Rough USD per 1M tokens, only for the audit-log cost estimate.
    price_in_per_m: float = 3.0
    price_out_per_m: float = 15.0


# Returns the one shared Settings object.
# @lru_cache = it is built once and reused, not re-read every time.
@lru_cache
def get_settings() -> Settings:
    return Settings()
