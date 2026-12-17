"""Application settings loaded from environment variables."""

from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime configuration for CyberRecall AI backend."""

    app_name: str = Field(default="CyberRecall AI", alias="APP_NAME")
    environment: str = Field(default="development", alias="ENVIRONMENT")
    debug: bool = Field(default=False, alias="DEBUG")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")

    database_url: str = Field(
        default="sqlite:///./cyberrecall.db",
        alias="DATABASE_URL",
    )
    cors_origins_raw: str = Field(
        default=(
            "http://localhost:3000,"
            "http://127.0.0.1:3000,"
            "http://localhost:5173,"
            "http://127.0.0.1:5173,"
            "https://ais-dev-gd7sq7atv2pr7nhluzmusc-389722754987.asia-southeast1.run.app,"
            "https://ais-pre-gd7sq7atv2pr7nhluzmusc-389722754987.asia-southeast1.run.app"
        ),
        alias="CORS_ORIGINS",
    )
    cors_origin_regex: str | None = Field(
        default=r"^https://ais-(dev|pre)-[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)?\.run\.app$",
        alias="CORS_ORIGIN_REGEX",
    )

    # Hindsight persistent memory configuration (kept strictly server-side)
    hindsight_enabled: bool = Field(default=False, alias="HINDSIGHT_ENABLED")
    hindsight_api_url: str = Field(default="", alias="HINDSIGHT_API_URL")
    hindsight_api_key: str = Field(default="", alias="HINDSIGHT_API_KEY")
    hindsight_bank_id: str = Field(
        default="cyberrecall-soc",
        alias="HINDSIGHT_BANK_ID",
    )
    hindsight_timeout_seconds: float = Field(
        default=30.0,
        ge=1.0,
        le=300.0,
        alias="HINDSIGHT_TIMEOUT_SECONDS",
    )
    hindsight_max_attempts: int = Field(
        default=3,
        ge=1,
        le=10,
        alias="HINDSIGHT_MAX_ATTEMPTS",
    )
    hindsight_retry_base_delay_seconds: float = Field(
        default=0.5,
        ge=0.0,
        le=10.0,
        alias="HINDSIGHT_RETRY_BASE_DELAY_SECONDS",
    )

    # Configurable LLM provider for the AI Investigation Agent (server-side only)
    llm_provider: str = Field(default="gemini", alias="LLM_PROVIDER")
    llm_model: str = Field(default="gemini-4-hydrogen", alias="LLM_MODEL")
    llm_api_key: str = Field(default="", alias="LLM_API_KEY")
    gemini_api_key: str = Field(default="", alias="GEMINI_API_KEY")
    llm_base_url: str = Field(default="", alias="LLM_BASE_URL")
    llm_timeout_seconds: float = Field(
        default=45.0,
        ge=2.0,
        le=300.0,
        alias="LLM_TIMEOUT_SECONDS",
    )
    llm_max_attempts: int = Field(
        default=3,
        ge=1,
        le=10,
        alias="LLM_MAX_ATTEMPTS",
    )
    llm_retry_base_delay_seconds: float = Field(
        default=0.75,
        ge=0.0,
        le=10.0,
        alias="LLM_RETRY_BASE_DELAY_SECONDS",
    )

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    @property
    def cors_origins(self) -> List[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [
            origin.strip()
            for origin in self.cors_origins_raw.split(",")
            if origin.strip()
        ]

    @property
    def effective_cors_origin_regex(self) -> str | None:
        """Return optional CORS regex pattern when configured."""
        if self.cors_origin_regex is None:
            return None
        pattern = self.cors_origin_regex.strip()
        return pattern or None

    @property
    def effective_llm_api_key(self) -> str:
        """Resolve provider API key while keeping credentials strictly server-side."""
        if self.llm_api_key.strip():
            return self.llm_api_key.strip()
        if self.llm_provider.strip().lower() == "gemini" and self.gemini_api_key.strip():
            return self.gemini_api_key.strip()
        return ""


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
