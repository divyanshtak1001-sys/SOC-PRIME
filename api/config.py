"""Application configuration for SOC Prime using pydantic-settings."""

from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment and .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="SOC_PRIME_",
        extra="ignore",
    )

    # Server configuration
    host: str = Field(default="127.0.0.1", description="Local API/UI binding host (localhost)")
    port: int = Field(default=8000, description="Local API/UI binding port")
    collector_host: str = Field(
        default="127.0.0.1",
        description="Loopback-only collector listener IP",
    )
    collector_port: int = Field(default=8001, description="Scoped collector listener port")
    collector_offline_threshold_seconds: int = Field(
        default=120,
        description="Seconds without heartbeat before marking collector offline",
    )
    environment: str = Field(
        default="development", description="Environment: development, test, production"
    )
    log_level: str = Field(default="INFO", description="Logging level")

    @field_validator("host", "collector_host")
    @classmethod
    def forbid_wildcard_bind(cls, v: str) -> str:
        """Never allow binding to 0.0.0.0 or :: wildcard addresses."""
        cleaned = v.strip()
        if cleaned in ("0.0.0.0", "::", "*"):  # noqa: S104 - explicitly rejecting wildcard bind
            raise ValueError(
                "Binding to wildcard address '0.0.0.0' or '::' is forbidden; "
                "use 127.0.0.1 or a specific trusted interface address."
            )
        return cleaned

    # Security secrets (must be supplied via .env / environment; fail-closed if empty)
    secret_key: SecretStr = Field(
        default=SecretStr(""),
        description="Application secret key for session auth (loaded from SOC_PRIME_SECRET_KEY)",
    )
    collector_token: SecretStr = Field(
        default=SecretStr(""),
        description="Dedicated bearer token for the collector endpoint (loaded from SOC_PRIME_COLLECTOR_TOKEN)",
    )

    # Optional AI investigation provider. Secrets are backend-only and never exposed by APIs.
    llm_provider: str = Field(
        default="ollama", description="AI provider: gemini, ollama, or disabled"
    )
    gemini_api_key: SecretStr = Field(default=SecretStr(""), description="Gemini API key")
    gemini_model: str = Field(
        default="gemini-3.5-flash-lite", description="Gemini Interactions model ID"
    )
    gemini_timeout_seconds: int = Field(default=60, ge=5, le=120)

    # Database
    database_url: str = Field(
        default="sqlite:///./soc_prime.db",
        description="Database connection URL",
    )

    # Ingestion safety limits
    max_batch_size: int = Field(default=1000, description="Maximum number of events per batch")
    max_request_body_bytes: int = Field(
        default=10 * 1024 * 1024, description="Max request body size in bytes (10MB)"
    )
    max_upload_bytes: int = Field(
        default=50 * 1024 * 1024, description="Max upload file size in bytes (50MB)"
    )

    # Rate limiting (requests per minute)
    rate_limit_ingest: int = Field(default=60, description="Ingest requests per minute")
    rate_limit_api: int = Field(default=120, description="API requests per minute")

    # CORS settings
    cors_origins: list[str] = Field(
        default=["http://localhost:3000"],
        description="Allowed CORS origins (UI origin only)",
    )


@lru_cache
def get_settings() -> Settings:
    """Cached settings singleton."""
    return Settings()
