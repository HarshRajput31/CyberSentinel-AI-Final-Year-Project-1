"""Application configuration (12-factor, env-driven).

All settings come from environment variables (see infrastructure/.env.example).
Secrets never have real defaults here.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", case_sensitive=False
    )

    # --- app ---
    app_name: str = "CyberSentinel AI API"
    environment: Literal["development", "test", "production"] = "development"
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"
    log_json: bool = True

    # --- server ---
    host: str = "127.0.0.1"  # localhost bind by default (NFR-003)
    port: int = 8000
    # Comma-separated list of allowed CORS origins (dashboard only).
    cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173"

    # --- security ---
    # SECRET_KEY has NO real default; must be provided via env in every environment.
    secret_key: str = Field(default="CHANGE_ME_IN_ENV", min_length=8)
    jwt_algorithm: str = "HS256"
    access_token_ttl_minutes: int = 30
    refresh_token_ttl_minutes: int = 60 * 24  # 1 day
    login_rate_limit_per_minute: int = 10

    # --- database (SVC-DB) ---
    postgres_host: str = "db"
    postgres_port: int = 5432
    postgres_db: str = "cybersentinel"
    postgres_user: str = "cybersentinel"
    postgres_password: str = "CHANGE_ME_IN_ENV"
    db_pool_size: int = 5
    db_max_overflow: int = 5

    # --- bootstrap admin (first-run only; created by seed if absent) ---
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str = ""  # empty => bootstrap admin NOT auto-created

    # --- retention / resource config file locations ---
    retention_config_path: str = "/app/configs/retention.yaml"
    resource_budget_path: str = "/app/configs/resource_budget.yaml"

    # --- SIEM ---
    siem_rules_dir: str = "/app/detection_rules/sigma"
    siem_sync_rules_on_startup: bool = True

    # --- Web security lab (SVC-WEBSEC / L2) ---
    websec_fixtures_dir: str = "/app/synthetic_data/websec"

    # --- Identity security lab (SVC-IDENTITY / L1) ---
    identity_fixtures_dir: str = "/app/synthetic_data/identity"

    # --- Phishing detection lab (SVC-PHISH / L4) ---
    phishing_fixtures_dir: str = "/app/synthetic_data/phishing"
    # Trained model blobs (joblib) live here; git-ignored, regenerable from fixtures.
    phishing_model_dir: str = "/app/reports/phishing_models"
    # Opt-in: a locally-provided, appropriately-licensed external corpus directory
    # (e.g. SpamAssassin / Nazario). Empty => synthetic corpus only (ADR-0022).
    phishing_external_dataset_dir: str = ""

    # --- SVC-LLM gateway (A4 SOC agent, Phase 09) ---
    # The gateway reaches the Anthropic API ONLY when llm_enabled is true AND a key is
    # set; otherwise it uses a deterministic offline fallback (no egress, no cost).
    llm_enabled: bool = False
    anthropic_api_key: str = ""           # server-side only; never logged, never committed
    llm_model: str = "claude-sonnet-5-6"
    llm_max_prompt_chars: int = 6000      # cost guard: truncate prompts
    llm_max_output_tokens: int = 512
    llm_timeout_seconds: int = 30

    # --- AI agents (A1–A6, Phase 09B) ---
    agent_max_findings_per_agent: int = 10   # resource limit: cap findings an agent emits per run
    agent_timeout_seconds: int = 20          # cooperative per-agent time budget during orchestration

    # --- Reporting (Phase 10) ---
    # Generated reports (Markdown/JSON) are written here; git-ignored, never committed.
    reports_generated_dir: str = "/app/reports/generated"

    # --- Static malware-analysis lab (SVC-MALWARE / L5 / Phase 07) ---
    malware_fixtures_dir: str = "/app/synthetic_data/malware"
    malware_yara_rules_dir: str = "/app/detection_rules/yara"
    # Uploaded artifacts are written here for non-executable, isolated storage; the
    # directory is git-ignored and bytes are never committed (SECURITY_POLICY).
    malware_sample_dir: str = "/app/reports/malware_samples"
    # Restrictive upload limit (bytes). Static analysis only; no execution.
    malware_max_upload_bytes: int = 8 * 1024 * 1024

    @computed_field  # type: ignore[prop-decorator]
    @property
    def database_url(self) -> str:
        return (
            f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
