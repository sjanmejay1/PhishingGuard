"""Application settings, loaded from environment variables and an optional ``.env`` file.

Secrets are stored as :class:`pydantic.SecretStr` so they never show up in ``repr()``,
logs or tracebacks.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


def _split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ------------------------------------------------------------------ server
    app_env: Literal["development", "production"] = "production"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    api_keys: SecretStr = SecretStr("")  # comma separated; empty = auth disabled
    allowed_hosts: str = "localhost,127.0.0.1,[::1]"
    cors_origins: str = ""  # empty = CORS disabled (frontend uses a server-side proxy)
    trusted_proxies: str = "127.0.0.1,::1"
    enable_docs: bool = False
    rate_limit_per_minute: int = Field(default=30, ge=1, le=10_000)
    max_email_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    max_concurrent_analyses: int = Field(default=4, ge=1, le=64)
    analysis_timeout_seconds: float = Field(default=60.0, ge=5, le=600)
    log_level: str = "INFO"

    # ---------------------------------------------------------------- analysis
    dns_checks: bool = True
    dns_nameservers: str = ""  # comma separated; empty = system resolver
    dns_timeout_seconds: float = Field(default=4.0, ge=0.5, le=30)
    max_embedded_depth: int = Field(default=2, ge=0, le=3)

    # ------------------------------------------------------------ threat intel
    intel_online_lookups: bool = True
    intel_timeout_seconds: float = Field(default=20.0, ge=1, le=120)
    intel_cache_ttl_seconds: int = Field(default=3600, ge=0, le=7 * 24 * 3600)
    data_dir: Path = BASE_DIR / "data"

    feeds_enabled: bool = True
    feed_refresh_hours: float = Field(default=6.0, ge=0.5, le=168)
    feed_openphish_url: str = (
        "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    )
    feed_phishing_database_enabled: bool = True
    feed_phishing_database_url: str = (
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
        "master/phishing-domains-ACTIVE.txt"
    )

    dnsbl_enabled: bool = True

    virustotal_api_key: SecretStr = SecretStr("")
    virustotal_max_lookups_per_analysis: int = Field(default=4, ge=0, le=50)
    virustotal_requests_per_minute: int = Field(default=4, ge=1, le=1000)
    google_safe_browsing_api_key: SecretStr = SecretStr("")
    abuseipdb_api_key: SecretStr = SecretStr("")
    abusech_auth_key: SecretStr = SecretStr("")  # URLhaus + MalwareBazaar

    # ----------------------------------------------------------------- helpers
    @property
    def api_key_list(self) -> list[str]:
        return _split_csv(self.api_keys.get_secret_value())

    @property
    def allowed_host_list(self) -> list[str]:
        return _split_csv(self.allowed_hosts) or ["localhost", "127.0.0.1"]

    @property
    def cors_origin_list(self) -> list[str]:
        return _split_csv(self.cors_origins)

    @property
    def trusted_proxy_list(self) -> list[str]:
        return _split_csv(self.trusted_proxies)

    @property
    def dns_nameserver_list(self) -> list[str]:
        return _split_csv(self.dns_nameservers)

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"

    @property
    def feeds_dir(self) -> Path:
        return self.data_dir / "feeds"


@lru_cache
def get_settings() -> Settings:
    return Settings()
