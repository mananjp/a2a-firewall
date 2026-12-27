from __future__ import annotations

import os
from typing import Literal
from urllib.parse import parse_qs, urlsplit, urlunsplit

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEMO_EMAILS = tuple(f"{n}@a2afirewall.dev" for n in ("admin", "auditor", "trial", "traffic"))


def is_demo_email(email: str) -> bool:
    """The demo logins are published, so visitors must not be able to shut each other out."""
    return email.strip().lower() in _DEMO_EMAILS


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    DATABASE_URL: str = "postgresql+asyncpg://test:test@localhost:5432/test"

    # Populated automatically by the validator below.
    DATABASE_SSL_REQUIRED: bool = False

    # Database connection pool settings (resilience against idle drops, serverless suspend & bouncers)
    # Check a connection that was idle before it is used again
    DATABASE_POOL_PRE_PING: bool = True
    # Reuse prepared statements. None: yes, unless the host name says "pooler" (Neon, Supabase).
    # Set false for a PgBouncer of your own in transaction mode.
    DATABASE_PREPARED_STATEMENTS: bool | None = None
    DATABASE_POOL_RECYCLE_SECONDS: int = 120
    DATABASE_POOL_SIZE: int = 10
    DATABASE_MAX_OVERFLOW: int = 20
    DATABASE_POOL_TIMEOUT_SECONDS: int = 30

    @model_validator(mode="after")
    def _fix_database_url_scheme(self) -> Settings:
        """Normalise the database URL for asyncpg.

        1. Rewrite ``postgresql://`` or ``postgres://`` → ``postgresql+asyncpg://`` so
           SQLAlchemy picks the async driver.
        2. Strip **all** query-string parameters from the DSN.  asyncpg
           does not understand libpq-style params (``sslmode``,
           ``channel_binding``, ``options``, …) and raises ``TypeError``
           for each one.  SSL is enforced via ``connect_args`` in
           ``database.py`` instead.
        """
        url = self.DATABASE_URL.strip().strip('"').strip("'")
        if url.startswith("postgresql://"):
            url = url.replace("postgresql://", "postgresql+asyncpg://", 1)
        elif url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql+asyncpg://", 1)

        parts = urlsplit(url)
        params = parse_qs(parts.query)

        # Detect SSL requirement from sslmode before we strip it.
        sslmode = params.get("sslmode", [None])[0]
        if sslmode and sslmode != "disable":
            self.DATABASE_SSL_REQUIRED = True

        # Enforce SSL for remote databases by default if not explicitly disabled.
        host = parts.hostname
        if (
            host
            and host not in ("localhost", "127.0.0.1", "db", "test", "0.0.0.0")  # nosec B104
            and sslmode != "disable"
        ):
            self.DATABASE_SSL_REQUIRED = True

        # Drop *all* query params – asyncpg doesn't accept any of them.
        self.DATABASE_URL = urlunsplit(parts._replace(query=""))
        return self

    # For workspaces without an LLM of their own. Empty: they are checked without an LLM.
    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = "openai/gpt-oss-120b"
    GROQ_TIMEOUT_SECONDS: float = 2.0
    GROQ_CACHE_TTL_SECONDS: int = 3600
    GROQ_CACHE_ENABLED: bool = True
    # Payload characters shown to the semantic layer. Anything longer is reported
    # as partially inspected instead of being silently ignored.
    LLM_MAX_PAYLOAD_CHARS: int = 12000
    SECRET_KEY: str = "test-secret-key"
    API_KEY_SALT: str = "test-salt"
    DEBUG: bool = False
    ALLOWED_ORIGINS: str = "http://localhost:3000"
    # Reverse proxies between the callers and this server. Their X-Forwarded-For entries tell
    # where a request comes from; 0 ignores the header, which callers can also write themselves.
    TRUSTED_PROXY_COUNT: int = Field(default=1, ge=0)
    # Believe CF-Connecting-IP. Only where every request comes through Cloudflare, as on Render.
    TRUST_CLOUDFLARE_IP: bool = Field(
        default_factory=lambda: os.environ.get("RENDER", "").lower() == "true"
    )
    MAX_PAYLOAD_BYTES: int = 102400
    DEFAULT_FAIL_MODE: str = "closed"
    WORKSPACE_DEFAULT_DENY: bool = True
    GROQ_THRESHOLD: float = 0.3
    BLOCK_THRESHOLD: float = 0.8
    REVIEW_THRESHOLD: float = 0.5
    WORKSPACE_RATE_LIMIT_PER_MIN: int = 1000
    AGENT_INSPECT_RATE_LIMIT_PER_MIN: int = 60
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_BACKEND: str = "memory"  # "memory" | "postgres"
    OTEL_EXPORTER_OTLP_ENDPOINT: str = "http://localhost:4318"
    OTEL_EXPORTER_OTLP_HEADERS: str = ""
    OTEL_EXPORTER_OTLP_TIMEOUT: int = 15
    OTEL_SERVICE_NAME: str = "a2a-firewall"

    # Error tracking (Sentry, free tier). Leave SENTRY_DSN empty to disable.
    SENTRY_DSN: str = ""
    SENTRY_TRACES_SAMPLE_RATE: float = 0.1
    SENTRY_ENVIRONMENT: str = "development"

    # Identity & Delegation
    IDENTITY_CARD_TTL_SECONDS: float = 86400.0  # 24h
    DELEGATION_MAX_DEPTH: int = 3
    DELEGATION_DEFAULT_EXPIRY_SECONDS: float = 3600.0  # 1h

    # Intent-binding
    INTENT_DRIFT_THRESHOLD: float = 0.7  # block if intent_drift_score > this

    # Security Expansion: CVE / CVSS
    NVD_API_KEY: str = ""  # optional NVD API key (increases rate limit)
    CVE_CVSS_THRESHOLD: float = 7.0  # minimum CVSS score to flag (High)

    # Security Expansion: IDS/IPS
    IPS_DEFAULT_MODE: str = "block"  # monitor | block | block_and_suspend
    IPS_AUTO_SUSPEND_THRESHOLD: int = 3  # critical violations before auto-suspend
    IPS_AUTO_SUSPEND_WINDOW_MINUTES: int = 10  # sliding window in minutes

    # Transparent proxy / system-wide redirection
    A2A_FW_MARK: int = 0xA2A1  # SO_MARK set on proxy's own sockets to avoid loop
    A2A_REDIRECT_ENABLED: bool = False  # install iptables PREROUTING REDIRECT
    A2A_INSPECT_ENABLED: bool = True  # route proxy traffic through full run_inspection pipeline
    A2A_DEFAULT_DRY_RUN: bool = True  # installer commands are no-ops unless forced off
    A2A_AGENT_UID: int | None = None  # OS uid of agent processes; scopes iptables REDIRECT

    # BYOK (Bring Your Own Key) & Session Authentication
    BYOK_ENCRYPTION_KEY: str = ""  # 32-byte Fernet key; auto-derived from SECRET_KEY if empty
    # Encrypts tokenized values (DLP); falls back to SECRET_KEY if empty. Values stored under
    # another secret cannot be restored.
    DLP_VAULT_SECRET: str = ""
    JWT_SECRET_KEY: str = ""  # HMAC secret; falls back to SECRET_KEY if empty
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 10080  # 7 days

    # Demo personas (admin@a2afirewall.dev, auditor@, etc.)
    ENABLE_DEMO_PERSONAS: bool = False
    # Lets any signed-in user switch tier without paying. Local demos only.
    ENABLE_DEMO_BILLING: bool = False
    # The tier of accounts without a subscription. "enterprise" (no limits, LLM checks) is for
    # installations of your own, where nobody has to pay for a plan.
    DEFAULT_TIER: Literal["free", "pro", "team", "enterprise"] = "free"

    # Lets workspaces use LLM servers, threat feeds and callbacks on private addresses and
    # without https, such as a local Ollama. Only for installations of your own: with it,
    # everyone who can sign up can make this server contact its internal network.
    ALLOW_PRIVATE_URLS: bool = False

    # Review callback / webhook SSRF protection
    REVIEW_CALLBACK_ALLOWLIST: str = ""  # Comma-separated allowed domain suffixes/hostnames, e.g. "n8n.example.com,hooks.slack.com"

    # OAuth / Self-serve Settings
    GITHUB_CLIENT_ID: str = ""
    GITHUB_CLIENT_SECRET: str = ""
    GOOGLE_CLIENT_ID: str = ""
    GOOGLE_CLIENT_SECRET: str = ""
    FRONTEND_URL: str = "http://localhost:3000"

    # Razorpay Billing Settings
    RAZORPAY_KEY_ID: str = ""
    RAZORPAY_KEY_SECRET: str = ""
    RAZORPAY_WEBHOOK_SECRET: str = ""
    RAZORPAY_PLAN_PRO_MONTHLY: str = ""
    RAZORPAY_PLAN_PRO_ANNUAL: str = ""
    RAZORPAY_PLAN_TEAM_MONTHLY: str = ""
    RAZORPAY_PLAN_TEAM_ANNUAL: str = ""

    # STIX/TAXII Threat Intelligence
    TAXII_ENABLED: bool = True
    STIX_EXPORT_MAX_OBJECTS: int = 10000
    TAXII_MAX_CONTENT_LENGTH: int = 10485760  # 10 MB


settings = Settings()
