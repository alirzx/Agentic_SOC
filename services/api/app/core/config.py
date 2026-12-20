"""
AiSOC API Configuration
AiSOC — open-source AI Security Operations Center
MIT License
"""

import logging
import os
import warnings
from functools import lru_cache
from typing import Any, Final

from pydantic import AliasChoices, Field, PostgresDsn, RedisDsn, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Default placeholders shipped in source. Anything matching these in a
# non-development environment triggers a hard startup warning (see
# ``warn_if_insecure_defaults`` below). Exposed as a constant so tests
# and infra can reference the same canonical list.
INSECURE_SECRET_KEY_DEFAULTS: frozenset[str] = frozenset(
    {
        "change-me-in-production-at-least-32-chars",
        "dev_secret_key_change_in_production",
        "changeme",
        "secret",
    }
)

# Deterministic fallback secret for realtime WS/SSE tickets in development.
# The API ticket endpoint and the Node realtime verifier BOTH fall back to
# this literal when ``AISOC_REALTIME_JWT_SECRET`` is unset *and* the
# environment is development-class, so local docker-compose works without any
# secret plumbing. It is intentionally well-known and is treated as insecure
# outside development (see ``realtime_ticket_secret``). The exact same literal
# is hardcoded in ``services/realtime/src/index.ts`` — keep the two in sync.
DEV_REALTIME_TICKET_SECRET: Final[str] = "aisoc-dev-realtime-ticket-secret-not-for-production"

# ------------------------------------------------------------------
# Canonical "dev mode" detection (H-8 + P2-A3).
#
# Before unification, the codebase had at least four different sets of
# strings hand-rolled across multiple modules — each with a slightly
# different list ("dev", "development", "local", "demo", sometimes
# "test", sometimes none of the above). That meant the same boot could
# count as "dev" for one check and "prod" for another, silently
# bypassing safety rails or, worse, gating them on the wrong axis.
#
# These two frozensets are now the **only** truth in the codebase.
#
# ``DEV_ENVIRONMENTS``      – Used by most subsystems (table autocreate,
#                             docs URLs, /metrics gate, structured-vs-JSON
#                             logging, GraphiQL UI, credential-vault
#                             ephemeral key, insecure-default warnings).
#                             Includes ``"test"`` because pytest sets
#                             ``ENV=test`` and we never want to gate
#                             test-suite behaviour behind production
#                             rails (e.g. requiring a real Fernet key).
#
# ``AUTH_BYPASS_ENVIRONMENTS`` – Used **only** by the request-time
#                                no-credentials-→-demo-user shim in
#                                ``app.api.v1.dev_auth``. Deliberately
#                                excludes ``"test"`` so a test suite
#                                that forgets to seed an Authorization
#                                header gets a 401 instead of being
#                                handed admin-on-the-demo-tenant — that
#                                used to mask real auth regressions.
# ------------------------------------------------------------------
DEV_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"development", "dev", "local", "demo", "test"})
AUTH_BYPASS_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"development", "dev", "local", "demo"})


def _normalize_env(value: str | None) -> str:
    return (value or "").strip().lower()


def is_dev_env(value: str | None) -> bool:
    """Return True if ``value`` names a development-class environment.

    Accepts any of ``development | dev | local | demo | test`` (case- and
    whitespace-insensitive). This is the **single authoritative**
    predicate; every other call site should route through this helper.
    """
    return _normalize_env(value) in DEV_ENVIRONMENTS


def is_auth_bypass_env(value: str | None) -> bool:
    """Return True if ``value`` permits the no-credentials demo-user shim.

    Same canonical set as :func:`is_dev_env` minus ``"test"`` — see the
    module-level rationale.
    """
    return _normalize_env(value) in AUTH_BYPASS_ENVIRONMENTS


def current_env_from_os() -> str:
    """Read the current environment from ``os.environ`` at call time.

    This deliberately bypasses the cached :class:`Settings` singleton so
    tests that ``monkeypatch.setenv("ENV", ...)`` mid-request still see
    the override. Used by request-time gates only (e.g. dev-auth shim);
    boot-time / once-per-process decisions should read ``settings.ENV``
    or ``settings.ENVIRONMENT`` instead.
    """
    return _normalize_env(os.getenv("ENV") or os.getenv("ENVIRONMENT"))


def is_dev_mode_runtime() -> bool:
    """True if the live process is in a dev-class environment.

    Combines :func:`current_env_from_os` with :func:`is_dev_env` so
    monkeypatched env vars (tests) and the cached
    :class:`Settings` object cannot disagree.
    """
    return is_dev_env(current_env_from_os())


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        # pydantic-settings v2 attempts to JSON-decode environment variables
        # whose annotation is a complex type (list/dict/...) BEFORE any
        # ``field_validator(mode="before")`` runs. That breaks our documented
        # convention of comma-separated values for fields like ``CORS_ORIGINS``
        # (e.g. ``CORS_ORIGINS=http://localhost:3000``). Disabling decoding
        # makes the raw string flow into the validator unchanged, which then
        # parses the comma-separated form. Operators who prefer JSON syntax
        # can still pass ``["..."]`` via the .env file pathway because the
        # validator falls through for non-string inputs.
        enable_decoding=False,
    )

    # App
    APP_NAME: str = "AiSOC API"
    APP_VERSION: str = "0.1.0"
    ENV: str = "development"
    ENVIRONMENT: str = "development"  # alias for ENV
    VERSION: str = "0.1.0"  # alias for APP_VERSION
    DEBUG: bool = False
    API_PREFIX: str = "/api/v1"

    # Security
    SECRET_KEY: str = "change-me-in-production-at-least-32-chars"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    REFRESH_TOKEN_EXPIRE_DAYS: int = 1
    ALGORITHM: str = "HS256"

    # Bearer token required to scrape ``/metrics`` outside development.
    # Empty string disables the gate (development default). When set, the
    # endpoint requires ``Authorization: Bearer <METRICS_TOKEN>`` and
    # otherwise returns 401. Prefer a long random hex string mounted as
    # a kubernetes secret / fly.io secret in production.
    METRICS_TOKEN: str = ""

    # Application-layer encryption key for connector credentials and other
    # sensitive ``auth_config`` payloads stored in Postgres. Must be a 32-byte
    # url-safe base64 key (the Fernet format). Generate one with
    # ``python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"``
    # and load it via Fly secrets / k8s secret. When empty in a development
    # environment the API auto-generates a process-local key on first use and
    # logs a warning; outside development the API refuses to encrypt or
    # decrypt anything until it's set, so credentials cannot be silently
    # written in plaintext. Rotate by re-encrypting via
    # ``AISOC_CREDENTIAL_KEY_ROTATION_FROM`` (comma-separated previous keys).
    AISOC_CREDENTIAL_KEY: str = ""
    AISOC_CREDENTIAL_KEY_ROTATION_FROM: str = ""

    # Internal URL for the connectors microservice. The API service proxies
    # catalog lookups (``GET /connectors``) and stateless connection tests
    # (``POST /connectors/{type}/test``) to this URL so the wizard UI can
    # render schema-driven forms and verify credentials before saving.
    # Default targets the docker-compose hostname; override locally with
    # e.g. ``http://localhost:8088`` when the connectors service is
    # exposed on the host. Empty disables proxying entirely (catalog and
    # test endpoints will return 503).
    CONNECTORS_SERVICE_URL: str = "http://connectors:8003"
    # Threat-intel feed service (OpenSearch IOC store + Soorin TIP poller).
    THREATINTEL_SERVICE_URL: str = Field(
        default="http://threatintel:8005",
        validation_alias=AliasChoices("THREATINTEL_SERVICE_URL", "AISOC_THREATINTEL_URL"),
    )

    # Soorin TIP license feed — also polled in-process by the API on the slim
    # demo profile (no dedicated threatintel/OpenSearch containers).
    SOORIN_TIP_URL: str = "http://192.168.0.62:8888/api/license/feed/indicator/"
    SOORIN_TIP_API_KEY: str = ""
    SOORIN_TIP_POLL_INTERVAL: int = 86400
    SOORIN_TIP_BACKFILL_DAYS: int = 90
    # After the initial backfill, each poll pulls every IOC created in this
    # rolling window (default 24h), paging until the feed is exhausted — not
    # a single page (TIP often returns ~100 indicators per page).
    SOORIN_TIP_WINDOW_HOURS: int = 24
    SOORIN_TIP_MAX_PAGES_PER_RUN: int = 10_000
    SOORIN_TIP_WORKER_ENABLED: bool = True
    # Catalog / schemas stay snappy; live ``test_connection`` (esp. Splunk)
    # can take up to ~90s on the connectors side, so the test proxy uses
    # CONNECTORS_TEST_TIMEOUT_SECONDS instead of this value.
    CONNECTORS_SERVICE_TIMEOUT_SECONDS: float = 15.0
    CONNECTORS_TEST_TIMEOUT_SECONDS: float = 100.0

    # Public ingest base URL — surfaced in the wizard's "Reveal push URL"
    # response so operators get a copy-pasteable curl example. Empty
    # falls back to a relative path; production deployments should
    # always set this (e.g. https://ingest.tryaisoc.com).
    INGEST_PUBLIC_URL: str = ""

    # Public base URL for the API service, used to build the OAuth
    # ``redirect_uri`` advertised to upstream identity providers. Must be
    # registered verbatim in each tenant's OAuth app. In production this
    # is e.g. ``https://api.tryaisoc.com``; the callback path
    # ``/api/v1/oauth/callback`` is appended automatically. Empty
    # disables the hosted OAuth flow (start endpoint returns 503).
    OAUTH_PUBLIC_BASE_URL: str = ""

    # Public base URL of the analyst console — used as the default
    # ``return_to`` after a successful OAuth callback so the operator
    # lands back on /onboarding with the verify-data-flowing screen
    # already polling. Empty falls back to a relative path.
    CONSOLE_PUBLIC_BASE_URL: str = ""

    # Workstream 5 (self-healing) — auto OAuth refresh worker. The
    # background loop runs inside the API process (``lifespan`` hook in
    # main.py) and rotates expiring access_tokens for every connector
    # provisioned via the hosted OAuth flow. Set
    # ``OAUTH_REFRESH_WORKER_ENABLED=false`` to disable (e.g. in tests
    # or when running the API behind a separate scheduler service).
    #
    # ``INTERVAL`` is the polling cadence in seconds. ``LEAD_TIME`` is
    # how many seconds before ``expires_at`` we proactively refresh —
    # 300s gives roughly a 5-minute margin so a slow provider response
    # doesn't push us past expiry. ``ALARM_THRESHOLD`` is the consecutive
    # failure count that flips ``health_status`` to ``unhealthy`` (the
    # plan calls for 3).
    OAUTH_REFRESH_WORKER_ENABLED: bool = True
    OAUTH_REFRESH_INTERVAL_SECONDS: int = 60
    OAUTH_REFRESH_LEAD_TIME_SECONDS: int = 300
    OAUTH_REFRESH_ALARM_THRESHOLD: int = 3
    # Per-provider HTTP timeout (seconds) for the token-exchange POST.
    # Kept short because the worker runs in-band with the API event
    # loop; a hung provider should not stall the cadence.
    OAUTH_REFRESH_HTTP_TIMEOUT_SECONDS: float = 15.0

    # ------------------------------------------------------------------
    # WS-G2: Weekly Executive Digest auto-generation worker.
    # Author: Beenu <beenu@cyble.com>
    #
    # The worker runs as a single ``asyncio.Task`` inside the API process
    # (``lifespan`` hook in main.py). Every Monday at 00:xx UTC it generates
    # a PDF (or HTML fallback) executive digest for every active tenant and
    # persists a ``ReportArtefact`` row.
    #
    # ``WEEKLY_DIGEST_WORKER_ENABLED``      – Set false to disable (e.g. in
    #                                         unit-test environments or when
    #                                         digests are triggered externally).
    # ``WEEKLY_DIGEST_POLL_INTERVAL_SECONDS`` – How often (seconds) the loop
    #                                         checks whether it is Monday 00:xx.
    #                                         Defaults to 3600 (1 hour). Must
    #                                         be ≥ 60 to avoid a busy loop.
    # ------------------------------------------------------------------
    WEEKLY_DIGEST_WORKER_ENABLED: bool = True
    WEEKLY_DIGEST_POLL_INTERVAL_SECONDS: int = 3600

    # ------------------------------------------------------------------
    # Case auto-close — age idle open cases so graph campaigns do not stay
    # ``new``/Open forever. Analysts/responders still own active status
    # changes; this worker only closes stale work.
    # ------------------------------------------------------------------
    CASE_AUTO_CLOSE_ENABLED: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "AISOC_CASE_AUTO_CLOSE_ENABLED", "CASE_AUTO_CLOSE_ENABLED"
        ),
    )
    CASE_AUTO_CLOSE_DRY_RUN: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "AISOC_CASE_AUTO_CLOSE_DRY_RUN", "CASE_AUTO_CLOSE_DRY_RUN"
        ),
    )
    CASE_AUTO_CLOSE_DAYS: int = Field(
        default=7, ge=1,
        validation_alias=AliasChoices(
            "AISOC_CASE_AUTO_CLOSE_DAYS", "CASE_AUTO_CLOSE_DAYS"
        ),
    )
    CASE_AUTO_CLOSE_INTERVAL_SECONDS: int = Field(
        default=3600, ge=1,
        validation_alias=AliasChoices(
            "AISOC_CASE_AUTO_CLOSE_INTERVAL_SECONDS",
            "CASE_AUTO_CLOSE_INTERVAL_SECONDS",
        ),
    )
    CASE_AUTO_CLOSE_BATCH_SIZE: int = Field(
        default=100, ge=1,
        validation_alias=AliasChoices(
            "AISOC_CASE_AUTO_CLOSE_BATCH_SIZE", "CASE_AUTO_CLOSE_BATCH_SIZE"
        ),
    )

    # ------------------------------------------------------------------
    # T3.4 — Saved-hunt scheduler. The worker scans ``aisoc_saved_hunts``
    # and fires any hunt whose cron schedule says it's due, opening a
    # case per hit. Default off until query execution is wired through to
    # the in-process Elasticsearch client (see TODO in
    # ``app.workers.hunt_scheduler``); flipping to ``true`` exercises the
    # sweep + bookkeeping path which is the hot path covered by tests.
    # ``HUNT_SCHEDULER_POLL_INTERVAL_SECONDS`` controls the sweep cadence
    # (seconds). 30s gives sub-minute resolution for ``* * * * *`` saved
    # hunts without thrashing the DB.
    # The ``AISOC_HUNT_SCHEDULER_ENABLED`` env alias matches the operator-
    # facing name documented in the task plan.
    # ------------------------------------------------------------------
    HUNT_SCHEDULER_ENABLED: bool = Field(
        default=False,
        validation_alias=AliasChoices("HUNT_SCHEDULER_ENABLED", "AISOC_HUNT_SCHEDULER_ENABLED"),
    )
    HUNT_SCHEDULER_POLL_INTERVAL_SECONDS: int = 30

    # ------------------------------------------------------------------
    # Task 1.2 — Calibration monitor. Measures LLM confidence calibration
    # via analyst feedback from Runbook. Logs ECE (Expected Calibration
    # Error) metrics. When ECE exceeds threshold, the operator can manually
    # disable auto-close. The monitor runs every 30 minutes (configurable
    # via CALIBRATION_MONITOR_INTERVAL_SECONDS env var).
    #
    # ``CALIBRATION_MONITOR_ENABLED`` – Set false to disable (e.g. in
    #                                     unit-test or dev environments).
    #                                     Defaults to true in production.
    # ------------------------------------------------------------------
    CALIBRATION_MONITOR_ENABLED: bool = Field(
        default=True,
        validation_alias=AliasChoices("CALIBRATION_MONITOR_ENABLED", "AISOC_CALIBRATION_MONITOR_ENABLED"),
    )

    # ------------------------------------------------------------------
    # Runbook — creation-time automation-rule evaluator.
    #
    # The alerts that matter never pass through the alert API: fusion's
    # ``AlertSink`` writes connector-ingested alerts straight to Postgres, so
    # ``POST /api/v1/alerts`` and ``PATCH /api/v1/alerts/{id}`` never see them
    # and a rule could only ever fire on a hand-submitted alert. The evaluator
    # worker (``app/workers/rule_evaluator.py``) claims alerts whose
    # ``automation_rules_evaluated_at`` is NULL and runs ``alert.created`` rules
    # for them, which makes rule coverage independent of the write path.
    #
    # ``AISOC_RULE_EVALUATOR_ENABLED``          – set false to disable (unit-test
    #                                            environments, or a deployment
    #                                            that runs the evaluator
    #                                            elsewhere). Defaults to true.
    # ``AISOC_RULE_EVALUATOR_INTERVAL_SECONDS`` – claim cadence. 5s puts a
    #                                            connector alert's rules a few
    #                                            seconds behind ingest without
    #                                            polling hard.
    # ``AISOC_RULE_EVALUATOR_BATCH_SIZE``       – alerts claimed per pass.
    #
    # Inert unless the Runbook itself is enabled (``runbook_enabled()``): the
    # ledger writer is a no-op when it is not, so there would be nothing to see.
    # ------------------------------------------------------------------
    RULE_EVALUATOR_ENABLED: bool = Field(
        default=True,
        validation_alias=AliasChoices("AISOC_RULE_EVALUATOR_ENABLED", "RULE_EVALUATOR_ENABLED"),
    )
    RULE_EVALUATOR_INTERVAL_SECONDS: int = Field(
        default=5,
        validation_alias=AliasChoices(
            "AISOC_RULE_EVALUATOR_INTERVAL_SECONDS", "RULE_EVALUATOR_INTERVAL_SECONDS"
        ),
    )
    RULE_EVALUATOR_BATCH_SIZE: int = Field(
        default=50,
        validation_alias=AliasChoices("AISOC_RULE_EVALUATOR_BATCH_SIZE", "RULE_EVALUATOR_BATCH_SIZE"),
    )

    # ------------------------------------------------------------------
    # Runbook (governed action ledger) — feature flag.
    #
    # ``None`` means "decide from the environment": ON in dev-class
    # environments, OFF everywhere else. Shipping dark outside development is
    # the conservative default — the ledger writes on hot paths (triage, funnel,
    # ITSM) and an operator should opt in deliberately. ``runbook_enabled()``
    # below is the single reader; endpoints depend on it via
    # ``app.api.v1.deps.runbook_enabled``.
    # ------------------------------------------------------------------
    RUNBOOK_ENABLED: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("AISOC_RUNBOOK_ENABLED", "RUNBOOK_ENABLED"),
    )

    @field_validator("RUNBOOK_ENABLED", mode="before")
    @classmethod
    def _blank_runbook_flag_is_unset(cls, value: Any) -> Any:
        """Treat ``AISOC_RUNBOOK_ENABLED=`` (set but empty) as unset.

        Compose files and Fly secrets frequently carry an empty string for an
        optional flag; without this it would be a boot-time validation error.
        """
        if isinstance(value, str) and not value.strip():
            return None
        return value

    # ------------------------------------------------------------------
    # Tier-2 Adaptive Investigation Engine — feature flags.
    #
    # Default OFF in all environments. When enabled, Investigate/Runbook Tier-2
    # uses the entity-aware adaptive path. Shadow mode evaluates adaptive
    # without Case mutations so legacy remains the mutating path.
    # ------------------------------------------------------------------
    TIER2_ADAPTIVE_ENABLED: bool = Field(
        default=False,
        validation_alias=AliasChoices("AISOC_TIER2_ADAPTIVE", "TIER2_ADAPTIVE_ENABLED"),
    )
    TIER2_ADAPTIVE_SHADOW: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "AISOC_TIER2_ADAPTIVE_SHADOW", "TIER2_ADAPTIVE_SHADOW"
        ),
    )

    # ------------------------------------------------------------------
    # Agents service — internal calls.
    #
    # The API owns the analyst session; the agents service owns outcome memory
    # (the per-evidence-signature priors that make triage improve). Analyst
    # feedback therefore has to cross the service boundary. Calling it over
    # HTTP keeps service ownership intact rather than letting the API write to
    # another service's table.
    #
    # Authentication is the existing HMAC tenant header, not a user token:
    # ``AISOC_AGENTS_TENANT_SIGNING_KEY`` must match the value the agents
    # service verifies (``app.privacy.tenant``). When the key is unset the
    # call is skipped entirely — an unsigned write is worse than a lost one.
    #
    # The base URL is deliberately NOT configured here: ``AGENTS_SERVICE_URL``
    # / ``AGENTS_API_URL`` already resolve it for the other agents-proxying
    # endpoints (``app.api.v1.endpoints.agents``), and a second setting would
    # let the two disagree.
    # ------------------------------------------------------------------
    AGENTS_TENANT_SIGNING_KEY: str = Field(
        default="",
        validation_alias=AliasChoices(
            "AISOC_AGENTS_TENANT_SIGNING_KEY",
            "AGENTS_TENANT_SIGNING_KEY",
        ),
    )
    AGENTS_TIMEOUT_SECONDS: float = 3.0

    # Database
    # The default points at the bundled compose Postgres with its dev password.
    # In docker-compose.yml and .env.example the password is parameterised via
    # ``POSTGRES_PASSWORD`` so a single env var rotates it across the stack;
    # this default mirrors the compose default so ``aisoc serve`` works on a
    # fresh clone with zero configuration.
    DATABASE_URL: PostgresDsn = "postgresql+asyncpg://aisoc:aisoc_dev_secret@localhost:5432/aisoc"  # type: ignore[assignment]
    DATABASE_POOL_SIZE: int = 50  # Increased for development environment (multi-service stack)
    DATABASE_MAX_OVERFLOW: int = 20  # Allow overflow for concurrent requests
    # Recycle pooled connections before managed Postgres idle-closes them.
    # Fly Postgres autostop + idle TCP teardown made stale pool entries the
    # dominant source of ``ConnectionDoesNotExistError`` 500s on the hosted
    # demo; 300s is well under typical idle timeouts while keeping churn low.
    DATABASE_POOL_RECYCLE_SECONDS: int = 300

    # Redis
    REDIS_URL: RedisDsn = "redis://localhost:6379/0"  # type: ignore[assignment]
    REDIS_POOL_SIZE: int = 20

    # ClickHouse
    CLICKHOUSE_HOST: str = "localhost"
    CLICKHOUSE_PORT: int = 9000
    CLICKHOUSE_DATABASE: str = "aisoc"
    CLICKHOUSE_USER: str = "default"
    CLICKHOUSE_PASSWORD: str = ""

    # Kafka
    # Canonical name across the stack is ``KAFKA_BOOTSTRAP_SERVERS`` (see
    # ``.env.example`` and the docker-compose files). ``KAFKA_BROKERS`` is
    # kept as a backward-compatible alias for older deployments.
    KAFKA_BOOTSTRAP_SERVERS: str = "localhost:9092"
    KAFKA_BROKERS: str = "localhost:9092"
    KAFKA_TOPIC_EVENTS: str = "aisoc.normalized_events"
    KAFKA_TOPIC_ALERTS: str = "aisoc.alerts"

    # OpenSearch
    OPENSEARCH_URL: str = "http://localhost:9200"

    # Neo4j
    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = ""

    # Qdrant
    QDRANT_URL: str = "http://localhost:6333"

    # CORS
    CORS_ORIGINS: list[str] = [
        "http://localhost:5000",
        "http://localhost:3000",
        "http://localhost:3001",
        "https://tryaisoc.com",
        "https://www.tryaisoc.com",
    ]

    # Observability
    OTEL_ENDPOINT: str = ""
    LOG_LEVEL: str = "INFO"

    # Multi-tenancy
    MAX_TENANTS: int = 1000
    DEFAULT_TENANT_PLAN: str = "starter"

    # Plugin system
    AISOC_PLUGINS_DIR: str = "/opt/aisoc/plugins"

    # Feature flags (Tier 3.5)
    AISOC_VULN_BOOST: bool = True

    # Plugin signature trust gate.
    #   strict   – signed-and-verified manifests are required; unsigned or
    #              invalid plugins are refused. Default in production.
    #   warn     – unsigned/invalid plugins still load, but a structured
    #              warning log is emitted and the plugin record carries
    #              ``signature_status="warn"``. Useful while bootstrapping
    #              a key-rotation workflow.
    #   disabled – signature checks are skipped entirely. Only sane in a
    #              fully isolated dev sandbox.
    # Public keys live in ``PLUGIN_TRUSTED_KEYS_DIR`` as PEM files; any
    # plugin whose ``manifest.signature`` verifies under one of them is
    # considered trusted.
    PLUGIN_TRUST_MODE: str = "strict"
    PLUGIN_TRUSTED_KEYS_DIR: str = "/opt/aisoc/plugin-keys"

    # Mobile responder PWA
    # Web push runs in the realtime service; this base URL is used by the API
    # gateway proxy at /api/v1/push/* so the frontend never has to know the
    # realtime service exists. Internal token must match REALTIME's
    # AISOC_INTERNAL_TOKEN to authorize internal push fan-out.
    REALTIME_BASE_URL: str = "http://realtime:8086"
    REALTIME_INTERNAL_TOKEN: str = ""
    AISOC_INTERNAL_TOKEN: str = ""

    # SAML/OIDC session token signing secret. Consumed by ``app/auth/saml.py``
    # and ``app/auth/oidc.py`` to mint AiSOC session JWTs after an external
    # identity provider returns a successful authn response. We surface this
    # as a real Settings field (not just ``os.getenv``) so that
    # ``warn_if_insecure_defaults`` can be exercised deterministically in
    # tests by passing ``JWT_SECRET=""`` instead of mutating the environment.
    JWT_SECRET: str = ""

    # Shared HS256 secret governing short-lived WebSocket/SSE *tickets*. The
    # API mints tickets at ``POST /api/v1/realtime/ticket`` (see
    # ``app/api/v1/endpoints/realtime.py``) and the Node realtime service
    # (``services/realtime``) verifies them on every WS upgrade and SSE
    # request. Both sides MUST read the same value. This is intentionally a
    # *different* secret from ``SECRET_KEY`` (which signs first-party API
    # access tokens) and ``REALTIME_INTERNAL_TOKEN`` (service-to-service
    # fan-out auth), so the realtime edge can be rotated independently and a
    # leaked ticket secret never forges a full API session.
    #
    # When empty in a development-class environment, both services fall back
    # to ``DEV_REALTIME_TICKET_SECRET`` so local docker-compose "just works".
    # Outside development the ticket endpoint fails closed (503) until a real
    # secret is wired, and the realtime service rejects every connection.
    AISOC_REALTIME_JWT_SECRET: str = ""
    # Time-to-live, in seconds, for minted realtime tickets. Kept short so a
    # leaked ticket is only briefly useful; the frontend re-mints on every
    # (re)connect. Clamped to a sane ceiling by the ticket endpoint.
    AISOC_REALTIME_TICKET_TTL_SECONDS: int = 60

    # Relying party identity for WebAuthn / Passkey ceremonies. RP_ID must
    # match the eTLD+1 of the PWA origin (no scheme, no port). RP_NAME is
    # what the OS prompt shows the user.
    PASSKEY_RP_ID: str = "localhost"
    PASSKEY_RP_NAME: str = "AiSOC"
    PASSKEY_RP_ORIGINS: list[str] = [
        "http://localhost:5000",
        "http://localhost:3000",
        "http://localhost:3001",
    ]
    PASSKEY_CHALLENGE_TTL_SECONDS: int = 300

    @field_validator("PASSKEY_RP_ORIGINS", mode="before")
    @classmethod
    def parse_passkey_origins(cls, v: Any) -> list[str]:
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    # ------------------------------------------------------------------
    # WS-B4: Detection-as-Code git PR path
    # Author: Beenu - beenu@cyble.com
    #
    # When AISOC_GITHUB_TOKEN is set the promote-proposal endpoint opens a
    # Pull Request in AISOC_GITHUB_REPO, committing the Sigma/YARA rule file
    # under AISOC_GITHUB_DETECTIONS_PATH and stores the PR URL on the proposal
    # record. All three settings must be non-empty for PR creation to be
    # attempted; any missing setting silently skips PR creation (github_pr_url
    # remains NULL).
    # ------------------------------------------------------------------
    AISOC_GITHUB_TOKEN: str = ""
    AISOC_GITHUB_REPO: str = ""  # format: "org/repo"
    AISOC_GITHUB_DETECTIONS_PATH: str = "detections"  # path inside repo root

    # Demo mode (hosted at tryaisoc.com)
    # When AISOC_DEMO_MODE=true the API rejects mutating requests outside the
    # demo tenant with 403, surfaces a banner, and pre-seeds canonical data.
    AISOC_DEMO_MODE: bool = False
    AISOC_DEMO_TENANT: str = "demo"
    AISOC_DEMO_BANNER: str = "Demo data resets daily at 00:00 UTC. All write actions are disabled."

    # Optional services (toggle off for the lean Fly.io demo).
    # When true the corresponding subsystem skips connection setup at boot
    # and the API returns 503 for endpoints that require it.
    AISOC_DISABLE_KAFKA: bool = False
    AISOC_DISABLE_CLICKHOUSE: bool = False
    AISOC_DISABLE_OPENSEARCH: bool = False
    AISOC_DISABLE_NEO4J: bool = False
    AISOC_DISABLE_QDRANT: bool = False

    # ------------------------------------------------------------------
    # v6 capability flags (AiSOC v6 capability roadmap).
    # Every capability ships behind a flag so operators can stage rollout.
    # All default to True in development; production deployments can pin
    # individual flags via env vars (e.g. ``AISOC_FEATURE_RBA=false``).
    # ------------------------------------------------------------------
    # Wave 1 — close 2026 table-stakes
    AISOC_FEATURE_RBA: bool = True  # Risk-Based Alerting + entity rollup
    AISOC_FEATURE_CONFIDENCE: bool = True  # Detection confidence + explainability
    AISOC_FEATURE_CHATOPS_VERIFY: bool = True  # Slack/Teams interactive user verification
    AISOC_FEATURE_DETECTION_DRIFT: bool = True  # Weekly purple-team drift sweep
    AISOC_FEATURE_KPI_BAR: bool = True  # 2026 KPI bar in SLA dashboard

    # Wave 2 — eval-graded differentiation
    AISOC_FEATURE_DAC: bool = True  # Detection-as-code lifecycle
    AISOC_FEATURE_HUNT_AS_CODE: bool = True  # YAML hunt corpus + scheduler
    AISOC_FEATURE_BENCHMARK_PUBLIC: bool = True  # Public scoreboard
    AISOC_FEATURE_AIVAI_EVAL: bool = True  # AI-vs-AI adversary suite

    # Wave 3 — operational maturity
    AISOC_FEATURE_FED_SEARCH: bool = True  # Federated SIEM search
    AISOC_FEATURE_MSSP: bool = True  # Parent-tenant console
    AISOC_FEATURE_ASSET_INVENTORY: bool = True  # Asset table + KEV/EPSS
    AISOC_FEATURE_INSIDER_THREAT: bool = True  # Insider-threat module
    AISOC_FEATURE_REMEDIATION_TIERS: bool = True  # L0–L4 maturity tiers

    # Wave 4 — strategic moat
    AISOC_FEATURE_INTERNAL_TI: bool = True  # Closed-case IOC extraction
    AISOC_FEATURE_CSPM: bool = True  # Cloud security posture
    AISOC_FEATURE_IDENTITY_GRAPH: bool = True  # Identity-first correlation graph
    AISOC_FEATURE_BOARD_REPORTS: bool = True  # Auto-generated monthly board reports

    # Three-layer deduplication (see app/services/dedup/).
    # V2 replaces soft display fingerprint (title|severity|rule|disposition)
    # with entity-aware logical keys + time window. Default ON after audit;
    # set AISOC_ALERT_DEDUP_V2=false to restore legacy soft-collapse.
    AISOC_ALERT_DEDUP_V2: bool = True
    AISOC_DEDUP_SHADOW: bool = False  # compare legacy vs v2 grouping (no extra writes)
    AISOC_ALERT_DEDUP_WINDOW_SECONDS: int = 900  # 15 minutes
    # Skip agent triage when fusion already marked the envelope as DUPLICATE.
    AISOC_SKIP_FUSION_DUPLICATE_TRIAGE: bool = True

    # Drift sweep cadence (hours). Used by services/purple-team scheduler when
    # AISOC_FEATURE_DETECTION_DRIFT is True. Defaults to 168h (weekly).
    AISOC_DRIFT_SWEEP_INTERVAL_HOURS: int = 168

    # ------------------------------------------------------------------
    # v1.5 SOC Console parity — funnel + pipeline health (PR-3).
    # ------------------------------------------------------------------
    # Denominator used by /metrics/funnel mitre_coverage. Defaults to the
    # current size of the MITRE ATT&CK Enterprise technique catalog so the
    # ratio stays interpretable as "% of ATT&CK we're watching for". Operators
    # can pin a smaller universe (e.g. the subset they care about) via the env
    # var ``AISOC_FUNNEL_MITRE_TOTAL``.
    AISOC_FUNNEL_MITRE_TOTAL: int = 201

    # /health/pipeline staleness thresholds (seconds). A connector is treated
    # as "stale" when its ``last_event_at`` is older than the warn threshold
    # and "down" when it exceeds the down threshold. Defaults match the
    # 5-minute poll cadence documented in services/connectors.
    AISOC_PIPELINE_STALE_WARN_SECONDS: int = 600  # 10 minutes
    AISOC_PIPELINE_STALE_DOWN_SECONDS: int = 1800  # 30 minutes
    AISOC_CORRELATION_HEARTBEAT_STALE_SECONDS: int = 300
    AISOC_CORRELATION_CLAIM_TTL_MINUTES: int = 15
    # Mirrors services/correlation triage_grace_seconds so rebuild preview counts
    # use the same eligibility rule as the correlation worker.
    AISOC_CORRELATION_TRIAGE_GRACE_SECONDS: int = 1800

    # ------------------------------------------------------------------
    # Air-gapped operating mode (Tier 3.1 — air-gapped certification).
    # When AISOC_AIRGAPPED is True the API:
    #   * refuses to make any LLM / threat-intel / model-phone-home
    #     HTTP request to a host not in AISOC_AIRGAP_ALLOWLIST (or a
    #     private IP / .local / *.internal hostname),
    #   * surfaces a banner in the UI and a structured warning at boot
    #     when an LLM is configured against a public host,
    #   * pins detection rule and threat-intel feeds to local-only
    #     sources (the rule loader skips any feed whose URL violates
    #     the egress rule and logs the skip).
    # The flag is honored by ``services/api/app/core/airgap.py`` —
    # any HTTP outbound code path can call ``enforce_airgap_for_url(url)``
    # to assert before issuing a request.
    # ------------------------------------------------------------------
    # Soorin TKG second opinion (docs/plans/case-tkg-evaluation).
    #
    # The case panel can ask the tenant's Soorin Temporal Knowledge Graph for a
    # second opinion: resolve each member alert's identity, read its facts and
    # compare the graph's verdict with the correlation engine's. Read-only —
    # this API never writes to the TKG (ingestion lives in a standalone script).
    # Unset credentials are not an error: the panel renders "not configured".
    # ------------------------------------------------------------------
    AISOC_FEATURE_TKG_EVALUATION: bool = True
    AISOC_TKG_URL: str = ""  # e.g. http://192.168.0.55:2516
    AISOC_TKG_EMAIL: str = ""
    AISOC_TKG_PASSWORD: str = ""
    #: Optional static bearer (console session token). Skips email/password login.
    AISOC_TKG_TOKEN: str = ""
    AISOC_TKG_KB_ID: str = ""  # KB uuid shown in the TKG console URL
    AISOC_TKG_TENANT: str = "tenant-blue"  # TKG binding the alerts were ingested under
    AISOC_TKG_SOURCE_SYSTEM: str = "splunk"
    AISOC_TKG_SOURCE_INSTANCE: str = "splunk-e2e"
    AISOC_TKG_TIMEOUT_S: float = 20.0
    AISOC_TKG_MAX_ALERTS: int = 40
    AISOC_TKG_BUDGET_MS: int = 20000
    #: Deprecated and ignored: a run waits for every queued alert until the
    #: operator cancels it, so a time cap only ever cut a slow graph short. Kept
    #: so existing .env files still parse.
    AISOC_TKG_MATERIALISE_WAIT_S: float = 60.0
    #: How often a waiting run re-probes a slice of the still-queued alerts.
    #: Ceiling for one "wait for the graph" stage. The panel can stop the wait
    #: itself and the run then scores what is resolved; this is only the backstop
    #: so a queue that will never drain cannot hide the verdict. ``0`` = no cap.
    AISOC_TKG_WAIT_TIMEOUT_S: float = 600.0
    AISOC_TKG_MATERIALISE_POLL_S: float = 5.0
    AISOC_TKG_CACHE_TTL_S: int = 900
    # Comma-separated TKG document ids whose facts are synthetic/seed data.
    # Their facts can corroborate a case but never confirm it (confidence cap).
    AISOC_TKG_SYNTHETIC_DOC_IDS: str = ""

    # Manual escape hatch: allow the case panel to push a case's *missing*
    # alerts into the graph. Off by default — this API is read-only toward the
    # TKG, and enabling it means an endpoint can create statements. Intended for
    # first-time setup and lab testing, when a case's alerts were never ingested.
    AISOC_TKG_ALLOW_SEND: bool = False
    AISOC_TKG_SOURCE_NAME: str = "agentic-soc-manual-20261116"
    AISOC_TKG_SEND_DELAY_S: float = 1.0
    AISOC_TKG_SEND_MAX_ALERTS: int = 25

    # ------------------------------------------------------------------
    # EASM (External Attack Surface Management) — Tier 3.6.
    # ------------------------------------------------------------------
    AISOC_FEATURE_EASM: bool = True
    AISOC_EASM_SHODAN_API_KEY: str = ""
    AISOC_EASM_CENSYS_API_ID: str = ""
    AISOC_EASM_CENSYS_API_SECRET: str = ""
    AISOC_EASM_ACTIVE_SCAN_ENABLED: bool = False  # lightweight port probe; off by default
    AISOC_EASM_SCAN_PORTS: list[int] = [22, 80, 443, 8080, 8443, 3389]

    @field_validator("AISOC_EASM_SCAN_PORTS", mode="before")
    @classmethod
    def parse_scan_ports(cls, v: Any) -> list[int]:
        if isinstance(v, str):
            return [int(p.strip()) for p in v.split(",") if p.strip()]
        return v

    # ------------------------------------------------------------------
    # Stage 3 #20 — Outbound MISP push from /threatintel/stix endpoints.
    #
    # When MISP_URL + MISP_API_KEY are set, the API can mirror published
    # STIX indicators / bundles into a downstream MISP instance via the
    # MISP REST API. The push is opt-in per request (``?push_to_misp=true``
    # on POST /threatintel/stix/indicators and /bundles) unless
    # ``MISP_PUSH_AUTO=true``, in which case every successful publish
    # triggers a push.
    #
    # The push respects ``AISOC_AIRGAPPED`` — if MISP_URL points at a
    # public host outside the allowlist, the call is refused at the
    # ``enforce_airgap_for_url`` chokepoint rather than silently leaking.
    #
    # ``MISP_PUSH_DEFAULT_DISTRIBUTION``  – MISP distribution level
    #     (0=org-only, 1=community, 2=connected, 3=all_communities,
    #      4=sharing_group). Default 0 keeps everything in-org so an
    #      operator who flips on auto-push doesn't accidentally publish
    #      to the wider MISP ecosystem.
    # ``MISP_PUSH_DEFAULT_THREAT_LEVEL``  – 1=high, 2=medium, 3=low,
    #     4=undefined (MISP-native scale). Default 4.
    # ``MISP_PUSH_DEFAULT_ANALYSIS``      – 0=initial, 1=ongoing,
    #     2=completed. Default 0.
    # ------------------------------------------------------------------
    MISP_URL: str = ""
    MISP_API_KEY: str = ""
    MISP_VERIFY_SSL: bool = True
    MISP_PUSH_AUTO: bool = False
    MISP_PUSH_DEFAULT_DISTRIBUTION: int = 0
    MISP_PUSH_DEFAULT_THREAT_LEVEL: int = 4
    MISP_PUSH_DEFAULT_ANALYSIS: int = 0
    MISP_PUSH_TIMEOUT_SECONDS: float = 30.0

    AISOC_AIRGAPPED: bool = False
    # Comma-separated host (or host:port) allowlist that overrides the
    # blanket egress block when AISOC_AIRGAPPED=True. Use this for an
    # internal LLM gateway (e.g. ``llm.corp.local``) or a private
    # threat-intel mirror. Private IPs (RFC1918, loopback, link-local)
    # and ``.local`` / ``.internal`` / ``.lan`` hostnames are always
    # implicitly allowed.
    AISOC_AIRGAP_ALLOWLIST: list[str] = []

    @field_validator("AISOC_AIRGAP_ALLOWLIST", mode="before")
    @classmethod
    def parse_airgap_allowlist(cls, v: Any) -> list[str]:
        if isinstance(v, str):
            return [host.strip().lower() for host in v.split(",") if host.strip()]
        if isinstance(v, list):
            return [str(host).strip().lower() for host in v if str(host).strip()]
        return v

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors(cls, v: Any) -> list[str]:
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",")]
        return v

    @model_validator(mode="after")
    def _reconcile_env_aliases(self) -> "Settings":
        """Keep ``ENV`` and ``ENVIRONMENT`` consistent.

        Historically the codebase had two aliases for the same concept,
        each populated from a different env var, each read from a
        different module. When operators set only one (the common case),
        the unset one stayed as the class default ``"development"`` —
        silently bypassing the production gates that read the unset
        side. This validator fixes both cases:

        * If exactly one of ``ENV`` / ``ENVIRONMENT`` is set, mirror it
          to the other.
        * If both are set but disagree, emit a ``RuntimeWarning`` and
          prefer ``ENVIRONMENT`` (the newer name) so the more-explicit
          intent wins. Operators see the warning at boot and can
          collapse to a single var.
        """
        env_raw = (self.ENV or "").strip()
        environment_raw = (self.ENVIRONMENT or "").strip()

        # ``"development"`` is the class default, which we use as the
        # signal "this was never set by the operator". That's slightly
        # lossy (an operator who explicitly types ENV=development looks
        # the same as not-set), but the resulting behaviour is identical
        # so the distinction doesn't matter.
        env_is_default = _normalize_env(env_raw) == "development"
        environment_is_default = _normalize_env(environment_raw) == "development"

        if env_is_default and not environment_is_default:
            # Operator set ENVIRONMENT but not ENV — mirror.
            object.__setattr__(self, "ENV", environment_raw)
        elif environment_is_default and not env_is_default:
            # Operator set ENV but not ENVIRONMENT — mirror.
            object.__setattr__(self, "ENVIRONMENT", env_raw)
        elif not env_is_default and not environment_is_default and _normalize_env(env_raw) != _normalize_env(environment_raw):
            # Both set and disagree: prefer ENVIRONMENT, warn loudly so
            # ops collapses to one canonical name.
            warnings.warn(
                f"ENV={env_raw!r} and ENVIRONMENT={environment_raw!r} disagree; "
                f"using ENVIRONMENT and mirroring to ENV. Set only one of these.",
                RuntimeWarning,
                stacklevel=2,
            )
            object.__setattr__(self, "ENV", environment_raw)

        return self

    # Convenience predicates so callers don't need to import the module
    # level helpers when they already have a ``settings`` reference.
    @property
    def is_dev(self) -> bool:
        """True if this settings object names a dev-class environment."""
        return is_dev_env(self.ENVIRONMENT)

    @property
    def is_production(self) -> bool:
        """True if this is a non-dev (i.e. real) environment."""
        return not self.is_dev


@lru_cache
def get_settings() -> Settings:
    return Settings()


def realtime_ticket_secret(s: Settings | None = None) -> str | None:
    """Resolve the effective HS256 secret used to sign realtime WS/SSE tickets.

    Returns the secret to sign with, or ``None`` when the deployment is not
    configured to mint tickets (i.e. the ticket endpoint should fail closed
    with 503).

    Resolution rules — kept byte-for-byte in sync with the Node verifier in
    ``services/realtime/src/index.ts``:

    * If ``AISOC_REALTIME_JWT_SECRET`` is set to a non-empty, non-insecure
      value, use it (any environment).
    * Otherwise, in a development-class environment, fall back to the shared
      ``DEV_REALTIME_TICKET_SECRET`` so local stacks work with zero config.
    * Otherwise (production with the secret unset or set to a known insecure
      placeholder), return ``None`` — the caller must fail closed.
    """
    s = s or settings
    configured = (s.AISOC_REALTIME_JWT_SECRET or "").strip()
    if configured and configured not in INSECURE_SECRET_KEY_DEFAULTS:
        return configured
    if is_dev_env(s.ENVIRONMENT):
        return DEV_REALTIME_TICKET_SECRET
    return None


def warn_if_insecure_defaults(s: Settings | None = None) -> list[str]:
    """Emit a structured warning for each insecure default still in place.

    Returns the list of warning messages emitted. Called from
    ``app.main`` during startup so operators see the warnings in the
    very first lines of the API container's stdout — same place they'd
    look for a panic.

    The list is also returned so a /health/secrets endpoint (or a
    deploy-time CI check) can assert on it without re-implementing the
    rule. We deliberately ``warnings.warn`` rather than ``logger.error``
    so test suites can assert on the warning category.
    """
    s = s or settings
    msgs: list[str] = []

    if s.SECRET_KEY in INSECURE_SECRET_KEY_DEFAULTS:
        msgs.append("SECRET_KEY is set to a known insecure placeholder; rotate before exposing this instance to the network.")

    # /metrics auth: outside dev we expect a non-empty token.
    if not is_dev_env(s.ENVIRONMENT) and not s.METRICS_TOKEN:
        msgs.append("METRICS_TOKEN is empty in a non-development environment — /metrics is currently unauthenticated.")

    # Plugin trust mode: never silently default to disabled in prod.
    if not is_dev_env(s.ENVIRONMENT) and s.PLUGIN_TRUST_MODE.lower() == "disabled":
        msgs.append("PLUGIN_TRUST_MODE=disabled outside development — plugins will load without signature verification.")

    # Connector credential vault: refuse to silently boot without an encryption
    # key outside development. Without this, ``Connector.auth_config`` would
    # round-trip in plaintext.
    if not is_dev_env(s.ENVIRONMENT) and not s.AISOC_CREDENTIAL_KEY:
        msgs.append("AISOC_CREDENTIAL_KEY is empty in a non-development environment — connector credentials cannot be encrypted at rest.")

    # JWT signing secret used by the SAML/OIDC session-issuance paths in
    # ``app/auth/saml.py`` and ``app/auth/oidc.py``. Those modules now refuse
    # to sign tokens with an empty or well-known placeholder, but we still
    # want a noisy boot-time warning so the operator sees the misconfig
    # *before* the first SSO callback 500s.
    if not is_dev_env(s.ENVIRONMENT) and (not s.JWT_SECRET or s.JWT_SECRET == "changeme-insecure-default"):
        msgs.append(
            "JWT_SECRET is empty or set to the well-known placeholder — SAML/OIDC "
            "session token issuance will fail closed until you wire a real secret."
        )

    # Internal token used by the agents service to authenticate to the
    # realtime service. We no longer ship a "changeme" default in code, but
    # warn here so operators don't quietly run with no inter-service auth.
    if not is_dev_env(s.ENVIRONMENT) and not s.REALTIME_INTERNAL_TOKEN:
        msgs.append("REALTIME_INTERNAL_TOKEN is empty in a non-development environment — agent → realtime events are unauthenticated.")

    # Realtime WS/SSE ticket secret. When unset (or set to a well-known
    # placeholder) outside development the ticket endpoint fails closed (503)
    # and the realtime service rejects every browser connection, so surface it
    # loudly at boot rather than letting operators discover it via 503s.
    if not is_dev_env(s.ENVIRONMENT) and realtime_ticket_secret(s) is None:
        msgs.append(
            "AISOC_REALTIME_JWT_SECRET is empty or set to a known insecure placeholder — "
            "realtime WS/SSE ticket issuance will fail closed (503) and browser realtime "
            "connections will be rejected until you wire a real secret."
        )

    # Air-gap sanity check: if an operator flipped on AISOC_AIRGAPPED but
    # the LLM is still pointed at a public endpoint (api.openai.com, etc.)
    # surface that as an insecure-default rather than silently 503-ing
    # every LLM-backed endpoint at request time.
    if s.AISOC_AIRGAPPED:
        # Lazy import to avoid a circular reference (airgap.py imports settings).
        try:
            import os as _os

            from app.core.airgap import is_host_allowed_for_airgap

            llm_base = _os.getenv("LLM_BASE_URL") or _os.getenv("OPENAI_BASE_URL") or ""
            if llm_base:
                from urllib.parse import urlparse as _urlparse

                host = (_urlparse(llm_base).hostname or "").lower()
                if host and not is_host_allowed_for_airgap(host, s.AISOC_AIRGAP_ALLOWLIST):
                    msgs.append(
                        f"AISOC_AIRGAPPED=true but LLM_BASE_URL host '{host}' is not in the airgap allowlist — "
                        "LLM calls will be refused. Point LLM_BASE_URL at a local Ollama/vLLM endpoint or add "
                        "the host to AISOC_AIRGAP_ALLOWLIST."
                    )
        except Exception:  # pragma: no cover - never let the warning helper itself fail boot
            pass

    logger = logging.getLogger("aisoc.config")
    for msg in msgs:
        # ``stacklevel=2`` so the warning points at the caller of
        # ``warn_if_insecure_defaults`` rather than this helper.
        warnings.warn(msg, RuntimeWarning, stacklevel=2)
        logger.warning("insecure_default: %s", msg)

    return msgs


def is_production(env: str | None) -> bool:
    """True only for the literal ``production`` environment."""
    return (env or "").strip().lower() == "production"


class InsecureProductionDefaultsError(RuntimeError):
    """Raised at boot when insecure defaults remain in a production deploy."""


def enforce_secure_defaults(s: Settings | None = None) -> list[str]:
    """Warn everywhere; **hard-fail the boot** in production (Phase 2).

    ``warn_if_insecure_defaults`` only warns, which means a production deploy
    can silently start with ``changeme``/placeholder secrets. This wrapper is
    the boot-time gate: it emits the same warnings and then, if
    ``ENVIRONMENT=production`` and any insecure default remains, raises so the
    container crash-loops loudly instead of serving with a known-bad secret.

    Returns the (empty, in a healthy prod) list of messages so callers/tests
    can assert on it.
    """
    s = s or settings
    msgs = warn_if_insecure_defaults(s)
    if is_production(s.ENVIRONMENT) and msgs:
        raise InsecureProductionDefaultsError("Refusing to boot in production with insecure defaults:\n  - " + "\n  - ".join(msgs))
    return msgs


settings = get_settings()


def runbook_enabled() -> bool:
    """Whether the Runbook feature is active in this process.

    Explicit ``AISOC_RUNBOOK_ENABLED`` wins in both directions, so an operator
    can turn it on in staging (or off in development) without a code change.
    When unset, the answer follows the environment class: development-family
    environments get it on so ``pnpm``-less local runs exercise the feature,
    and every production-family environment gets it off until approved.
    """
    explicit = settings.RUNBOOK_ENABLED
    if explicit is not None:
        return bool(explicit)
    return is_dev_env(settings.ENVIRONMENT)
