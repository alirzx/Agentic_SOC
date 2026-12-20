"""Settings for the correlation engine."""

from __future__ import annotations

import os
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        populate_by_name=True,
        extra="ignore",
    )

    # Service identity and process-level behavior. These values affect the
    # correlation HTTP process/health endpoint, but not Case scoring itself.
    # Stable service name used by logs, health checks, and service discovery.
    service_name: str = "aisoc-correlation"
    # HTTP port used by the correlation service. The worker itself is driven by
    # the background loop and does not require inbound API traffic to correlate.
    http_port: int = Field(default=8010, alias="HTTP_PORT")
    # Structured logging verbosity. Use DEBUG only for bounded diagnostics.
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    # Deployment environment label. It must not change tenant or security rules.
    environment: str = Field(default="development", alias="ENVIRONMENT")

    # PostgreSQL is the authority for alert state, observation indexes, queues,
    # Case membership, and worker heartbeat data.
    # SQLAlchemy-style DSN; the property below converts it for direct asyncpg use.
    database_url: str = Field(
        default="postgresql+asyncpg://aisoc:aisoc_secret@localhost:5432/aisoc",
        alias="DATABASE_URL",
    )
    # Minimum/maximum asyncpg pool sizes. Increase max only with DB capacity and
    # measured correlation concurrency in mind.
    db_pool_min: int = Field(default=1, alias="AISOC_CORRELATION_DB_POOL_MIN")
    db_pool_max: int = Field(default=4, alias="AISOC_CORRELATION_DB_POOL_MAX")
    db_acquire_timeout_seconds: float = Field(
        default=120.0,
        ge=30.0,
        alias="AISOC_CORRELATION_DB_ACQUIRE_TIMEOUT_SECONDS",
    )

    # Atomic ownership prevents the graph engine and any legacy writer from
    # claiming the same alert. Owner values are persisted with correlation state
    # and must remain stable across normal deployments.
    owner: str = Field(default="graph_engine", alias="AISOC_CORRELATION_OWNER")
    # A stale in-flight claim becomes retryable after this many minutes. Shorter
    # values increase recovery speed but also the chance of duplicate work.
    claim_ttl_minutes: int = Field(default=15, alias="AISOC_CORRELATION_CLAIM_TTL_MINUTES")
    # Window and work-budget controls. These values bound each cycle; they do not
    # define the unlimited historical eligibility horizon.
    # New/context alert window for the ordinary batch lane. Unlimited reassessment
    # is separately driven by indexed token/version triggers.
    lookback_hours: int = Field(default=72, alias="AISOC_CORRELATION_LOOKBACK_HOURS")
    # Maximum newly claimed alerts per cycle. This limits write ownership and CPU.
    max_alerts_per_cycle: int = Field(default=500, alias="AISOC_CORRELATION_MAX_ALERTS")
    # Delay between worker cycles while idle. A lower value improves idle latency
    # but increases database load, so active work uses a separate busy cadence.
    poll_interval_seconds: int = Field(default=60, alias="AISOC_CORRELATION_POLL_SECONDS")
    busy_poll_interval_seconds: float = Field(default=5.0, alias="AISOC_CORRELATION_BUSY_POLL_SECONDS")
    # Minimum age before an alert without a durable disposition is allowed into
    # correlation. Triage may finish earlier and persisted dispositions bypass
    # this wait immediately. The default is 30 minutes.
    triage_grace_seconds: int = Field(
        default=1800,
        ge=0,
        alias="AISOC_CORRELATION_TRIAGE_GRACE_SECONDS",
    )
    # Hard wall-clock timeout for one cycle; overrun is surfaced as worker failure.
    cycle_timeout_seconds: int = Field(default=600, alias="AISOC_CORRELATION_CYCLE_TIMEOUT_SECONDS")
    # `false` publishes a disabled heartbeat and does not run correlation cycles.
    worker_enabled: bool = Field(default=True, alias="AISOC_CORRELATION_WORKER_ENABLED")
    # Streaming policy has exactly two modes:
    # - `shadow`: calculate and persist decisions, but never mutate alert/Case membership.
    # - `enforce`: apply STRONG decisions atomically; WEAK/AMBIGUOUS stay candidates.
    # `off` is intentionally unsupported because it disables the intended continuous
    # evidence/reassessment path and leaves the system's Case behavior incomplete.
    streaming_correlation_mode: Literal["shadow", "enforce"] = Field(
        default="enforce", alias="AISOC_CORRELATION_STREAMING_MODE"
    )
    # Maximum open Case rows considered for one new observation. Larger values
    # improve recall but increase indexed SQL work and ambiguity cases.
    active_case_max_candidates: int = Field(
        default=32, alias="AISOC_CORRELATION_ACTIVE_CASE_MAX_CANDIDATES"
    )
    # Maximum diversified observations loaded per candidate Case. This is a
    # per-Case scoring cap; the whole Case is never loaded into every cycle.
    active_case_max_anchors: int = Field(
        default=24, alias="AISOC_CORRELATION_ACTIVE_CASE_MAX_ANCHORS"
    )
    # Maximum historical alert work items claimed from the reassessment queue
    # in one cycle. Eligibility is unlimited; this value bounds processing cost.
    reassessment_max_alerts_per_cycle: int = Field(
        default=100, alias="AISOC_CORRELATION_REASSESSMENT_MAX_ALERTS"
    )
    # Maximum historical `no_case` observations inserted into the queue by one
    # token/version trigger. Reaching the cap records truncation, not expiration.
    reassessment_max_historical_candidates: int = Field(
        default=500, alias="AISOC_CORRELATION_REASSESSMENT_MAX_CANDIDATES"
    )
    # Delay before retrying a failed/deferred historical work item. The queue
    # remains resumable and unchanged evidence is not repeatedly rescored.
    reassessment_retry_seconds: int = Field(
        default=3600, alias="AISOC_CORRELATION_REASSESSMENT_RETRY_SECONDS"
    )
    # Stable process identity for the worker heartbeat. Auto-detects HOSTNAME when
    # no explicit instance ID is supplied; keep it stable for one running process.
    instance_id: str = Field(
        default_factory=lambda: (
            os.getenv("AISOC_CORRELATION_INSTANCE_ID")
            or os.getenv("HOSTNAME")
            or "correlation-1"
        ),
        alias="AISOC_CORRELATION_INSTANCE_ID",
    )
    # Heartbeat age after which the API reports the correlation worker stale.
    # It should exceed the cycle duration but remain below acceptable detection lag.
    heartbeat_stale_seconds: int = Field(
        default=300,
        alias="AISOC_CORRELATION_HEARTBEAT_STALE_SECONDS",
    )

    # Correlation and attachment policy. These controls affect Case correctness and
    # therefore are included in the runtime heartbeat shown to analysts.
    # Minimum L1+L2+L3 pair score for component edges/new Cases. Lowering it can
    # create broad false correlations; it is separate from attach_threshold.
    theta: int = Field(default=3, alias="AISOC_CORRELATION_THETA")
    # Minimum score for one new alert to attach to an existing Case. It is stricter
    # than theta by default because attaching to an established hypothesis is a
    # higher-consequence decision than forming a candidate component.
    attach_threshold: int = Field(default=4, alias="AISOC_CORRELATION_ATTACH_THRESHOLD")
    # Minimum independent token groups (for example host+IP, process+hash) needed
    # for STRONG automatic attachment. This prevents alias-only evidence from
    # reaching enforce mode.
    attach_min_evidence_groups: int = Field(
        default=2, alias="AISOC_CORRELATION_ATTACH_MIN_EVIDENCE_GROUPS"
    )
    # Required score gap between the best and second-best Case. A smaller gap is
    # AMBIGUOUS and becomes an analyst candidate instead of an automatic write.
    attach_ambiguity_margin: int = Field(
        default=2, alias="AISOC_CORRELATION_ATTACH_AMBIGUITY_MARGIN"
    )
    # Confidence tiers for old evidence. These never expire eligibility: <= tier 1
    # uses normal STRONG policy; tier 1..2 requires extra durable evidence; > tier 2
    # defaults to candidate/review even when the raw score is high.
    attach_age_tier_1_days: int = Field(
        default=7, alias="AISOC_CORRELATION_AUTO_ATTACH_AGE_TIER_1_DAYS"
    )
    attach_age_tier_2_days: int = Field(
        default=30, alias="AISOC_CORRELATION_AUTO_ATTACH_AGE_TIER_2_DAYS"
    )
    #: Minimum *distinct* canonical alerts a component needs to become a case.
    #: Two, because a case is a claim that several alerts agree: one detection
    #: repeated on twenty hosts (soft-dedup losers fold into one canonical
    #: alert) is a single event, and opening a case for it produced campaigns
    #: holding exactly one alert. Lower it to 1 only for corpora where a
    #: campaign genuinely is one alert repeated.
    min_case_alerts: int = Field(default=2, alias="AISOC_CORRELATION_MIN_CASE_ALERTS")
    #: Minimum distinct physical alert witnesses for a hostless IP-only component
    #: to relax the generic canonical-alert floor. The IP key and existing θ/L1/L2/L3
    #: rules still have to qualify the component before this policy is reached.
    hostless_ip_min_evidence_alerts: int = Field(
        default=2,
        alias="AISOC_CORRELATION_HOSTLESS_IP_MIN_EVIDENCE_ALERTS",
    )
    # A host value is considered a local hub only after reaching either this
    # absolute observation count and the ratio below. Hub-only evidence is vetoed.
    local_hub_absolute: int = Field(
        default=50, alias="AISOC_CORRELATION_LOCAL_HUB_ABSOLUTE"
    )
    # Minimum share of the local graph a host must occupy before hub veto applies.
    local_hub_ratio: float = Field(
        default=0.25, alias="AISOC_CORRELATION_LOCAL_HUB_RATIO"
    )
    # Minimum graph population before ratio-based hub detection is meaningful.
    local_hub_min_observations: int = Field(
        default=20, alias="AISOC_CORRELATION_LOCAL_HUB_MIN_OBSERVATIONS"
    )
    # `true` annotates multi-stage attack-chain campaigns; `false` keeps ordinary
    # role/theme behavior but does not emit the attack-chain hint.
    attack_chain_campaign_enabled: bool = Field(
        default=True, alias="AISOC_CORRELATION_ATTACK_CHAIN_ENABLED"
    )
    # Minimum distinct detection rules used by strict attack-chain reconciliation
    # (`reconcile_attack_chain_campaign`); the ordinary live hint remains lineage-based.
    attack_chain_min_rules: int = Field(
        default=6, alias="AISOC_CORRELATION_ATTACK_CHAIN_MIN_RULES"
    )
    # Minimum distinct MITRE techniques used by the same strict reconciliation path;
    # this does not add a separate live-engine threshold unless that path is enforced.
    attack_chain_min_techniques: int = Field(
        default=4, alias="AISOC_CORRELATION_ATTACK_CHAIN_MIN_TECHNIQUES"
    )
    # Minimum event-time span for attack-chain continuity evidence, in seconds.
    attack_chain_min_event_span_seconds: int = Field(
        default=1800, alias="AISOC_CORRELATION_ATTACK_CHAIN_MIN_EVENT_SPAN_SECONDS"
    )
    # Ingest-time bucket used only for grouping attack-chain components produced
    # in one burst; it does not replace event-time continuity.
    attack_chain_ingest_window_seconds: int = Field(
        default=300, alias="AISOC_CORRELATION_ATTACK_CHAIN_INGEST_WINDOW_SECONDS"
    )
    #: When true, web/network-style detections may seed a case even if every
    #: member only has ``alert_time_fallback`` time quality. Splunk notables
    #: for WAF / web-attack rules often lack ``firstTime`` while still carrying
    #: real attacker IPs; refusing them produced silent "no case" for SOC-
    #: confirmed waves. L2/L3 scoring still forfeits context points on
    #: fallback — only the case-seed gate is relaxed.
    allow_alert_time_seed_for_web_network: bool = Field(
        default=False,
        alias="AISOC_CORRELATION_ALLOW_ALERT_TIME_SEED_WEB",
    )
    # Version stamped on observations and evidence decisions. Bumping it schedules
    # bounded reindex/reassessment and must be coordinated with extractor changes.
    normalizer_version: str = Field(default="2.4.3", alias="AISOC_CORRELATION_NORMALIZER_VERSION")

    # Recoverable `deferred` decisions use exponential backoff. These do not
    # control terminal Case membership or tenant-wide unlimited eligibility.
    # Initial retry delay in seconds.
    retry_base_seconds: int = Field(
        default=60, alias="AISOC_CORRELATION_RETRY_BASE_SECONDS"
    )
    # Upper bound for one deferred retry delay in seconds.
    retry_max_seconds: int = Field(
        default=3600, alias="AISOC_CORRELATION_RETRY_MAX_SECONDS"
    )
    # The rule schema resolver answers which fields each Splunk rule emits and
    # derives typed host/user/IP/process keys from that contract.
    # Maximum resolved rules held in the in-process LRU cache.
    rule_schema_cache_size: int = Field(default=100, alias="AISOC_CORRELATION_RULE_CACHE_SIZE")
    # Lifetime of a cached rule schema before the database catalog is consulted again.
    rule_schema_cache_ttl_seconds: int = Field(
        default=600, alias="AISOC_CORRELATION_RULE_CACHE_TTL_SECONDS"
    )
    # `true` lets unknown rules learn/persist their observed schema. `false` uses
    # the generic fallback and never adds learned runtime catalog rows.
    rule_schema_learning_enabled: bool = Field(
        default=True, alias="AISOC_CORRELATION_RULE_LEARNING"
    )

    # Neo4j is optional acceleration. PostgreSQL plus the in-memory graph remains
    # authoritative for local correctness, and Neo4j outage must fall back safely.
    # `true` writes observations/paths to Neo4j; `false` keeps projection local-only.
    neo4j_projection_enabled: bool = Field(default=False, alias="AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED")
    # Candidate modes:
    # - `off`: never query graph paths during correlation.
    # - `shadow`: query and validate/measure graph candidates without using them.
    # - `enforce`: validated graph paths may add bounded L3 evidence after veto checks.
    neo4j_candidate_mode: Literal["off", "shadow", "enforce"] = Field(
        default="off", alias="AISOC_CORRELATION_NEO4J_CANDIDATE_MODE"
    )
    # Per-discovery timeout; timeout/failure falls back to PostgreSQL/local scoring.
    neo4j_candidate_timeout_seconds: float = Field(
        default=5.0, alias="AISOC_CORRELATION_NEO4J_CANDIDATE_TIMEOUT_SECONDS"
    )
    # Maximum graph candidate paths returned in one query.
    neo4j_candidate_max_results: int = Field(
        default=5000, alias="AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_RESULTS"
    )
    # Hub nodes at or above this degree are not traversed as graph pivots.
    neo4j_candidate_max_hub_degree: int = Field(
        default=50, alias="AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_HUB_DEGREE"
    )
    # Maximum event-time span for an accepted graph path; wider paths are rejected.
    neo4j_candidate_max_path_span_seconds: float = Field(
        default=259200.0, alias="AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_PATH_SPAN_SECONDS"
    )
    # `true` permits validated pivots from another cycle; `false` constrains the
    # graph candidate enhancer to the current projected cohort.
    neo4j_cross_cycle_enabled: bool = Field(
        default=False, alias="AISOC_CORRELATION_NEO4J_CROSS_CYCLE_ENABLED"
    )
    # Neo4j connection endpoint, database name, and credentials. These are never
    # included in the runtime Case-config heartbeat shown to analysts.
    neo4j_uri: str = Field(default="bolt://localhost:7687", alias="NEO4J_URI")
    neo4j_user: str = Field(default="neo4j", alias="NEO4J_USER")
    neo4j_password: str = Field(default="neo4j", alias="NEO4J_PASSWORD")
    neo4j_database: str = Field(default="neo4j", alias="NEO4J_DATABASE")

    # Canonical Case API client. The correlation engine computes evidence but
    # must never write `aisoc_cases` directly.
    api_service_url: str = Field(default="http://localhost:8888", alias="API_SERVICE_URL")
    # Shared internal service credential. Tenant context is sent separately.
    # End-to-end timeout for one Case API request, including retry budget handling.
    api_timeout_seconds: float = Field(default=15.0, alias="AISOC_CORRELATION_API_TIMEOUT")

    # Kafka wake-up settings are intentionally absent: the correlation worker
    # currently uses PostgreSQL polling/backlog state and has no Kafka consumer.

    # Bearer secret accepted by internal trigger/debug endpoints. This value is
    # sensitive and is never copied into runtime health/config output.
    internal_token: str = Field(default="", alias="AISOC_INTERNAL_TOKEN")

    def runtime_case_config(self) -> dict[str, str | int | bool]:
        """Return the non-secret Case-building policy shown in health/tooltips."""
        return {
            "streaming_mode": self.streaming_correlation_mode,
            "theta": self.theta,
            "attach_threshold": self.attach_threshold,
            "attach_min_evidence_groups": self.attach_min_evidence_groups,
            "attach_ambiguity_margin": self.attach_ambiguity_margin,
            "attach_age_tier_1_days": self.attach_age_tier_1_days,
            "attach_age_tier_2_days": self.attach_age_tier_2_days,
            "min_case_alerts": self.min_case_alerts,
            "lookback_hours": self.lookback_hours,
            "db_pool_min": self.db_pool_min,
            "db_pool_max": self.db_pool_max,
            "db_acquire_timeout_seconds": self.db_acquire_timeout_seconds,
            "max_alerts_per_cycle": self.max_alerts_per_cycle,
            "active_case_max_candidates": self.active_case_max_candidates,
            "active_case_max_anchors": self.active_case_max_anchors,
            "triage_grace_seconds": self.triage_grace_seconds,
            "reassessment_max_alerts_per_cycle": self.reassessment_max_alerts_per_cycle,
            "reassessment_max_historical_candidates": self.reassessment_max_historical_candidates,
            "normalizer_version": self.normalizer_version,
            "neo4j_candidate_mode": self.neo4j_candidate_mode,
        }

    @property
    def asyncpg_dsn(self) -> str:
        return self.database_url.replace("postgresql+asyncpg://", "postgresql://", 1)


settings = Settings()
