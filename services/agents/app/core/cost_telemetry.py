"""Investigation cost telemetry.

Tracks token usage, model calls, latency, and estimated USD cost per run.
Persists aggregates to PostgreSQL (best-effort) and emits structlog events
that feed into the SOC metrics dashboard.

Usage::

    from app.core.cost_telemetry import CostTracker

    async with CostTracker(run_id="r1", tenant_id="t1") as tracker:
        result = await llm_call(...)
        tracker.record(
            model="gpt-4o",
            prompt_tokens=result.usage.prompt_tokens,
            completion_tokens=result.usage.completion_tokens,
            latency_ms=elapsed_ms,
        )
    # On __aexit__, aggregates are flushed to DB.
"""

from __future__ import annotations

import contextvars
import json
import uuid
from decimal import Decimal
import os
import time
from dataclasses import dataclass, field
from typing import Any

import structlog

logger = structlog.get_logger()

# ---------------------------------------------------------------------------
# Active-tracker context variable
# ---------------------------------------------------------------------------
# LangGraph threads the agent state through its nodes as a plain dict, so we
# cannot pass a CostTracker via the call signature without rewriting every
# agent. A contextvar lets each agent look up the tracker bound by its caller
# (the orchestrator) without changing the graph schema.

_current_tracker: contextvars.ContextVar[CostTracker | None] = contextvars.ContextVar(
    "aisoc_cost_tracker",
    default=None,
)


def current_cost_tracker() -> CostTracker | None:
    """Return the cost tracker bound to the current async context, if any."""
    return _current_tracker.get()


# ---------------------------------------------------------------------------
# Model pricing (USD per 1 k tokens, input / output)
# ---------------------------------------------------------------------------
_PRICING: dict[str, tuple[float, float]] = {
    "gpt-4o": (0.005, 0.015),
    "gpt-4o-mini": (0.00015, 0.0006),
    "gpt-4-turbo": (0.01, 0.03),
    "gpt-4": (0.03, 0.06),
    "gpt-3.5-turbo": (0.0005, 0.0015),
    "claude-3-5-sonnet-20241022": (0.003, 0.015),
    "claude-3-opus-20240229": (0.015, 0.075),
    "claude-3-haiku-20240307": (0.00025, 0.00125),
    "gemini-1.5-pro": (0.00125, 0.005),
    "gemini-1.5-flash": (0.000075, 0.0003),
}

_DEFAULT_PRICE = (0.001, 0.002)


def model_token_prices(model: str, fallback=None) -> tuple[float, float] | None:
    """Resolve locally estimated USD per thousand input and output tokens."""
    known = _PRICING.get(model.lower())
    if known:
        return known
    if fallback is None:
        fallback = tuple(os.getenv(f"AISOC_TKG_RECON_UNKNOWN_{side}_USD_PER_1K") for side in ("INPUT", "OUTPUT"))
    try:
        input_rate, output_rate = map(float, fallback)
    except (TypeError, ValueError):
        return None
    return (input_rate, output_rate) if 0 < input_rate <= 1 and 0 < output_rate <= 1 else None


def estimated_charge(prices, prompt_tokens, completion_tokens) -> Decimal:
    return (prompt_tokens * Decimal(str(prices[0])) + completion_tokens * Decimal(str(prices[1]))) / 1000


def _estimate_cost(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    return float(estimated_charge(model_token_prices(model) or _DEFAULT_PRICE, prompt_tokens, completion_tokens))


# ---------------------------------------------------------------------------
# Per-call record
# ---------------------------------------------------------------------------


@dataclass
class CallRecord:
    model: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    cost_usd: float = 0.0
    tool: str | None = None
    step: str | None = None

    usage_reported: bool = True
    priced_usage: bool = True
    unsplit_tokens: int = 0
    call_id: uuid.UUID = field(default_factory=uuid.uuid4)

    def __post_init__(self) -> None:
        if self.priced_usage:
            self.cost_usd = _estimate_cost(self.model, self.prompt_tokens, self.completion_tokens)


_last_call_record: contextvars.ContextVar[CallRecord | None] = contextvars.ContextVar(
    "aisoc_last_llm_call_record",
    default=None,
)


def last_llm_call_record() -> CallRecord | None:
    """Return the record produced by the latest call in this async task."""
    return _last_call_record.get()


# ---------------------------------------------------------------------------
# DB persistence
# ---------------------------------------------------------------------------

_POOL: Any = None


async def _get_pool() -> Any | None:
    global _POOL
    if _POOL is not None:
        return _POOL
    dsn = os.environ.get("DATABASE_URL", "").strip()
    if not dsn:
        return None
    try:
        import asyncpg  # type: ignore[import]

        pool = await asyncpg.create_pool(
            dsn.replace("postgresql+asyncpg://", "postgresql://").replace("postgres+asyncpg://", "postgresql://"),
            min_size=1,
            max_size=2,
        )
        _POOL = pool
        return _POOL
    except Exception as exc:
        logger.debug("cost_telemetry.db_unavailable", error_type=type(exc).__name__)
        return None


async def _flush_to_db(
    run_id: str,
    tenant_id: str,
    records: list[CallRecord],
) -> bool | None:
    if not records:
        return None
    from app.api.investigation_run_store import durable_attempt

    attempt = durable_attempt.get()
    if attempt and (str(attempt[1]["tenant_id"]) != str(tenant_id) or str(attempt[1]["id"]) != str(run_id)):
        return False
    pool = attempt[0] if attempt else await _get_pool()
    if pool is None:
        return False

    rows = [{"call_id": str(r.call_id), "model": r.model, "prompt": r.prompt_tokens,
             "completion": r.completion_tokens, "cost": r.cost_usd, "latency": r.latency_ms}
            for r in records]
    try:
        from app.coordinator.intents import scope
        sql = """
                WITH calls AS (
                    SELECT * FROM jsonb_to_recordset($3::jsonb) AS c(
                        call_id uuid, model text, prompt integer, completion integer, cost numeric, latency float8)
                ), accepted AS (
                    INSERT INTO aisoc_run_cost_call_ids(tenant_id, run_id, call_id)
                    SELECT $2, $1, call_id FROM calls ORDER BY call_id
                    ON CONFLICT DO NOTHING RETURNING call_id
                )
                INSERT INTO aisoc_run_costs(run_id, tenant_id, model, total_prompt_tokens,
                    total_completion_tokens, total_cost_usd, total_latency_ms, call_count)
                SELECT $1, $2, model, sum(prompt), sum(completion), sum(cost), sum(latency), count(*)
                FROM calls JOIN accepted USING (call_id) GROUP BY model ORDER BY model
                ON CONFLICT (run_id, tenant_id, model) DO UPDATE SET
                    total_prompt_tokens = aisoc_run_costs.total_prompt_tokens + EXCLUDED.total_prompt_tokens,
                    total_completion_tokens = aisoc_run_costs.total_completion_tokens + EXCLUDED.total_completion_tokens,
                    total_cost_usd = aisoc_run_costs.total_cost_usd + EXCLUDED.total_cost_usd,
                    total_latency_ms = aisoc_run_costs.total_latency_ms + EXCLUDED.total_latency_ms,
                    call_count = aisoc_run_costs.call_count + EXCLUDED.call_count, recorded_at = now()
            """
        async with pool.acquire() as conn:
            if attempt:
                scoped = sql.replace("aisoc_run_cost_call_ids", "investigation_cost_calls").replace("aisoc_run_costs", "investigation_costs")
                async with conn.transaction():
                    await scope(conn, tenant_id)
                    await conn.execute(scoped, run_id, tenant_id, json.dumps(rows))
            else:
                await conn.execute(sql, run_id, tenant_id, json.dumps(rows))
        return True
    except Exception as exc:
        logger.warning("cost_telemetry.flush_error", run_id=run_id, error_type=type(exc).__name__)
        return False


# ---------------------------------------------------------------------------
# CostTracker
# ---------------------------------------------------------------------------


@dataclass
class CostTracker:
    run_id: str
    tenant_id: str
    budget: Any = None
    attempts: list[dict] = field(default_factory=list, init=False)
    _records: list[CallRecord] = field(default_factory=list, init=False)
    _start: float = field(default_factory=time.monotonic, init=False)

    _token: Any = field(default=None, init=False, repr=False)

    async def __aenter__(self) -> CostTracker:
        # Bind into the current context so nested agents can find us.
        self._token = _current_tracker.set(self)
        return self

    async def __aexit__(self, *_: Any) -> None:
        try:
            await self.flush()
        finally:
            if self._token is not None:
                try:
                    _current_tracker.reset(self._token)
                except (LookupError, ValueError):
                    pass
                self._token = None

    def record(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        latency_ms: float,
        tool: str | None = None,
        step: str | None = None,
        *,
        usage_reported: bool = True,
        priced_usage: bool = True,
        unsplit_tokens: int = 0,
        call_id: uuid.UUID | None = None,
    ) -> CallRecord:
        if call_id:
            for previous in self._records:
                if previous.call_id == call_id:
                    return previous
        rec = CallRecord(
            call_id=call_id or uuid.uuid4(),
            model=model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            latency_ms=latency_ms,
            tool=tool,
            step=step,
            usage_reported=usage_reported,
            priced_usage=priced_usage,
            unsplit_tokens=unsplit_tokens,
        )
        self._records.append(rec)
        logger.info(
            "cost_telemetry.call",
            call_id=str(rec.call_id), profile=step,
            run_id=self.run_id,
            tenant_id=self.tenant_id,
            model=model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost_usd=f"{rec.cost_usd:.6f}",
            latency_ms=f"{latency_ms:.1f}",
            tool=tool,
            step=step,
        )
        return rec

    @property
    def total_cost_usd(self) -> float:
        return sum(r.cost_usd for r in self._records)

    @property
    def total_tokens(self) -> int:
        return sum(r.prompt_tokens + r.completion_tokens + r.unsplit_tokens for r in self._records)

    @property
    def total_latency_ms(self) -> float:
        return sum(r.latency_ms for r in self._records)

    def ledger_usage(self) -> dict:
        summary = self.summary()
        models = summary["models"]
        return {"total_tokens": summary["total_tokens"] if any(r.usage_reported for r in self._records) else None,
                "total_cost_usd": summary["total_cost_usd"] if any(r.priced_usage for r in self._records) else None,
                "model_used": models[0][:100] if len(models) == 1 else ("multiple" if models else None)}

    def summary(self) -> dict:
        return {
            **({"budget_limit": self.budget.limit, "budget_used": self.budget.used,
                "provider_attempts": list(self.attempts)} if self.budget else {}),
            "run_id": self.run_id,
            "tenant_id": self.tenant_id,
            "total_cost_usd": self.total_cost_usd,
            "cost_basis": "estimated_standard_or_fallback_rates",
            "billed_cost_usd": None,
            "total_tokens": self.total_tokens,
            "total_latency_ms": self.total_latency_ms,
            "prompt_tokens": sum(r.prompt_tokens for r in self._records),
            "completion_tokens": sum(r.completion_tokens for r in self._records),
            "unsplit_tokens": sum(r.unsplit_tokens for r in self._records),
            "calls_without_reported_tokens": sum(not r.usage_reported for r in self._records),
            "profile_tokens": {
                profile: sum(r.prompt_tokens + r.completion_tokens + r.unsplit_tokens
                             for r in self._records if r.step == profile and r.usage_reported)
                for profile in {r.step for r in self._records if r.step and r.usage_reported}
            },
            "unpriced_models": sorted({r.model for r in self._records if not model_token_prices(r.model)}),
            "calls_without_priceable_usage": sum(not r.priced_usage for r in self._records),
            "call_count": len(self._records),
            "models": sorted({r.model for r in self._records}),
        }

    async def flush(self) -> bool | None:
        """Return whether the aggregate write was acknowledged, or None for no calls."""
        summary = self.summary()
        persisted = await _flush_to_db(self.run_id, self.tenant_id, self._records)
        logger.info("cost_telemetry.run_summary", **summary, aggregate_persisted=persisted)
        return persisted


# ---------------------------------------------------------------------------
# Helpers for extracting token usage from LLM responses
# ---------------------------------------------------------------------------


def _extract_token_usage(response: Any) -> tuple[int, int, bool, bool]:
    """Return token counts and flags for reported and separately priceable usage."""
    metadata = getattr(response, "response_metadata", None)
    candidates = (
        getattr(response, "usage_metadata", None),
        metadata.get("token_usage") if isinstance(metadata, dict) else None,
        response.get("usage") if isinstance(response, dict) else None,
    )
    for usage in candidates:
        if not isinstance(usage, dict):
            continue
        prompt = usage.get("input_tokens", usage.get("prompt_tokens"))
        completion = usage.get("output_tokens", usage.get("completion_tokens"))
        total = usage.get("total_tokens")
        if all(type(value) is int and value >= 0 for value in (prompt, completion)):
            if total is None or (type(total) is int and total == prompt + completion):
                return prompt, completion, True, True
        # Length is still useful when the provider does not split input/output.
        # Keep rollup out of charge estimation because the two rates differ.
        if prompt is None and completion is None and type(total) is int and total >= 0:
            return total, 0, True, False
    return 0, 0, False, False


def record_llm_call(
    response: Any,
    *,
    model: str,
    latency_ms: float,
    step: str | None = None,
    tool: str | None = None,
    call_id: uuid.UUID | None = None,
) -> CallRecord | None:
    """Record an LLM call against the currently active CostTracker, if any.

    No-op when no tracker is bound. Returns the ``CallRecord`` so callers can
    persist ``cost_usd`` into the audit log alongside the existing
    ``tokens_used`` field.
    """
    _last_call_record.set(None)
    tracker = current_cost_tracker()
    if tracker is None:
        return None
    prompt_tokens, completion_tokens, reported, priced = _extract_token_usage(response)
    record = tracker.record(
        call_id=call_id,
        model=model,
        prompt_tokens=prompt_tokens if priced else 0,
        completion_tokens=completion_tokens,
        unsplit_tokens=prompt_tokens if reported and not priced else 0,
        latency_ms=latency_ms,
        tool=tool,
        step=step,
        usage_reported=reported,
        priced_usage=priced,
    )
    _last_call_record.set(record)
    return record
