"""LLM factory — turn a task role into a ready chat model / model alias (#478).

Every live LLM call in ``services/agents`` asks for a **logical task alias**
(``aisoc-triage``, ``aisoc-recon``, …) rather than a concrete model. The LiteLLM
gateway (``infra/litellm/config.yaml``) owns the alias → real-model mapping and
any model-level fallback, so operators re-point models without touching code.
This module is the single place that resolves a role to ``(alias, base_url)`` and
hands back a configured chat model.

Since #478 there is **no hardcoded default model**. The alias comes from
:func:`app.llm.model_pins.get_pin`, which is env-overridable per role
(``AISOC_MODEL_PIN_<ROLE>``) so a deployment that calls a provider directly
instead of through the gateway can pin a concrete model. When no live LLM is
reachable, callers fall back to their deterministic path exactly as before — the
factory never forces a live call.

Routing to the gateway is deliberate: set ``OPENAI_BASE_URL`` (or ``LLM_BASE_URL``)
to the gateway and send ``OPENAI_API_KEY=$LITELLM_MASTER_KEY``. Left unset, the
client talks to its provider default — where an alias only resolves if the
operator has pinned a concrete model via ``AISOC_MODEL_PIN_<ROLE>``.
"""

from __future__ import annotations

import contextlib
import contextvars
import os
from collections.abc import Iterator
from typing import Any

import httpx
from langchain_openai import ChatOpenAI

from app.core.investigation_settings import chat_transport_settings
from app.llm.contract import DEFAULT_OPENAI_CHAT_COMPLETIONS_URL
from app.llm.gateway_config import load_api_key, normalize_openai_base_url
from app.llm.model_pins import get_pin

# Wave 1 — per-tenant BYOK override. The auto-triage / investigation paths
# resolve a tenant's own (base_url, model, api_key) via
# app.security.llm_resolver and bind it here so make_chat_model actually routes
# the agent LLM calls to the tenant's key/model — previously BYOK reached only
# the explain path. A contextvar keeps it request-scoped without threading the
# config through every agent signature.
_llm_override: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar("aisoc_llm_override", default=None)


@contextlib.contextmanager
def llm_override(*, api_key: str | None = None, base_url: str | None = None, model: str | None = None) -> Iterator[None]:
    """Bind a per-tenant BYOK override for the duration of the block."""
    override = {k: v for k, v in (("api_key", api_key), ("base_url", base_url), ("model", model)) if v}
    token = _llm_override.set(override or None)
    try:
        yield
    finally:
        _llm_override.reset(token)


def resolve_model_alias(role: str) -> str:
    """Return the logical model alias AiSOC sends for a task ``role``.

    ``aisoc-<role>`` by default; ``AISOC_MODEL_PIN_<ROLE>`` overrides it with a
    concrete provider model for deployments that bypass the gateway.
    """
    return get_pin(role).primary_model


def resolve_base_url() -> str | None:
    """OpenAI-compatible base URL for live calls, or ``None`` for the client default.

    Honours an explicit ``OPENAI_BASE_URL`` / ``LLM_BASE_URL`` — what an operator
    sets to point AiSOC at the LiteLLM gateway. ``None`` means "use the client's
    provider default" (the direct-to-provider path). We intentionally do **not**
    auto-adopt the compose-provided ``LLM_GATEWAY_URL`` here: routing through the
    gateway is an explicit choice so the bearer token (the gateway master key vs.
    a provider key) is never ambiguous.
    """
    return normalize_openai_base_url(
        os.getenv("OPENAI_BASE_URL", "").strip() or os.getenv("LLM_BASE_URL", "").strip() or ""
    ) or None


def chat_completions_url() -> str:
    """Full chat-completions URL for the raw-HTTP path (:func:`safe_chat_completions_request`)."""
    base = resolve_base_url()
    if base:
        return base.rstrip("/") + "/chat/completions"
    return DEFAULT_OPENAI_CHAT_COMPLETIONS_URL


def make_chat_model(
    role: str,
    *,
    temperature: float = 0.0,
    max_tokens: int | None = None,
    workload: str | None = None,
    **kwargs: Any,
) -> ChatOpenAI:
    """Build a :class:`ChatOpenAI` for a task ``role`` (alias + gateway base URL).

    The returned model is **not** contract-guarded — every caller still routes the
    invocation through :func:`app.llm.safe_ainvoke`, which enforces the input
    contract. Extra ``kwargs`` pass straight through to ``ChatOpenAI``.
    """
    override = _llm_override.get()
    transport = chat_transport_settings()
    from app.runtime.engine.dispatch import current

    if (run := current.get()) is not None:
        from app.runtime.engine.binding import bind

        return bind(run, workload, role, (override or {}).get("model") or resolve_model_alias(role),
                    temperature, max_tokens, transport.read_timeout_seconds, kwargs)
    params: dict[str, Any] = {
        "model": (override or {}).get("model") or resolve_model_alias(role),
        "temperature": temperature,
        "max_retries": transport.max_retries,
        "timeout": httpx.Timeout(connect=transport.connect_timeout_seconds, read=transport.read_timeout_seconds,
                                 write=transport.write_timeout_seconds, pool=transport.pool_timeout_seconds),
    }
    if max_tokens is not None:
        params["max_tokens"] = max_tokens
    base_url = (override or {}).get("base_url") or resolve_base_url()
    if base_url:
        params["base_url"] = base_url
    api_key = (override or {}).get("api_key") or load_api_key()
    if api_key:
        params["api_key"] = api_key
    params.update(kwargs)
    from app.core.cost_telemetry import current_cost_tracker
    if workload and getattr(current_cost_tracker(), "budget", None):
        from app.runtime.engine.v2 import PROFILES
        params["max_retries"] = 0
        params.setdefault("max_tokens", PROFILES[workload].output)
    if workload and os.getenv("AISOC_RUNTIME_OPERATIONAL", "").strip().lower() in {"true", "1", "on", "yes", "y", "t"}:
        from app.privacy.context import current_privacy_gateway
        from app.runtime.engine.operational import selected

        gateway = current_privacy_gateway()
        route = selected(workload, getattr(gateway, "tenant_id", None), getattr(gateway, "is_remote", False))
        if route:
            from app.runtime.engine.v2 import PROFILES

            policy = PROFILES[workload]
            if role != policy.role or kwargs.keys() - {"max_retries", "timeout"} or kwargs.get("max_retries", 0):
                raise ValueError("unsupported operational binding")
            params["max_retries"] = 0
            if max_tokens is None:
                params["max_tokens"] = min(policy.output, route.output_tokens)
            elif max_tokens > min(policy.output, route.output_tokens):
                raise ValueError("operational output limit exceeded")
            model = ChatOpenAI(**params)
            object.__setattr__(model, "_soc_workspace", gateway.tenant_id)
            object.__setattr__(model, "_soc_profile", workload)
            return model
    model = ChatOpenAI(**params)
    if workload:
        object.__setattr__(model, "_soc_profile", workload)
    return model


def preflight_llm(roles: tuple[str, ...] = ("triage", "recon", "investigation", "report", "summary", "copilot", "nl")) -> list[str]:
    """Return startup warnings about unroutable LLM aliases.

    Catches the LiteLLM 400 gotcha: when no gateway base URL is configured, an
    ``aisoc-<role>`` alias is sent straight to the provider default (e.g.
    api.openai.com), which 400s with "model does not exist" — and the agents
    then silently degrade to heuristics with no operator signal. This surfaces
    the misconfiguration explicitly at boot. Empty list => config looks routable.
    """
    warnings: list[str] = []
    if resolve_base_url():
        return warnings  # a gateway/base URL is set — aliases resolve there.
    unrouted = sorted({resolve_model_alias(r) for r in roles if resolve_model_alias(r).startswith("aisoc-")})
    if unrouted:
        warnings.append(
            "No OPENAI_BASE_URL/LLM_BASE_URL is set, so LiteLLM aliases "
            f"({', '.join(unrouted)}) will be sent to the provider default and 400. "
            "Point OPENAI_BASE_URL at the LiteLLM gateway, or pin concrete models "
            "via AISOC_MODEL_PIN_<ROLE>. Agents will otherwise run deterministic-only."
        )
    return warnings
