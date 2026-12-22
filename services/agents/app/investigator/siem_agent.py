"""SiemInvestigateAgent — LLM proposes SPL, tool executes, ledger records tool_call.

Runs between recon and forensic in the Case Investigate graph so every
Splunk search appears in the Case Ledger AUDIT tab.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Any

import structlog
from langchain_core.messages import HumanMessage, SystemMessage

from app.core.cost_telemetry import last_llm_call_record
from app.integrations.splunk.spl_policy import ensure_search_prefix, validate_spl_query
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model, resolve_model_alias
from app.prompt_serialization import summarize_structure_for_llm

from .prompt_sanitizer import sanitize_text
from .structured import assessment
from .state import InvestigatorState, StepKind
from .tools import sha256_of

logger = structlog.get_logger()

_MAX_SPL = int(os.getenv("AISOC_SIEM_MAX_SPL_PER_RUN", "3"))
_MAX_EVENTS = int(os.getenv("AISOC_SIEM_MAX_EVENTS", "50"))
_DEFAULT_EARLIEST = os.getenv("AISOC_SIEM_DEFAULT_EARLIEST", "-24h").strip() or "-24h"
_MAX_WINDOW_MINUTES = int(os.getenv("SPLUNK_MAX_QUERY_WINDOW_MINUTES", "1440"))

_SYSTEM_PROMPT = """You are the SiemInvestigateAgent of an AI Security Operations Centre.
Given an alert/case and a SIEM structure catalogue, propose up to {max_spl} targeted
read-only Splunk SPL searches that a SOC analyst would run to investigate.

Rules:
1. Use ONLY indexes, sourcetypes, fields, and datamodels from the catalogue when present.
2. Prefer narrow queries (specific index + host/user/ip). Avoid index=* unless necessary.
3. Do NOT use inputlookup, rest, map, delete, outputlookup, or any write command.
4. `| from datamodel:Name`, `tstats`, and `fieldsummary` are allowed when grounded in the catalogue.
5. earliest must be a relative token like -24h / -6h / -60m within policy limits.
6. Each search needs a short analyst reason.

Respond ONLY with JSON:
{{
  "searches": [
    {{"query": "index=wineventlog host=\\"dc01\\" EventCode=4624", "earliest": "-24h", "reason": "..."}}
  ],
  "summary": "One sentence plan"
}}
"""


def _iter_entity_values(value: Any) -> list[Any]:
    """Flatten Splunk multi-value fields (lists) and {value:…} wrappers.

    Notable ``alert_fields.dest_ip`` is often a JSON array. Hydration used to
    append that array wholesale into ``affected_ips``, and a naive
    ``(value or {}).get("value")`` then raised ``AttributeError`` on list —
    aborting the whole SIEM stage. Always walk scalars / dicts / lists here.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out: list[Any] = []
        for item in value:
            out.extend(_iter_entity_values(item))
        return out
    if isinstance(value, dict):
        if "value" in value:
            return _iter_entity_values(value.get("value"))
        return []
    return [value]


def _extract_entities(state: InvestigatorState) -> dict[str, list[str]]:
    raw = state.raw_alert if isinstance(state.raw_alert, dict) else {}
    entities: dict[str, list[str]] = {"host": [], "user": [], "ip": []}

    def _add(kind: str, value: Any) -> None:
        for item in _iter_entity_values(value):
            text = str(item or "").strip().strip('"').strip("'")
            if not text or text.lower() in {"none", "null", "-", "unknown", "n/a"}:
                continue
            # Strip common host\user DOMAIN\user noise for the user bucket.
            if kind == "user" and "\\" in text:
                text = text.rsplit("\\", 1)[-1]
            bucket = entities.setdefault(kind, [])
            if text not in bucket:
                bucket.append(text)

    def _harvest_mapping(mapping: dict[str, Any] | None) -> None:
        if not isinstance(mapping, dict):
            return
        for key, kind in (
            ("hostname", "host"),
            ("host", "host"),
            ("dest", "host"),
            ("dest_host", "host"),
            ("ComputerName", "host"),
            ("computer_name", "host"),
            ("dvc", "host"),
            ("username", "user"),
            ("user", "user"),
            ("src_user", "user"),
            ("User", "user"),
            ("src_ip", "ip"),
            ("dst_ip", "ip"),
            ("dest_ip", "ip"),
            ("src", "ip"),
            ("SourceIp", "ip"),
            ("DestinationIp", "ip"),
        ):
            if key in mapping:
                # ``src``/``dest`` may be host OR IP — classify lightly.
                val = mapping.get(key)
                if kind == "ip" and key in {"src", "dest"}:
                    for item in _iter_entity_values(val):
                        text = str(item or "")
                        if any(ch.isalpha() for ch in text):
                            _add("host", item)
                        else:
                            _add("ip", item)
                    continue
                _add(kind, val)

    _harvest_mapping(raw)
    # Splunk notables keep curated columns under llm_payload.alert_fields.
    llm_payload = raw.get("llm_payload") if isinstance(raw.get("llm_payload"), dict) else {}
    _harvest_mapping(llm_payload)
    alert_fields = llm_payload.get("alert_fields") if isinstance(llm_payload, dict) else None
    if not isinstance(alert_fields, dict):
        alert_fields = raw.get("alert_fields") if isinstance(raw.get("alert_fields"), dict) else {}
    _harvest_mapping(alert_fields if isinstance(alert_fields, dict) else None)

    for host in _iter_entity_values(raw.get("affected_hosts")):
        _add("host", host)
    for ip in _iter_entity_values(raw.get("affected_ips")):
        _add("ip", ip)
    for user in _iter_entity_values(raw.get("affected_users")):
        _add("user", user)

    # Case correlation tags: entity_matches: [{kind, value}, ...]
    tags = raw.get("tags") if isinstance(raw.get("tags"), dict) else {}
    for match in tags.get("entity_matches") or []:
        if not isinstance(match, dict):
            continue
        kind = str(match.get("kind") or "").lower()
        if kind in {"host", "hostname"}:
            _add("host", match.get("value"))
        elif kind in {"user", "username"}:
            _add("user", match.get("value"))
        elif kind in {"ip", "ipv4", "ipv6"}:
            _add("ip", match.get("value"))

    # Free-text cues from the case/alert summary ("Primary entity: host:cao01vw148").
    summary = f"{state.alert_summary or ''}\n{raw.get('title') or ''}\n{raw.get('description') or ''}"
    for kind, pattern in (
        ("host", r"(?i)\bhost\s*[:=]\s*([A-Za-z0-9._\-]+)"),
        ("user", r"(?i)\buser\s*[:=]\s*([A-Za-z0-9._\-\\]+)"),
        ("ip", r"(?i)\b(?:src_?ip|dst_?ip|ip)\s*[:=]\s*(\d{1,3}(?:\.\d{1,3}){3})"),
    ):
        for hit in re.findall(pattern, summary):
            _add(kind, hit)

    for ioc in state.recon.iocs or []:
        if not isinstance(ioc, dict):
            continue
        t = str(ioc.get("type") or "").lower()
        if t in {"ip", "ipv4", "ipv6"}:
            _add("ip", ioc.get("value"))
        elif t in {"host", "hostname"}:
            _add("host", ioc.get("value"))
        elif t in {"user", "username"}:
            _add("user", ioc.get("value"))
    return entities


async def _propose_searches(state: InvestigatorState, catalogue: str) -> dict[str, Any]:
    model = resolve_model_alias("investigation")
    llm = make_chat_model("investigation", workload="siem", temperature=0, max_tokens=900)
    entities = _extract_entities(state)
    safe_summary = sanitize_text(state.alert_summary, max_len=1500)
    raw_blob = summarize_structure_for_llm(state.raw_alert, label="alert", max_lines=30, max_depth=3)
    recon_summary = sanitize_text(state.recon.summary or "", max_len=800)
    prompt = (
        f"{catalogue}\n\n"
        f"Case id: {state.case_id}\n"
        f"Entities: {json.dumps(entities)}\n"
        f"Alert summary:\n{safe_summary}\n\n"
        f"Alert structure:\n{raw_blob}\n\n"
        f"Recon summary:\n{recon_summary}\n"
    )
    system = _SYSTEM_PROMPT.format(max_spl=_MAX_SPL)
    messages = [SystemMessage(content=system), HumanMessage(content=prompt)]
    prompt_hash = state.log_llm_prompt(
        agent="SiemInvestigateAgent",
        prompt=[{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        model=model,
        purpose="siem: propose grounded SPL searches",
    )
    t0 = time.monotonic()
    try:
        response = await safe_ainvoke(llm, messages)
        content = response.content if hasattr(response, "content") else str(response)
        latency_ms = int((time.monotonic() - t0) * 1000)
        # ``last_llm_call_record()`` returns a ``CallRecord`` dataclass, not a
        # dict — ``.get(...)`` here caused AttributeError on every successful
        # LLM proposal and discarded the SPL JSON.
        record = last_llm_call_record()
        if record is not None:
            tokens = int(record.prompt_tokens or 0) + int(record.completion_tokens or 0) + int(
                getattr(record, "unsplit_tokens", 0) or 0
            )
            cost_usd = float(record.cost_usd or 0.0)
            model_name = str(record.model or model)
        else:
            tokens = 0
            cost_usd = 0.0
            model_name = model
        state.log_llm_response(
            agent="SiemInvestigateAgent",
            response=content if isinstance(content, str) else str(content),
            prompt_hash=prompt_hash,
            model=model_name,
            tokens_used=tokens,
            latency_ms=latency_ms,
            cost_usd=cost_usd,
        )
        result = assessment(response, content, ("searches",))
        if not result.get("searches") or any(
            not isinstance(item, dict) or not isinstance(item.get("query"), str) or not item["query"].strip()
            for item in result["searches"]
        ):
            raise ValueError("missing searches")
        return result
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "siem_agent.llm_failed",
            error=type(exc).__name__,
        )
        state.log(
            StepKind.ERROR,
            "SiemInvestigateAgent",
            f"SPL proposal LLM failed: {type(exc).__name__}",
        )
    return {"searches": [], "summary": "No SPL proposed (LLM unavailable or empty)."}


def _fallback_searches(state: InvestigatorState, inventory: dict[str, Any] | None) -> list[dict[str, str]]:
    """Deterministic pivots when the LLM returns nothing."""
    entities = _extract_entities(state)
    indexes = [r.get("name") for r in (inventory or {}).get("indexes") or [] if r.get("name")]
    index = indexes[0] if indexes else "*"
    filters: list[str] = []
    if entities.get("host"):
        host = entities["host"][0]
        filters.append(f'(host="{host}" OR dest="{host}" OR dest_host="{host}")')
    if entities.get("user"):
        user = entities["user"][0]
        filters.append(f'(user="{user}" OR src_user="{user}" OR User="{user}")')
    if entities.get("ip"):
        ip = entities["ip"][0]
        filters.append(f'(src_ip="{ip}" OR dest_ip="{ip}" OR src="{ip}" OR dest="{ip}")')
    if not filters:
        return []
    where = " OR ".join(filters[:3])
    return [
        {
            "query": f"index={index} ({where})",
            "earliest": _DEFAULT_EARLIEST,
            "reason": "Deterministic entity pivot (LLM proposed no searches)",
        }
    ]


async def _resolve_connector_client(state: InvestigatorState):
    """Build a token Splunk client from the alert's vaulted connector, if any."""
    from app.integrations.splunk.inventory import (
        _TokenSplunkClient,
        _as_dict,
        list_enabled_splunk_connectors,
    )
    from app.investigator import ledger as ledger_module
    from app.security.credential_vault import get_vault

    raw = state.raw_alert if isinstance(state.raw_alert, dict) else {}
    connector_id = raw.get("connector_id")
    if connector_id:
        pool = await ledger_module.get_pool()
        if pool is None:
            return None
        try:
            import uuid as _uuid

            cid = _uuid.UUID(str(connector_id))
            tid = _uuid.UUID(str(state.tenant_id)) if _looks_uuid(state.tenant_id) else None
        except (ValueError, TypeError):
            return None
        async with pool.acquire() as conn:
            if tid is not None:
                row = await conn.fetchrow(
                    """
                    SELECT auth_config, connector_config
                      FROM connectors
                     WHERE id = $1 AND tenant_id = $2 AND connector_type = 'splunk'
                    """,
                    cid,
                    tid,
                )
            else:
                row = await conn.fetchrow(
                    """
                    SELECT auth_config, connector_config
                      FROM connectors
                     WHERE id = $1 AND connector_type = 'splunk'
                    """,
                    cid,
                )
        if row is None:
            return None
        auth = _as_dict(row["auth_config"])
        cfg = _as_dict(row["connector_config"])
        vault = get_vault()
        if vault is not None:
            auth = vault.decrypt_dict(auth)
        merged = {**cfg, **auth}
        base_url = str(merged.get("base_url") or "").strip()
        token = str(merged.get("token") or "").strip()
        if not base_url or not token:
            return None
        return _TokenSplunkClient(
            base_url=base_url,
            token=token,
            ssl_verify=bool(merged.get("ssl_verify", True)),
        )

    # No connector on the alert — try any enabled Splunk connector for the tenant.
    for connector in await list_enabled_splunk_connectors():
        if _looks_uuid(state.tenant_id) and str(connector["tenant_id"]) != str(state.tenant_id):
            continue
        return _TokenSplunkClient(
            base_url=connector["base_url"],
            token=connector["token"],
            ssl_verify=bool(connector.get("ssl_verify", True)),
        )
    return None


def _looks_uuid(value: Any) -> bool:
    try:
        import uuid as _uuid

        _uuid.UUID(str(value))
        return True
    except (ValueError, TypeError):
        return False


async def _execute_via_connector(
    state: InvestigatorState,
    *,
    spl: str,
    earliest: str,
) -> dict[str, Any] | None:
    """Prefer vaulted Splunk connector credentials over env-based client."""
    client = await _resolve_connector_client(state)
    if client is None:
        return None
    rows = await client.search(spl, earliest=earliest, latest="now")
    # Bound result size for evidence digests.
    rows = rows[:_MAX_EVENTS]
    status = "SUCCESS_WITH_RESULTS" if rows else "SUCCESS_NO_RESULTS"
    sample_ids = [f"splunk:connector:{i}" for i in range(min(5, len(rows)))]
    digest = hashlib.sha256(
        json.dumps({"status": status, "count": len(rows), "q": spl[:200]}, sort_keys=True).encode()
    ).hexdigest()[:16]
    return {
        "status": status,
        "event_count": len(rows),
        "search_id": None,
        "truncated": len(rows) >= _MAX_EVENTS,
        "sample_ids": sample_ids,
        "digest": digest,
        "error": None,
        "query_hash": hashlib.sha256(spl.encode()).hexdigest()[:16],
        "via": "connector",
    }


async def _execute_search(
    state: InvestigatorState,
    *,
    query: str,
    earliest: str,
    reason: str,
) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        validate_spl_query(
            query,
            max_length=2000,
            max_window_minutes=_MAX_WINDOW_MINUTES,
            earliest=earliest,
            latest="now",
            max_events=_MAX_EVENTS,
            max_events_cap=max(_MAX_EVENTS, 100),
        )
    except Exception as exc:  # noqa: BLE001
        result_payload = {
            "status": "SPLUNK_QUERY_REJECTED",
            "error": str(exc),
            "event_count": 0,
            "sample_ids": [],
            "digest": None,
        }
        state.log_tool_call(
            agent="SiemInvestigateAgent",
            tool_name="splunk_search",
            args={"query": query, "earliest": earliest, "reason": reason},
            result=result_payload,
            latency_ms=int((time.monotonic() - t0) * 1000),
            success=False,
        )
        return result_payload

    spl = ensure_search_prefix(query)
    result_payload: dict[str, Any] | None = None
    try:
        result_payload = await _execute_via_connector(state, spl=spl, earliest=earliest)
    except Exception as exc:  # noqa: BLE001
        logger.warning("siem_agent.connector_search_failed", error=type(exc).__name__)

    if result_payload is None:
        # Lazy import avoids circular import through runtime → investigator.
        from app.integrations.splunk.tool import run_splunk_search
        from app.runtime.contracts import AgentContext

        ctx = AgentContext(
            incident_id=state.case_id,
            tenant_id=str(state.tenant_id),
            objective=reason,
            metadata={"splunk_tool_calls": 0, "splunk_query_hashes": []},
        )
        search_result = await run_splunk_search(
            spl,
            earliest=earliest,
            latest="now",
            max_events=_MAX_EVENTS,
            context=ctx,
            agent_name="SiemInvestigateAgent",
            agent_version="1.0",
        )
        sample_ids = [
            e.evidence_id for e in (search_result.events or [])[:5] if getattr(e, "evidence_id", None)
        ]
        digest_src = {
            "status": search_result.status,
            "count": search_result.event_count,
            "query_hash": search_result.query_hash,
            "samples": sample_ids,
        }
        digest = hashlib.sha256(json.dumps(digest_src, sort_keys=True).encode()).hexdigest()[:16]
        result_payload = {
            "status": search_result.status,
            "event_count": search_result.event_count,
            "search_id": search_result.search_id,
            "truncated": search_result.truncated,
            "sample_ids": sample_ids,
            "digest": digest,
            "error": search_result.error,
            "query_hash": search_result.query_hash,
            "via": "env",
        }

    ok = result_payload.get("status") in {
        "SUCCESS_WITH_RESULTS",
        "SUCCESS_NO_RESULTS",
        "SPLUNK_RESULT_TRUNCATED",
    }
    state.log_tool_call(
        agent="SiemInvestigateAgent",
        tool_name="splunk_search",
        args={"query": spl, "earliest": earliest, "reason": reason},
        result=result_payload,
        latency_ms=int((time.monotonic() - t0) * 1000),
        success=ok,
    )
    return result_payload


async def run_siem_investigate(state_dict: dict[str, Any]) -> dict[str, Any]:
    """LangGraph node: propose + execute SPL, log each call to the audit trail."""
    state = InvestigatorState.from_dict(state_dict)
    t0 = time.monotonic()
    logger.info("siem_agent.start", case_id=state.case_id)

    connector_id = None
    if isinstance(state.raw_alert, dict):
        connector_id = state.raw_alert.get("connector_id")

    inventory = None
    try:
        from app.integrations.splunk.inventory import load_inventory, summarize_inventory_for_prompt

        tid = state.tenant_id
        # tenant_id on InvestigatorState may be slug; load_inventory accepts UUID or str.
        inventory = await load_inventory(tenant_id=tid, connector_id=connector_id)
        catalogue = summarize_inventory_for_prompt(inventory)
    except Exception as exc:  # noqa: BLE001
        logger.debug("siem_agent.inventory_load_failed", error=type(exc).__name__)
        catalogue = "SIEM STRUCTURE CATALOGUE: (unavailable)"
    proposal = await _propose_searches(state, catalogue)
    searches = proposal.get("searches") if isinstance(proposal, dict) else None
    if not isinstance(searches, list):
        searches = []
    normalised: list[dict[str, str]] = []
    for item in searches[:_MAX_SPL]:
        if not isinstance(item, dict):
            continue
        query = str(item.get("query") or "").strip()
        if not query:
            continue
        earliest = str(item.get("earliest") or _DEFAULT_EARLIEST).strip() or _DEFAULT_EARLIEST
        reason = str(item.get("reason") or "investigation pivot").strip()[:300]
        normalised.append({"query": query, "earliest": earliest, "reason": reason})
    if not normalised:
        normalised = _fallback_searches(state, inventory)[:_MAX_SPL]

    results: list[dict[str, Any]] = []
    for item in normalised:
        results.append(
            await _execute_search(
                state,
                query=item["query"],
                earliest=item["earliest"],
                reason=item["reason"],
            )
        )

    if not results or any(r.get("status") not in {"SUCCESS_WITH_RESULTS", "SUCCESS_NO_RESULTS"} for r in results):
        state.log(StepKind.ERROR, "SiemInvestigateAgent", "incomplete_search_evidence")
    hits = sum(1 for r in results if int(r.get("event_count") or 0) > 0)
    summary = (
        proposal.get("summary")
        if isinstance(proposal, dict)
        else None
    ) or f"Executed {len(results)} Splunk search(es); {hits} returned events."
    state.messages.append(
        {
            "role": "siem_investigate",
            "summary": summary,
            "searches": normalised,
            "results": [
                {"status": r.get("status"), "event_count": r.get("event_count"), "digest": r.get("digest")}
                for r in results
            ],
        }
    )
    # Stash for forensic/report prompts via context_bundle.
    bundle = dict(state.context_bundle or {})
    bundle["siem_investigate"] = {
        "summary": summary,
        "catalogue_present": bool(inventory),
        "search_count": len(results),
        "hits": hits,
        "digests": [r.get("digest") for r in results if r.get("digest")],
    }
    state.context_bundle = bundle

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    siem_in = {"catalogue": catalogue[:500], "entities": _extract_entities(state)}
    state.log(
        StepKind.DECISION_REASON,
        "SiemInvestigateAgent",
        f"SIEM investigate: {len(results)} SPL, {hits} with hits — {sanitize_text(str(summary), max_len=160)}",
        duration_ms=elapsed_ms,
        input=siem_in,
        output=results,
        input_hash=sha256_of(siem_in),
        output_hash=sha256_of(results),
        tool="splunk_search_batch",
        search_count=len(results),
        hits=hits,
    )
    state.iteration += 1
    logger.info("siem_agent.done", case_id=state.case_id, searches=len(results), hits=hits, ms=elapsed_ms)
    return state.to_dict()
