"""
Tool wrappers used by every investigator agent.
Each tool is a plain async callable that can be registered with LangChain/LangGraph
tool-calling or invoked directly.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

import httpx
import structlog

logger = structlog.get_logger()

_ENRICHMENT_URL = os.getenv("ENRICHMENT_SERVICE_URL", "http://enrichment:8080")
_API_URL = os.getenv("API_SERVICE_URL", "http://api:8000")
_THREATINTEL_URL = os.getenv("AISOC_THREATINTEL_URL", "http://threatintel:8005").rstrip("/")
_TIMEOUT = 10.0


# ---------------------------------------------------------------------------
# Enrichment tool
# ---------------------------------------------------------------------------


async def enrich_ioc(ioc_value: str, ioc_type: str) -> dict[str, Any]:
    """
    Enrich a single IOC via the enrichment micro-service and match it
    against ingested Threat Intel feeds (Soorin TIP / OTX / MISP / …).

    Feed hits are merged into the result so Case Recon can treat known
    IOCs as higher-confidence malicious observables.
    """
    result: dict[str, Any] = {"ioc": ioc_value, "ioc_type": ioc_type}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.post(
                f"{_ENRICHMENT_URL}/enrich",
                json={"value": ioc_value, "type": ioc_type},
            )
            resp.raise_for_status()
            body = resp.json()
            if isinstance(body, dict):
                result.update(body)
    except Exception as exc:  # noqa: BLE001
        logger.warning("enrich_ioc failed", error_type=type(exc).__name__)
        result["enrichment_error"] = str(exc)

    ti = await match_threatintel_iocs([ioc_value])
    if ti.get("matched"):
        hit = next((i for i in ti.get("iocs", []) if i.get("value") == ioc_value), None)
        hit_tags = list((hit or {}).get("tags") or []) if hit else []
        sources = list({*(result.get("sources") or []), "soorin-tip", *hit_tags})
        result["ti_match"] = True
        result["ti_sources"] = sorted({s for s in sources if s})
        result["threat_classification"] = result.get("threat_classification") or "malicious"
        if hit:
            result["ti_ioc"] = hit
            if hit.get("confidence") is not None:
                result["confidence"] = max(int(result.get("confidence") or 0), int(hit["confidence"]))
            if hit.get("description") and not result.get("description"):
                result["description"] = hit["description"]
    else:
        result["ti_match"] = False

    return result


async def match_threatintel_iocs(
    values: list[str],
    *,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Bulk-match IOC values against ingested Threat Intel.

    Prefers the API Postgres match path (demo stack), then falls back to the
    dedicated threatintel OpenSearch service when present.
    """
    cleaned = [str(v).strip() for v in values if v and str(v).strip()]
    if not cleaned:
        return {"matched": [], "total": 0, "iocs": []}

    payload: dict[str, Any] = {"values": cleaned}
    if tenant_id:
        payload["tenant_id"] = tenant_id
    headers: dict[str, str] = {}
    internal = os.getenv("REALTIME_INTERNAL_TOKEN") or os.getenv("INTERNAL_TOKEN") or ""
    if internal:
        headers["x-internal-token"] = internal

    # 1) API (works on docker-compose.demo.yml)
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.post(
                f"{_API_URL}/api/v1/threat-intel/iocs/match",
                json=payload,
                headers=headers,
            )
            if resp.status_code < 400:
                body = resp.json()
                if isinstance(body, dict):
                    return body
    except Exception as exc:  # noqa: BLE001
        logger.debug("api_ti_match_unavailable", error_type=type(exc).__name__)

    # 2) Dedicated threatintel service (full stack)
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.post(
                f"{_THREATINTEL_URL}/api/v1/iocs/match",
                json={"values": cleaned},
            )
            resp.raise_for_status()
            body = resp.json()
            return body if isinstance(body, dict) else {"matched": [], "total": 0, "iocs": []}
    except Exception as exc:  # noqa: BLE001
        logger.warning("threatintel_match failed", error_type=type(exc).__name__, count=len(cleaned))
        return {"matched": [], "total": 0, "iocs": [], "error": str(exc)}


# ---------------------------------------------------------------------------
# Case / alert lookup
# ---------------------------------------------------------------------------


async def fetch_case(case_id: str, api_token: str = "") -> dict[str, Any]:
    """Fetch full case details from the AiSOC API."""
    headers = {"Authorization": f"Bearer {api_token}"} if api_token else {}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.get(f"{_API_URL}/api/v1/cases/{case_id}", headers=headers)
            resp.raise_for_status()
            return resp.json()
    except Exception as exc:  # noqa: BLE001
        logger.warning("fetch_case failed", case_id=case_id, error_type=type(exc).__name__)
        return {"error": str(exc)}


async def fetch_related_alerts(
    case_id: str,
    limit: int = 20,
    api_token: str = "",
) -> list[dict[str, Any]]:
    """Fetch alerts related to a case."""
    headers = {"Authorization": f"Bearer {api_token}"} if api_token else {}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.get(
                f"{_API_URL}/api/v1/cases/{case_id}/alerts",
                params={"limit": limit},
                headers=headers,
            )
            resp.raise_for_status()
            return resp.json().get("alerts", [])
    except Exception as exc:  # noqa: BLE001
        logger.warning("fetch_related_alerts failed", case_id=case_id, error_type=type(exc).__name__)
        return []


# ---------------------------------------------------------------------------
# MITRE ATT&CK lookup (local data, no network)
# ---------------------------------------------------------------------------

_MITRE_KEYWORDS: dict[str, str] = {
    "phishing": "T1566",
    "lateral movement": "T1021",
    "credential dumping": "T1003",
    "c2": "T1071",
    "exfiltration": "T1041",
    "ransomware": "T1486",
    # Windows UAC bypass is T1548.002 — not T1548.001 (setuid/setgid) and not
    # generic T1068 unless an actual exploit is evidenced.
    "uac bypass": "T1548.002",
    "bypass user account control": "T1548.002",
    "fodhelper": "T1548.002",
    "computerdefaults": "T1548.002",
    "sdclt": "T1548.002",
    "delegateexecute": "T1548.002",
    "privilege escalation": "T1548.002",
    "persistence": "T1547",
    "reconnaissance": "T1592",
    "discovery": "T1083",
    "execution": "T1059",
    "defence evasion": "T1027",
    "collection": "T1119",
    "impact": "T1485",
}


def map_to_mitre(text: str) -> list[str]:
    """Heuristic keyword-to-technique mapper (extend with ATT&CK dataset)."""
    from app.investigator.claim_validation import normalize_mitre_techniques

    hits: list[str] = []
    lower = text.lower()
    for keyword, technique_id in _MITRE_KEYWORDS.items():
        if keyword in lower and technique_id not in hits:
            hits.append(technique_id)
    uac = any(
        k in lower
        for k in (
            "uac",
            "fodhelper",
            "delegateexecute",
            "ms-settings",
            "user account control",
        )
    )
    return normalize_mitre_techniques(hits, uac_context=uac)


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------


def sha256_of(obj: Any) -> str:
    serialised = json.dumps(obj, sort_keys=True, default=str)
    return hashlib.sha256(serialised.encode()).hexdigest()


def extract_iocs(text: str) -> list[dict[str, str]]:
    """
    Naive regex-free IOC extractor (replace with proper library such as
    iocextract in production). Returns list of {type, value} dicts.
    """
    import re

    iocs: list[dict[str, str]] = []

    ip_pattern = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
    domain_pattern = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")
    sha256_pattern = re.compile(r"\b[0-9a-fA-F]{64}\b")
    url_pattern = re.compile(r"https?://[^\s\"'<>]+")

    for m in sha256_pattern.finditer(text):
        iocs.append({"type": "hash", "value": m.group()})
    for m in url_pattern.finditer(text):
        iocs.append({"type": "url", "value": m.group()})
    for m in ip_pattern.finditer(text):
        iocs.append({"type": "ip", "value": m.group()})
    for m in domain_pattern.finditer(text):
        val = m.group()
        if "." in val and not any(d["value"] == val for d in iocs):
            iocs.append({"type": "domain", "value": val})

    return iocs
