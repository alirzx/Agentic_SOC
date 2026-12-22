from __future__ import annotations

import re
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


_MITRE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


def normalize_mitre_id(value: str) -> str:
    """Normalize a MITRE technique ID without rewriting non-ID display text."""
    stripped = str(value or "").strip()
    if _MITRE_ID_RE.fullmatch(stripped):
        return stripped.upper()
    return stripped


def parent_technique_id(technique_id: str) -> str | None:
    """Return a subtechnique's parent ID, or None for a parent technique."""
    normalized = normalize_mitre_id(technique_id)
    if _MITRE_ID_RE.fullmatch(normalized) and "." in normalized:
        return normalized.split(".", 1)[0]
    return None


async def active_mitre_catalog_version(db: AsyncSession) -> str:
    row = (await db.execute(text("""
        SELECT catalog_version
        FROM mitre_catalog_versions
        WHERE is_active = TRUE
        ORDER BY created_at DESC
        LIMIT 1
    """))).mappings().first()
    if not row:
        raise LookupError("No active MITRE catalog version")
    return str(row["catalog_version"])


async def list_mitre_tactics(
    db: AsyncSession,
    *,
    domain: str | None = None,
) -> list[dict[str, Any]]:
    catalog_version = await active_mitre_catalog_version(db)
    params: dict[str, Any] = {"catalog_version": catalog_version}
    where = "catalog_version = :catalog_version"
    if domain:
        params["domain"] = domain.strip().lower()
        where += " AND domain = :domain"

    result = await db.execute(text(f"""
        SELECT domain, external_id, stix_id, name, shortname, description,
               url, deprecated, revoked
        FROM mitre_tactics
        WHERE {where}
        ORDER BY domain, external_id
    """), params)

    return [dict(row) for row in result.mappings().all()]


async def list_mitre_techniques(
    db: AsyncSession,
    *,
    domain: str | None = None,
    search: str | None = None,
    limit: int = 1000,
) -> list[dict[str, Any]]:
    catalog_version = await active_mitre_catalog_version(db)
    params: dict[str, Any] = {
        "catalog_version": catalog_version,
        "limit": max(1, min(limit, 5000)),
    }
    wheres = ["t.catalog_version = :catalog_version"]

    if domain:
        params["domain"] = domain.strip().lower()
        wheres.append("t.domain = :domain")

    if search:
        params["search"] = f"%{normalize_mitre_id(search).lower()}%"
        wheres.append("(lower(t.external_id) LIKE :search OR lower(t.name) LIKE :search)")

    result = await db.execute(text(f"""
        SELECT t.domain, t.external_id, t.stix_id, t.name, t.description,
               t.is_subtechnique, t.parent_external_id, t.url, t.platforms,
               t.data_sources, t.mitre_version, t.deprecated, t.revoked,
               COALESCE(json_agg(DISTINCT jsonb_build_object(
                   'id', ta.external_id,
                   'name', ta.name,
                   'shortname', ta.shortname
               )) FILTER (WHERE ta.external_id IS NOT NULL), '[]'::json) AS tactics
        FROM mitre_techniques t
        LEFT JOIN mitre_technique_tactics mt
          ON mt.catalog_version = t.catalog_version
         AND mt.domain = t.domain
         AND mt.technique_id = t.external_id
        LEFT JOIN mitre_tactics ta
          ON ta.catalog_version = mt.catalog_version
         AND ta.domain = mt.domain
         AND ta.external_id = mt.tactic_id
        WHERE {' AND '.join(wheres)}
        GROUP BY t.id
        ORDER BY t.domain, t.external_id
        LIMIT :limit
    """), params)

    rows: list[dict[str, Any]] = []
    for row in result.mappings().all():
        item = dict(row)
        tactics = item.get("tactics")
        if isinstance(tactics, str):
            import json as json_module

            try:
                item["tactics"] = json_module.loads(tactics)
            except json_module.JSONDecodeError:
                item["tactics"] = []
        if tactics is None:
            item["tactics"] = []
        rows.append(item)
    return rows


async def resolve_mitre_technique(
    db: AsyncSession,
    technique_id: str,
    *,
    domain: str | None = None,
) -> dict[str, Any] | None:
    normalized = normalize_mitre_id(technique_id)
    if not _MITRE_ID_RE.fullmatch(normalized):
        return None

    catalog_version = await active_mitre_catalog_version(db)
    params: dict[str, Any] = {
        "catalog_version": catalog_version,
        "external_id": normalized,
    }
    wheres = [
        "t.catalog_version = :catalog_version",
        "upper(t.external_id) = upper(:external_id)",
    ]
    if domain:
        params["domain"] = domain.strip().lower()
        wheres.append("t.domain = :domain")

    row = (await db.execute(text(f"""
        SELECT t.domain, t.external_id, t.stix_id, t.name, t.description,
               t.is_subtechnique, t.parent_external_id, t.url, t.platforms,
               t.data_sources, t.mitre_version, t.deprecated, t.revoked,
               COALESCE(json_agg(DISTINCT jsonb_build_object(
                   'id', ta.external_id,
                   'name', ta.name,
                   'shortname', ta.shortname
               )) FILTER (WHERE ta.external_id IS NOT NULL), '[]'::json) AS tactics
        FROM mitre_techniques t
        LEFT JOIN mitre_technique_tactics mt
          ON mt.catalog_version = t.catalog_version
         AND mt.domain = t.domain
         AND mt.technique_id = t.external_id
        LEFT JOIN mitre_tactics ta
          ON ta.catalog_version = mt.catalog_version
         AND ta.domain = mt.domain
         AND ta.external_id = mt.tactic_id
        WHERE {' AND '.join(wheres)}
        GROUP BY t.id
        ORDER BY CASE t.domain
            WHEN 'enterprise-attack' THEN 1
            WHEN 'mobile-attack' THEN 2
            WHEN 'ics-attack' THEN 3
            ELSE 4
        END
        LIMIT 1
    """), params)).mappings().first()

    if not row:
        parent_id = parent_technique_id(normalized)
        if parent_id:
            return await resolve_mitre_technique(db, parent_id, domain=domain)
        return None

    item = dict(row)
    tactics = item.get("tactics")
    if isinstance(tactics, str):
        import json as json_module

        try:
            item["tactics"] = json_module.loads(tactics)
        except json_module.JSONDecodeError:
            item["tactics"] = []
    if tactics is None:
        item["tactics"] = []
    return item
