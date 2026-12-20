"""Role assignment for correlation (doc §5.2).

A *role* answers "what job is this alert doing in the intrusion?" — credential
access, lateral movement, C2, exfiltration. Roles are used for exactly two
things, and deliberately nothing else:

1. **Titles / narrative** for a case (``credential-access + lateral-movement``).
2. **A merge veto.** Two alerts that belong to *different* C2 frameworks must
   never merge, even when they share entities and would otherwise score above
   θ. Mixing Sliver and Cobalt Strike beacons on one host into a single case is
   the classic false-positive this guard exists to prevent.

Role assignment is data-driven: a small built-in map covers the ~50 rules that
dominate real splash pages, and operators can override or extend it per tenant
through the ``correlation_rule_roles`` table (loaded by the engine and passed in
here as ``overrides``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

#: Catalog-backed MITRE roles. Each technique maps to every distinct role
#: produced by the tactics that contain it. Ambiguous techniques stay ambiguous;
#: rule/catalog metadata must disambiguate them rather than guessing a prefix.
MitreTechniqueRoleMap = Mapping[str, tuple[str, ...]]
MitreTacticRoleMap = Mapping[str, str]


def _normalized_mitre_id(value: str) -> str:
    value = str(value or "").strip().upper()
    if value.startswith("MITRE ATT&CK:"):
        value = value.split(":", 1)[1].strip()
    return value


def _normalized_mitre_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(value or "").strip().lower()).strip("-")


def resolve_mitre_role(
    *,
    techniques: list[str] | None,
    tactics: list[str] | None,
    technique_roles: MitreTechniqueRoleMap | None,
    tactic_roles: MitreTacticRoleMap | None,
) -> str | None:
    """Resolve one stable role from the MITRE catalog, refusing ambiguity."""
    candidates: set[str] = set()
    candidate_sets: list[set[str]] = []

    for technique in techniques or []:
        technique_id = _normalized_mitre_id(technique)
        if not technique_id:
            continue

        exact = (technique_roles or {}).get(technique_id)
        if exact:
            technique_candidates = {str(role) for role in exact if role}
            candidate_sets.append(technique_candidates)
            candidates.update(technique_candidates)
            continue

        if "." in technique_id:
            parent_id = technique_id.rsplit(".", 1)[0]
            parent_roles = (technique_roles or {}).get(parent_id)
            if parent_roles:
                technique_candidates = {str(role) for role in parent_roles if role}
                candidate_sets.append(technique_candidates)
                candidates.update(technique_candidates)

    common_candidates = (
        set.intersection(*candidate_sets) if candidate_sets else set()
    )
    tactic_candidates: set[str] = set()
    for tactic in tactics or []:
        normalized = _normalized_mitre_name(tactic)
        role = (tactic_roles or {}).get(normalized)
        if not role:
            role = (tactic_roles or {}).get(str(tactic).strip().upper())
        if role:
            tactic_candidates.add(role)

    if len(tactic_candidates) == 1:
        tactic_role = next(iter(tactic_candidates))
        if not candidates:
            return tactic_role
        if tactic_role in candidates:
            return tactic_role
        return None

    if len(common_candidates) == 1:
        return next(iter(common_candidates))
    if len(candidates) == 1:
        return next(iter(candidates))
    return None

_C2_TOOL_RE = re.compile(r"cobalt|sliver|meterpreter|beacon|empire|mythic|havoc|brute ?ratel|poshc2", re.IGNORECASE)


def assign_role(
    *,
    rule_name: str | None,
    alert_fields: Mapping[str, Any] | None = None,
    techniques: list[str] | None = None,
    role_overrides: Mapping[str, str] | None = None,
    rule_overrides: Mapping[str, str] | None = None,
    catalog_role: Mapping[str, str] | None = None,
    mitre_tactics: list[str] | None = None,
    mitre_technique_roles: MitreTechniqueRoleMap | None = None,
    mitre_tactic_roles: MitreTacticRoleMap | None = None,
) -> str:
    """Return a stable ``family:detail`` role for one alert.

    Precedence: explicit rule override → built-in rule pattern → rule override
    is *not* consulted twice → C2 tool hint → technique → ``general``.
    """
    name = (rule_name or "").strip()
    lowered = name.lower()

    # 1. Operator override keyed by exact rule name (per-tenant table).
    if rule_overrides and name in rule_overrides:
        return rule_overrides[name]

    # 3. Cataloged rule metadata is authoritative for all catalogued rules.
    if catalog_role:
        c2_family = str(catalog_role.get("c2_family") or "").strip().lower()
        if c2_family:
            c2_family = re.sub(r"\s+", " ", c2_family)
            return f"c2:{c2_family}"
        role_family = str(catalog_role.get("role_family") or "").strip().lower()
        role_detail = str(catalog_role.get("role_detail") or "").strip().lower()
        if role_family:
            return f"{role_family}:{role_detail}" if role_detail else role_family

    # 4. C2 frameworks are identified by the tool they name, not by the rule.
    #    This is what makes two different frameworks mutually exclusive.
    tool = str((alert_fields or {}).get("tool") or "")
    if tool and _C2_TOOL_RE.search(tool):
        return f"c2:{tool.strip().lower()}"
    if _C2_TOOL_RE.search(name):
        return f"c2:{_C2_TOOL_RE.search(name).group(0).lower()}"  # type: ignore[union-attr]

    # 5. MITRE catalog fallback. Exact/sub-technique candidates must agree;
    # a technique with tactics from multiple role families stays ambiguous.
    mitre_role = resolve_mitre_role(
        techniques=techniques,
        tactics=mitre_tactics,
        technique_roles=mitre_technique_roles,
        tactic_roles=mitre_tactic_roles,
    )
    if mitre_role:
        return mitre_role

    # 6. Legacy generic ``role_overrides`` keyed by role family.
    family = lowered.split(" - ")[0] if " - " in lowered else ""
    if role_overrides and family in role_overrides:
        return role_overrides[family]

    return "general:intrusion"


def roles_conflict(role_a: str | None, role_b: str | None) -> bool:
    """True when two roles must never share a case.

    Only distinct C2 frameworks are mutually exclusive today. The function is
    intentionally narrow: an over-eager veto silently stops cases from forming.
    """
    if not role_a or not role_b:
        return False
    if role_a.startswith("c2:") and role_b.startswith("c2:"):
        return role_a != role_b
    return False


__all__ = ["assign_role", "roles_conflict"]
