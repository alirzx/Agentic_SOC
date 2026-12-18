from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable


DOMAIN_FILES = {
    "enterprise-attack": "enterprise-attack.json",
    "mobile-attack": "mobile-attack.json",
    "ics-attack": "ics-attack.json",
}


@dataclass(frozen=True)
class MitreTactic:
    catalog_version: str
    domain: str
    external_id: str
    stix_id: str
    name: str
    shortname: str
    description: str
    url: str
    deprecated: bool
    revoked: bool
    created_at: str | None
    modified_at: str | None


@dataclass(frozen=True)
class MitreTechnique:
    catalog_version: str
    domain: str
    external_id: str
    stix_id: str
    name: str
    description: str
    is_subtechnique: bool
    parent_external_id: str | None
    url: str
    platforms: tuple[str, ...]
    data_sources: tuple[str, ...]
    mitre_version: str | None
    deprecated: bool
    revoked: bool
    created_at: str | None
    modified_at: str | None
    tactic_ids: tuple[str, ...]


@dataclass(frozen=True)
class MitreMapping:
    catalog_version: str
    domain: str
    technique_id: str
    tactic_id: str
    tactic_shortname: str


@dataclass(frozen=True)
class MitreCatalog:
    catalog_version: str
    source_commit_hash: str | None
    attack_spec_version: str
    domains: tuple[str, ...]
    tactics: tuple[MitreTactic, ...]
    techniques: tuple[MitreTechnique, ...]
    mappings: tuple[MitreMapping, ...]

    @property
    def technique_count(self) -> int:
        return len(self.techniques)


def _external_reference(obj: dict, source_name: str = "mitre-attack") -> dict:
    for reference in obj.get("external_references", []) or []:
        if reference.get("source_name") == source_name:
            return reference
    return {}


def _string_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(str(item).strip() for item in value if str(item).strip())


def _sql_text(value: str | None) -> str:
    if value is None:
        return "NULL"
    return "'" + value.replace("'", "''") + "'"


def _json_sql(value: object) -> str:
    return _sql_text(json.dumps(value, ensure_ascii=False, separators=(",", ":"))) + "::jsonb"


def _catalog_version(objects: Iterable[dict]) -> str:
    modified: list[str] = []
    for obj in objects:
        value = obj.get("modified")
        if isinstance(value, str) and value:
            modified.append(value)

    if not modified:
        return "cti-bundle"

    latest = max(modified)
    try:
        parsed = datetime.fromisoformat(latest.replace("Z", "+00:00"))
        return parsed.date().isoformat()
    except ValueError:
        return latest[:10] if len(latest) >= 10 else "cti-bundle"


def parse_mitre_catalog(source_root: Path, catalog_version: str | None = None) -> MitreCatalog:
    tactic_records: list[MitreTactic] = []
    technique_records: list[MitreTechnique] = []
    mapping_records: list[MitreMapping] = []
    all_objects: list[dict] = []
    domains: list[str] = []
    loaded_bundles: dict[str, list[dict]] = {}

    for domain, filename in DOMAIN_FILES.items():
        bundle_path = source_root / domain / filename
        if not bundle_path.exists():
            continue

        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        objects = bundle.get("objects", [])
        all_objects.extend(objects)
        domains.append(domain)
        loaded_bundles[domain] = objects

    resolved_catalog_version = catalog_version or _catalog_version(all_objects)

    for domain, objects in loaded_bundles.items():
        tactic_by_shortname: dict[str, str] = {}
        tactic_by_stix_id: dict[str, str] = {}
        tactic_records_for_domain: dict[str, MitreTactic] = {}

        for obj in objects:
            if obj.get("type") != "x-mitre-tactic":
                continue
            if obj.get("x_mitre_deprecated", False) or obj.get("revoked", False):
                continue

            reference = _external_reference(obj)
            external_id = str(reference.get("external_id", "")).strip()
            if not external_id:
                continue
            shortname = str(obj.get("x_mitre_shortname", "")).strip()
            if not shortname:
                continue

            tactic = MitreTactic(
                catalog_version=resolved_catalog_version,
                domain=domain,
                external_id=external_id,
                stix_id=str(obj.get("id", "")),
                name=str(obj.get("name", "")),
                shortname=shortname,
                description=str(obj.get("description", "") or ""),
                url=str(reference.get("url", "") or ""),
                deprecated=bool(obj.get("x_mitre_deprecated", False)),
                revoked=bool(obj.get("revoked", False)),
                created_at=obj.get("created"),
                modified_at=obj.get("modified"),
            )
            tactic_records.append(tactic)
            tactic_records_for_domain[external_id] = tactic
            tactic_by_shortname[shortname] = external_id
            tactic_by_stix_id[str(obj.get("id", ""))] = external_id

        by_stix_id = {str(obj.get("id", "")): obj for obj in objects}
        relationship_parent: dict[str, str] = {}
        for obj in objects:
            if obj.get("type") != "relationship":
                continue
            if obj.get("relationship_type") != "subtechnique-of":
                continue
            source_id = str(obj.get("source_ref", ""))
            target_id = str(obj.get("target_ref", ""))
            relationship_parent[source_id] = target_id

        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("x_mitre_deprecated", False) or obj.get("revoked", False):
                continue

            reference = _external_reference(obj)
            external_id = str(reference.get("external_id", "")).strip()
            if not external_id:
                continue

            is_subtechnique = bool(obj.get("x_mitre_is_subtechnique", False)) or "." in external_id
            parent_stix_id = relationship_parent.get(str(obj.get("id", "")))
            parent_external_id = None
            if parent_stix_id:
                parent_obj = by_stix_id.get(parent_stix_id)
                if parent_obj:
                    parent_external_id = str(_external_reference(parent_obj).get("external_id", "") or "") or None
            if is_subtechnique and not parent_external_id:
                parent_external_id = external_id.split(".", 1)[0]

            tactic_ids: list[str] = []
            for phase in obj.get("kill_chain_phases", []) or []:
                if phase.get("kill_chain_name") != "mitre-attack":
                    continue
                shortname = str(phase.get("phase_name", "")).strip()
                tactic_id = tactic_by_shortname.get(shortname)
                if tactic_id:
                    tactic_ids.append(tactic_id)

            unique_tactic_ids = tuple(dict.fromkeys(tactic_ids))

            technique = MitreTechnique(
                catalog_version=resolved_catalog_version,
                domain=domain,
                external_id=external_id,
                stix_id=str(obj.get("id", "")),
                name=str(obj.get("name", "")),
                description=str(obj.get("description", "") or ""),
                is_subtechnique=is_subtechnique,
                parent_external_id=parent_external_id,
                url=str(reference.get("url", "") or ""),
                platforms=_string_tuple(obj.get("x_mitre_platforms")),
                data_sources=_string_tuple(obj.get("x_mitre_data_sources")),
                mitre_version=(str(obj.get("x_mitre_version", "")) or None),
                deprecated=False,
                revoked=False,
                created_at=obj.get("created"),
                modified_at=obj.get("modified"),
                tactic_ids=unique_tactic_ids,
            )
            technique_records.append(technique)

            for tactic_id in unique_tactic_ids:
                tactic = tactic_records_for_domain.get(tactic_id)
                if not tactic:
                    continue
                mapping_records.append(
                    MitreMapping(
                        catalog_version=resolved_catalog_version,
                        domain=domain,
                        technique_id=external_id,
                        tactic_id=tactic_id,
                        tactic_shortname=tactic.shortname,
                    )
                )

    tactics_sorted = tuple(sorted(tactic_records, key=lambda item: (item.domain, item.external_id)))
    techniques_sorted = tuple(sorted(technique_records, key=lambda item: (item.domain, item.external_id)))
    mappings_sorted = tuple(sorted(mapping_records, key=lambda item: (item.domain, item.technique_id, item.tactic_id)))

    return MitreCatalog(
        catalog_version=resolved_catalog_version,
        source_commit_hash=None,
        attack_spec_version="2.1",
        domains=tuple(domains),
        tactics=tactics_sorted,
        techniques=techniques_sorted,
        mappings=mappings_sorted,
    )


def render_mitre_seed_migration(catalog: MitreCatalog) -> str:
    lines = [
        "-- 099_mitre_catalog_seed.sql",
        "--",
        "-- GENERATED FILE — do not edit by hand.",
        f"-- Catalog version: {catalog.catalog_version}",
        "-- Source: MITRE/CTI Enterprise, Mobile, and ICS STIX bundles",
        "",
        "BEGIN;",
        "",
        "INSERT INTO mitre_catalog_versions (catalog_version, attack_spec_version, domains, is_active, metadata)",
        "VALUES",
        "    (",
        f"        {_sql_text(catalog.catalog_version)},",
        f"        {_sql_text(catalog.attack_spec_version)},",
        f"        {_json_sql(list(catalog.domains))},",
        "        TRUE,",
        f"        {_json_sql({'source': 'mitre-cti', 'domains': list(catalog.domains), 'technique_count': catalog.technique_count})}",
        "    )",
        "ON CONFLICT (catalog_version) DO UPDATE",
        "SET attack_spec_version = EXCLUDED.attack_spec_version,",
        "    domains = EXCLUDED.domains,",
        "    is_active = TRUE,",
        "    metadata = EXCLUDED.metadata;",
    ]

    if catalog.tactics:
        lines.extend([
            "",
            "INSERT INTO mitre_tactics (",
            "    catalog_version, domain, external_id, stix_id, name, shortname, description, url, deprecated, revoked, created_at, modified_at, metadata",
            ") VALUES",
        ])

    for index, tactic in enumerate(catalog.tactics):
        suffix = "," if index < len(catalog.tactics) - 1 else ""
        line = "    (" + ", ".join([
            _sql_text(tactic.catalog_version),
            _sql_text(tactic.domain),
            _sql_text(tactic.external_id),
            _sql_text(tactic.stix_id),
            _sql_text(tactic.name),
            _sql_text(tactic.shortname),
            _sql_text(tactic.description),
            _sql_text(tactic.url),
            str(tactic.deprecated).upper(),
            str(tactic.revoked).upper(),
            _sql_text(tactic.created_at),
            _sql_text(tactic.modified_at),
            _json_sql({"source": "mitre-cti"}),
        ]) + ")" + suffix
        lines.append(line)


    lines.extend(["", "ON CONFLICT (catalog_version, domain, external_id) DO UPDATE SET",
                  "    stix_id = EXCLUDED.stix_id,",
                  "    name = EXCLUDED.name,",
                  "    shortname = EXCLUDED.shortname,",
                  "    description = EXCLUDED.description,",
                  "    url = EXCLUDED.url,",
                  "    deprecated = EXCLUDED.deprecated,",
                  "    revoked = EXCLUDED.revoked,",
                  "    created_at = EXCLUDED.created_at,",
                  "    modified_at = EXCLUDED.modified_at,",
                  "    metadata = EXCLUDED.metadata;"]) if catalog.tactics else []

    if catalog.techniques:
        lines.extend(["", "INSERT INTO mitre_techniques (",
                      "    catalog_version, domain, external_id, stix_id, name, description, is_subtechnique,",
                      "    parent_external_id, url, platforms, data_sources, mitre_version, deprecated, revoked,",
                      "    created_at, modified_at, metadata",
                      ") VALUES"])

    for index, technique in enumerate(catalog.techniques):
        suffix = "," if index < len(catalog.techniques) - 1 else ""
        line = "    (" + ", ".join([
            _sql_text(technique.catalog_version),
            _sql_text(technique.domain),
            _sql_text(technique.external_id),
            _sql_text(technique.stix_id),
            _sql_text(technique.name),
            _sql_text(technique.description),
            str(technique.is_subtechnique).upper(),
            _sql_text(technique.parent_external_id),
            _sql_text(technique.url),
            _json_sql(list(technique.platforms)),
            _json_sql(list(technique.data_sources)),
            _sql_text(technique.mitre_version),
            str(technique.deprecated).upper(),
            str(technique.revoked).upper(),
            _sql_text(technique.created_at),
            _sql_text(technique.modified_at),
            _json_sql({"source": "mitre-cti", "tactic_ids": list(technique.tactic_ids)}),
        ]) + ")" + suffix
        lines.append(line)

    lines.extend(["", "ON CONFLICT (catalog_version, domain, external_id) DO UPDATE SET",
                  "    stix_id = EXCLUDED.stix_id,",
                  "    name = EXCLUDED.name,",
                  "    description = EXCLUDED.description,",
                  "    is_subtechnique = EXCLUDED.is_subtechnique,",
                  "    parent_external_id = EXCLUDED.parent_external_id,",
                  "    url = EXCLUDED.url,",
                  "    platforms = EXCLUDED.platforms,",
                  "    data_sources = EXCLUDED.data_sources,",
                  "    mitre_version = EXCLUDED.mitre_version,",
                  "    deprecated = EXCLUDED.deprecated,",
                  "    revoked = EXCLUDED.revoked,",
                  "    created_at = EXCLUDED.created_at,",
                  "    modified_at = EXCLUDED.modified_at,",
                  "    metadata = EXCLUDED.metadata;"]) if catalog.techniques else []

    if catalog.mappings:
        lines.extend(["", "INSERT INTO mitre_technique_tactics (",
                      "    catalog_version, domain, technique_id, tactic_id, tactic_shortname, kill_chain_name",
                      ") VALUES"])

    for index, mapping in enumerate(catalog.mappings):
        suffix = "," if index < len(catalog.mappings) - 1 else ""
        line = "    (" + ", ".join([
            _sql_text(mapping.catalog_version),
            _sql_text(mapping.domain),
            _sql_text(mapping.technique_id),
            _sql_text(mapping.tactic_id),
            _sql_text(mapping.tactic_shortname),
            _sql_text("mitre-attack"),
        ]) + ")" + suffix
        lines.append(line)

    if catalog.mappings:
        lines.extend(["", "ON CONFLICT (catalog_version, domain, technique_id, tactic_id) DO UPDATE SET",
                      "    tactic_shortname = EXCLUDED.tactic_shortname,",
                      "    kill_chain_name = EXCLUDED.kill_chain_name;"])

    tactic_roles = {
        "TA0001": ("initial-access", "supply_chain", ""),
        "TA0002": ("execution", "execution", ""),
        "TA0003": ("persistence", "persistence", ""),
        "TA0004": ("privilege-escalation", "privilege_escalation", ""),
        "TA0005": ("stealth", "defense_evasion", ""),
        "TA0006": ("credential-access", "credential_access", ""),
        "TA0007": ("discovery", "discovery", ""),
        "TA0008": ("lateral-movement", "lateral_movement", ""),
        "TA0009": ("collection", "collection", ""),
        "TA0010": ("exfiltration", "exfiltration", ""),
        "TA0011": ("command-and-control", "command_and_control", ""),
        "TA0040": ("impact", "impact", ""),
        "TA0042": ("resource-development", "supply_chain", "resource_development"),
        "TA0043": ("reconnaissance", "discovery", "reconnaissance"),
        "TA0112": ("defense-impairment", "defense_evasion", "impair_defenses"),
        "TA0027": ("initial-access", "supply_chain", ""),
        "TA0028": ("persistence", "persistence", ""),
        "TA0029": ("privilege-escalation", "privilege_escalation", ""),
        "TA0030": ("defense-evasion", "defense_evasion", ""),
        "TA0031": ("credential-access", "credential_access", ""),
        "TA0032": ("discovery", "discovery", ""),
        "TA0033": ("lateral-movement", "lateral_movement", ""),
        "TA0034": ("impact", "impact", ""),
        "TA0035": ("collection", "collection", ""),
        "TA0036": ("exfiltration", "exfiltration", ""),
        "TA0037": ("command-and-control", "command_and_control", ""),
        "TA0041": ("execution", "execution", ""),
        "TA0100": ("collection", "collection", ""),
        "TA0101": ("command-and-control", "command_and_control", ""),
        "TA0102": ("discovery", "discovery", ""),
        "TA0103": ("evasion", "defense_evasion", ""),
        "TA0104": ("execution", "execution", ""),
        "TA0105": ("impact", "impact", ""),
        "TA0106": ("impair-process-control", "impact", "process_control"),
        "TA0107": ("inhibit-response-function", "defense_evasion", "response_inhibition"),
        "TA0108": ("initial-access", "supply_chain", ""),
        "TA0109": ("lateral-movement", "lateral_movement", ""),
        "TA0110": ("persistence", "persistence", ""),
        "TA0111": ("privilege-escalation", "privilege_escalation", ""),
    }

    lines.extend(["", "INSERT INTO mitre_tactic_role_mapping",
                  "    (tactic_id, tactic_shortname, role_family, role_detail, confidence)",
                  "VALUES"])
    mapping_items = list(tactic_roles.items())
    for index, (tactic_id, (shortname, role_family, role_detail)) in enumerate(mapping_items):
        suffix = "," if index < len(mapping_items) - 1 else ""
        lines.append("    (" + ", ".join([
            _sql_text(tactic_id),
            _sql_text(shortname),
            _sql_text(role_family),
            _sql_text(role_detail),
            _sql_text("catalog"),
        ]) + ")" + suffix)

    lines.extend(["", "ON CONFLICT (tactic_id) DO UPDATE SET",
                  "    tactic_shortname = EXCLUDED.tactic_shortname,",
                  "    role_family = EXCLUDED.role_family,",
                  "    role_detail = EXCLUDED.role_detail,",
                  "    confidence = EXCLUDED.confidence,",
                  "    updated_at = now();"])

    lines.extend(["", "COMMIT;", ""])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the PostgreSQL MITRE ATT&CK catalog seed migration")
    parser.add_argument("--source", default=r"D:\Programming\Tyrenem\data\mitre-cti", help="Root containing Enterprise/Mobile/ICS CTI bundles")
    parser.add_argument("--output", default="services/api/migrations/099_mitre_catalog_seed.sql", help="Seed migration output path")
    parser.add_argument("--catalog-version", default=None, help="Catalog version override")
    parser.add_argument("--source-commit-hash", default=None, help="Optional source commit hash")
    parser.add_argument("--check", action="store_true", help="Compare generated content instead of writing")
    args = parser.parse_args()

    source_root = Path(args.source)
    catalog = parse_mitre_catalog(source_root, args.catalog_version)
    catalog = MitreCatalog(
        catalog_version=catalog.catalog_version,
        source_commit_hash=args.source_commit_hash,
        attack_spec_version=catalog.attack_spec_version,
        domains=catalog.domains,
        tactics=catalog.tactics,
        techniques=catalog.techniques,
        mappings=catalog.mappings,
    )

    sql = render_mitre_seed_migration(catalog)
    output_path = Path(args.output)

    if args.check:
        if not output_path.exists():
            print(f"Missing generated migration: {output_path}", file=sys.stderr)
            return 1
        existing = output_path.read_text(encoding="utf-8")
        if existing != sql:
            print(f"Generated catalog migration is stale: {output_path}", file=sys.stderr)
            return 1
        print(f"MITRE catalog seed is current: {catalog.technique_count} techniques, {len(catalog.tactics)} tactics")
        return 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(sql, encoding="utf-8")
    print(f"Wrote {output_path}: {catalog.technique_count} techniques, {len(catalog.tactics)} tactics, {len(catalog.mappings)} mappings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
