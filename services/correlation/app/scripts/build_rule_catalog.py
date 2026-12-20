#!/usr/bin/env python3
"""Derive the per-rule field catalog from the Splunk ``security_content`` repo.

Why this exists
---------------
The correlation engine used to guess which ``llm_payload`` fields identify a
host/user/ip from field *names*, calibrated against a handful of corpus slices.
That is backwards: a Splunk saved search declares exactly which columns it
emits, and 2000+ ESCU rules disagree wildly about them (``dest`` vs ``dvc`` vs
``Computer`` vs ``src_ip``; ``process_guid`` vs ``SourceProcessGUID``; ``user``
vs ``user.username``). Guessing from names is how ``3cx.com`` became a "common
domain" and how an EKS rule's ``user.groups{}`` was read as a host.

The SPL analysis itself lives in :mod:`app.normalizer.spl_schema`, shared with
:mod:`app.services.rule_schema_resolver`, which derives the same schema at
runtime for rules the catalog does not know. This script only walks the
detections tree, adds the YAML metadata, and writes the artifacts.

Per rule it records:

* ``output_fields`` — the columns the SPL actually returns, in pipeline order,
  after ``stats``/``tstats``/``table``/``rename``/``eval``/``rex``/``lookup``/
  ``spath``/``drop_dm_object_name`` are applied;
* ``field_kinds`` — which of those columns are entities, and of what kind;
* ``observation_shape`` — what kind of action the rule describes (process
  execution, process injection, SMB write, file identity, network flow, account
  activity, risk correlation, …);
* ``observation_key_columns`` — the ordered subset of the rule's own columns
  that should build an Observation key for that shape.

Two artifacts come out of one run, deliberately:

* the JSON is the runtime copy the engine reads without touching Postgres
  (:mod:`app.services.rule_catalog`);
* the SQL is the deploy-time seed, so a database gets the same rows even though
  the ``security_content`` checkout is not part of this repository. Migrations
  are immutable once applied, so regenerating the catalog means a *new* seed
  migration, not an edit to the old one.

Run it::

    python -m app.scripts.build_rule_catalog \
        --source /path/to/security_content \
        --out app/data/splunk_rule_catalog.json \
        --sql-out ../api/migrations/097_correlation_rule_catalog_seed.sql --stats
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:  # the only third-party dependency of this script
    import yaml
except ImportError:  # pragma: no cover - operator feedback
    print(
        "PyYAML is required to parse detection YAML: pip install pyyaml",
        file=sys.stderr,
    )
    raise

from app.normalizer.spl_schema import (
    analyse_search,
    classify_shape,
    dedupe,
    field_kind,
    kind_from_threat_object_type,
    observation_key_columns,
)

#: Bumped when the derivation rules change, so a reload can be told apart from a
#: security_content update (both are recorded on every row).
CATALOG_VERSION = "3"

#: Rule keys carried into the seed migration (and matched by
#: ``jsonb_to_recordset`` in it). ``catalog_version`` is passed separately.
_SEED_KEYS = (
    "rule_name",
    "content_name",
    "rule_id",
    "category",
    "asset_type",
    "security_domain",
    "rule_type",
    "status",
    "data_models",
    "output_fields",
    "output_fields_known",
    "field_kinds",
    "observation_shape",
    "observation_key_columns",
    "key_columns_by_kind",
    "entity_field",
    "entity_type",
    "threat_object_fields",
    "threat_object_types",
    "detection_file",
    "search_hash",
    "role_family",
    "role_detail",
    "c2_family",
)

def derive_role(*, name: str, category: str, security_domain: str) -> tuple[str, str, str]:
    """Keep rule-catalog role metadata neutral; MITRE/catalog metadata decides."""
    del name, category, security_domain
    return "", "", ""

#: Dollar-quote tag for the embedded catalog. The payload is checked against it
#: before writing, so a rule name can never terminate the literal early.
_SEED_QUOTE_TAG = "$catalog$"


# ────────────────────────────────────────────────────────────────────────────
# Rule file → catalog entry
# ────────────────────────────────────────────────────────────────────────────


def _first_scalar(value: Any) -> str | None:
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else None
    if value in (None, ""):
        return None
    return str(value)


def build_entry(path: Path, root: Path) -> dict[str, Any] | None:
    """Parse one detection YAML into a catalog record."""
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError):
        return None
    if not isinstance(document, dict):
        return None

    name = str(document.get("name") or "").strip()
    search = str(document.get("search") or "").strip()
    if not name or not search:
        return None

    analysis = analyse_search(search)
    fields = analysis.fields
    kinds = {
        column: kind
        for column in fields
        if (kind := field_kind(column, analysis.data_models)) is not None
    }

    finding = document.get("finding") if isinstance(document.get("finding"), dict) else {}
    entity = finding.get("entity") if isinstance(finding.get("entity"), dict) else {}
    threat_objects = [
        str(item.get("field"))
        for item in (document.get("threat_objects") or [])
        if isinstance(item, dict) and item.get("field")
    ]
    threat_object_types = {
        str(item.get("field")): str(item.get("type") or "")
        for item in (document.get("threat_objects") or [])
        if isinstance(item, dict) and item.get("field") and item.get("type")
    }
    ambiguous_address_fields = {"src", "source", "dst", "destination", "dest"}
    for field_name, threat_type in threat_object_types.items():
        declared_kind = kind_from_threat_object_type(threat_type)
        existing_kind = kinds.get(field_name)
        field_leaf = field_name.rsplit(".", 1)[-1].lower()
        if declared_kind is not None and (
            existing_kind is None
            or (existing_kind == "user" and declared_kind == "email_address")
            or (
                field_leaf in ambiguous_address_fields
                and declared_kind in {"host", "ip", "domain"}
            )
        ):
            kinds[field_name] = declared_kind

    shape = classify_shape(fields, kinds, analysis.data_models)
    category = str(document.get("category") or path.parent.name)
    security_domain = _first_scalar(document.get("security_domain")) or ""
    role_family, role_detail, c2_family = derive_role(
        name=name,
        category=category,
        security_domain=security_domain,
    )
    by_kind: dict[str, list[str]] = {}
    for column, kind in kinds.items():
        by_kind.setdefault(kind, []).append(column)

    return {
        "rule_name": f"ESCU - {name} - Rule",
        "content_name": name,
        "rule_id": str(document.get("id") or "").strip() or None,
        "category": category,
        "asset_type": _first_scalar(document.get("asset_type")),
        "security_domain": security_domain,
        "rule_type": _first_scalar(document.get("type")),
        "status": _first_scalar(document.get("status")),
        "data_models": dedupe(analysis.data_models),
        "output_fields": fields,
        "output_fields_known": analysis.known,
        "field_kinds": kinds,
        "observation_shape": shape,
        "observation_key_columns": observation_key_columns(fields, kinds, shape),
        "key_columns_by_kind": by_kind,
        "entity_field": _first_scalar(entity.get("field")),
        "entity_type": _first_scalar(entity.get("type")),
        "threat_object_fields": dedupe(threat_objects),
        "threat_object_types": threat_object_types,
        "detection_file": path.relative_to(root).as_posix(),
        "search_hash": hashlib.sha256(search.encode("utf-8")).hexdigest(),
        "role_family": role_family or None,
        "role_detail": role_detail or None,
        "c2_family": c2_family or None,
    }


def _source_commit(root: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):  # pragma: no cover - env dependent
        return None
    commit = result.stdout.strip()
    return commit if result.returncode == 0 and commit else None


def build_catalog(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Walk ``detections/`` and return ``(catalog, statistics)``."""
    detections = root / "detections"
    if not detections.is_dir():
        raise SystemExit(f"not a security_content checkout: {detections} is missing")

    entries: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    unreadable: list[str] = []
    for path in sorted(detections.rglob("*.yml")):
        entry = build_entry(path, detections)
        if entry is None:
            unreadable.append(path.relative_to(detections).as_posix())
            continue
        if entry["rule_name"] in entries:
            duplicates.append(entry["rule_name"])
            continue
        entries[entry["rule_name"]] = entry

    rules = sorted(entries.values(), key=lambda item: item["rule_name"])
    shapes = Counter(rule["observation_shape"] for rule in rules)
    known = sum(1 for rule in rules if rule["output_fields_known"])
    field_counts = Counter(field for rule in rules for field in rule["output_fields"])

    catalog = {
        "catalog_version": CATALOG_VERSION,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "source": {
            "root": "security_content",
            "commit": _source_commit(root),
            "detections": len(rules) + len(unreadable),
        },
        "rule_count": len(rules),
        "rules": rules,
    }
    statistics = {
        "rules": len(rules),
        "output_fields_known": known,
        "output_fields_unknown": len(rules) - known,
        "duplicates": duplicates,
        "unreadable": unreadable,
        "shapes": dict(shapes.most_common()),
        "top_fields": field_counts.most_common(25),
        "key_columns_empty": sum(1 for rule in rules if not rule["observation_key_columns"]),
    }
    return catalog, statistics


# ────────────────────────────────────────────────────────────────────────────
# Seed migration
# ────────────────────────────────────────────────────────────────────────────


def render_seed_sql(catalog: dict[str, Any], file_name: str = "seed.sql") -> str:
    """Render the catalog as an idempotent seed migration.

    The rows travel as one ``jsonb_to_recordset`` argument instead of 2181
    ``VALUES`` tuples: the file stays ~2.7 MB instead of ~5 MB, it is a single
    statement, and the JSON in the migration is the same shape the generator
    produced, so a reviewer can diff it against the runtime artifact. The array
    is written one record per line — whitespace is insignificant to ``jsonb``,
    and one line per rule is what makes the file reviewable.
    """
    rules = [{key: rule.get(key) for key in _SEED_KEYS} for rule in catalog["rules"]]
    # One rule per line: the whole array is still a single jsonb literal, but a
    # diff or a hand edit points at the rule that changed instead of at a 2.7 MB
    # line nobody can read.
    payload = "[\n" + ",\n".join(
        json.dumps(rule, ensure_ascii=False, separators=(",", ":")) for rule in rules
    ) + "\n]"
    if _SEED_QUOTE_TAG in payload:
        raise ValueError("catalog payload contains the dollar-quote delimiter")

    version = str(catalog.get("catalog_version") or CATALOG_VERSION).replace("'", "''")
    source = catalog.get("source") or {}
    commit = str(source.get("commit") or "unknown")
    generated = str(catalog.get("generated_at") or "")

    return f"""-- {file_name}
--
-- GENERATED FILE — do not edit by hand.
--
-- Source: splunk/security_content detections ({len(rules)} rules)
--   commit:     {commit}
--   generated:  {generated}
--   generator:  services/correlation/app/scripts/build_rule_catalog.py
--
-- Why a seed migration and not a runtime download
-- ------------------------------------------------
-- The correlation engine must know what each Splunk saved search emits, and the
-- `security_content` checkout is not part of this repository. Without these rows
-- a fresh deployment would fall back to guessing entities from field names —
-- the behaviour that made `3cx.com` a "common domain" and read an EKS rule's
-- `user.groups{{}}` as a host.
--
-- The rows are global reference data: no tenant column, no RLS (see 096).
-- `ON CONFLICT DO UPDATE` makes a manual re-run refresh the rows in place; a
-- catalog change in normal operation is a *new* migration, because an applied
-- migration is never re-executed.
--
-- Rules that are not in this file are learned at runtime from their own
-- `llm_payload.rule.spl` and written back with `source='runtime'`
-- (see 098 and app/services/rule_schema_resolver.py).

BEGIN;

INSERT INTO correlation_rule_catalog (
    id, rule_name, content_name, rule_id, category, asset_type, security_domain,
    rule_type, status, data_models, output_fields, output_fields_known,
    field_kinds, observation_shape, observation_key_columns, key_columns_by_kind,
    entity_field, entity_type, threat_object_fields, threat_object_types,
    detection_file, search_hash, catalog_version,
    role_family, role_detail, c2_family
)
SELECT
    gen_random_uuid(),
    r.rule_name,
    r.content_name,
    r.rule_id,
    r.category,
    r.asset_type,
    r.security_domain,
    r.rule_type,
    r.status,
    COALESCE(r.data_models, '[]'::jsonb),
    COALESCE(r.output_fields, '[]'::jsonb),
    COALESCE(r.output_fields_known, FALSE),
    COALESCE(r.field_kinds, '{{}}'::jsonb),
    r.observation_shape,
    COALESCE(r.observation_key_columns, '[]'::jsonb),
    COALESCE(r.key_columns_by_kind, '{{}}'::jsonb),
    r.entity_field,
    r.entity_type,
    COALESCE(r.threat_object_fields, '[]'::jsonb),
    COALESCE(r.threat_object_types, '{{}}'::jsonb),
    r.detection_file,
    r.search_hash,
    '{version}',
    r.role_family,
    r.role_detail,
    r.c2_family
  FROM jsonb_to_recordset({_SEED_QUOTE_TAG}{payload}{_SEED_QUOTE_TAG}::jsonb) AS r(
    rule_name               text,
    content_name            text,
    rule_id                 text,
    category                text,
    asset_type              text,
    security_domain         text,
    rule_type               text,
    status                  text,
    data_models             jsonb,
    output_fields           jsonb,
    output_fields_known     boolean,
    field_kinds             jsonb,
    observation_shape       text,
    observation_key_columns jsonb,
    key_columns_by_kind     jsonb,
    entity_field            text,
    entity_type             text,
    threat_object_fields    jsonb,
    threat_object_types     jsonb,
    detection_file          text,
    search_hash             text,
    role_family             text,
    role_detail             text,
    c2_family               text
  )
ON CONFLICT (rule_name) WHERE tenant_id IS NULL DO UPDATE SET
    content_name            = EXCLUDED.content_name,
    rule_id                 = EXCLUDED.rule_id,
    category                = EXCLUDED.category,
    asset_type              = EXCLUDED.asset_type,
    security_domain         = EXCLUDED.security_domain,
    rule_type               = EXCLUDED.rule_type,
    status                  = EXCLUDED.status,
    data_models             = EXCLUDED.data_models,
    output_fields           = EXCLUDED.output_fields,
    output_fields_known     = EXCLUDED.output_fields_known,
    field_kinds             = EXCLUDED.field_kinds,
    observation_shape       = EXCLUDED.observation_shape,
    observation_key_columns = EXCLUDED.observation_key_columns,
    key_columns_by_kind     = EXCLUDED.key_columns_by_kind,
    entity_field            = EXCLUDED.entity_field,
    entity_type             = EXCLUDED.entity_type,
    threat_object_fields    = EXCLUDED.threat_object_fields,
    threat_object_types     = EXCLUDED.threat_object_types,
    detection_file          = EXCLUDED.detection_file,
    search_hash             = EXCLUDED.search_hash,
    catalog_version         = EXCLUDED.catalog_version,
    role_family             = EXCLUDED.role_family,
    role_detail             = EXCLUDED.role_detail,
    c2_family               = EXCLUDED.c2_family,
    source                  = 'security_content',
    derived_from            = 'content',
    tenant_id               = NULL,
    scope                   = 'global',
    replacement_allowed     = TRUE,
    updated_at              = now()
WHERE correlation_rule_catalog.source = 'security_content'
  AND correlation_rule_catalog.replacement_allowed = TRUE;

COMMIT;
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the per-rule field catalog from security_content detections.",
    )
    parser.add_argument("--source", required=True, help="Path to the security_content checkout")
    parser.add_argument("--out", required=True, help="Destination JSON path")
    parser.add_argument(
        "--sql-out",
        default=None,
        help="Optional seed-migration path (e.g. ../api/migrations/100_..._seed.sql)",
    )
    parser.add_argument("--stats", action="store_true", help="Print derivation statistics")
    args = parser.parse_args(argv)

    root = Path(args.source).expanduser().resolve()
    catalog, statistics = build_catalog(root)

    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(catalog, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )

    print(f"wrote {len(catalog['rules'])} rules to {out} ({out.stat().st_size / 1024:.0f} KiB)")

    if args.sql_out:
        sql_path = Path(args.sql_out).expanduser().resolve()
        sql_path.parent.mkdir(parents=True, exist_ok=True)
        sql_path.write_text(render_seed_sql(catalog, sql_path.name), encoding="utf-8")
        print(
            f"wrote seed migration to {sql_path} "
            f"({sql_path.stat().st_size / 1024:.0f} KiB)"
        )

    if args.stats:
        print(json.dumps(statistics, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
