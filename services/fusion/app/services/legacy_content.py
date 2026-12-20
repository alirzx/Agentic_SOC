"""Audit and optionally index one approved historical Splunk alert at a time."""
import argparse
import asyncio
import json
import os
from uuid import UUID

import asyncpg

from app.services.content_identity import VERSION, canonical_content
from app.services.promoter import promote_normalized_event


def reconstruct(row):
    """Only trust stored envelopes that reproduce the persisted promotion."""
    try:
        raw = json.loads(row["raw_event"])
        alert = promote_normalized_event({
            "tenant_id": row["tenant_id"], "connector_type": "splunk",
            "connector_id": row["connector_id"], "ocsf_event": raw,
        })
        if not alert:
            return None
        alert.llm_payload = json.loads(row["llm_payload"]) if row["llm_payload"] else None
        if (alert.title != row["title"] or alert.rule_id != row["rule_id"]
                or alert.rule_name != row["rule_name"] or alert.severity.value != row["severity"]
                or alert.description != (row["description"] or "")
                or alert.ocsf_class_uid != row["ocsf_class_uid"]
                or alert.source_event_ids != json.loads(row["source_event_ids"])
                or row["dedup_hash"] not in (alert.fingerprint(), alert.fingerprint(legacy=True))):
            return None
        return canonical_content(alert)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return None


async def lock_digest(conn, digest):
    # The digest already binds tenant and connector. Serialize a reviewed
    # historical mapping with the first live insertion of that identity.
    await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "content:" + digest)


async def review(conn, tenant, connector, alert_id, approved_digest=None):
    async with conn.transaction(readonly=approved_digest is None):
        await conn.execute("SELECT set_config('app.current_tenant_id',$1,true)", str(tenant))
        if approved_digest is not None:
            if len(approved_digest) != 64:
                raise ValueError("invalid digest")
            await lock_digest(conn, approved_digest)
        query = """SELECT id,tenant_id,connector_id,raw_event,llm_payload,title,description,
                   severity,rule_id,rule_name,ocsf_class_uid,source_event_ids,dedup_hash
                   FROM alerts WHERE tenant_id=$1 AND connector_id=$2 AND id=$3
                   AND connector_type='splunk' AND canonical_content_version IS NULL
                   AND NOT is_merged"""
        row = await conn.fetchrow(query + (" FOR UPDATE" if approved_digest else ""), tenant, connector, alert_id)
        identity = reconstruct(row) if row else None
        if not identity or not approved_digest:
            return identity
        if approved_digest != identity.digest:
            raise ValueError("reviewed digest changed")
        if await conn.fetchval("""SELECT EXISTS(SELECT 1 FROM alerts WHERE tenant_id=$1
            AND connector_id=$2 AND id<>$3 AND (id=$4 OR canonical_content_candidate=$5))""",
            tenant, connector, alert_id, identity.alert_id, identity.digest):
            raise ValueError("ambiguous historical identity")
        await conn.execute("""UPDATE alerts SET canonical_content_candidate=$4,
            canonical_origin_occurrence=$5, canonical_content_version=$6
            WHERE tenant_id=$1 AND connector_id=$2 AND id=$3""",
            tenant, connector, alert_id, identity.digest, identity.occurrence_key, VERSION)
        return identity


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tenant", "connector", "alert"):
        parser.add_argument("--" + name, type=UUID, required=True)
    parser.add_argument("--approve-digest")
    args = parser.parse_args()
    conn = await asyncpg.connect(os.environ["DATABASE_URL"].replace("postgresql+asyncpg:", "postgresql:"))
    try:
        result = await review(conn, args.tenant, args.connector, args.alert, args.approve_digest)
        print(result.digest if result else "ineligible")
    finally:
        await conn.close()


if __name__ == "__main__":
    asyncio.run(main())
