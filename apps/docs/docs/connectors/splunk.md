---
title: Splunk SIEM
description: Ingest fired notable events (index=agentic*) into AiSOC every 30 minutes.
---

# Splunk SIEM

Pulls **fired** notables from Splunk `index=agentic*` via the Search REST API (`POST /services/search/jobs`), every **30 minutes** by default. The poll runs `| extract` and tables stash fields (`search_name`, `dvc`, `orig_rule_*`, `detection_id`, …). Duplicates are skipped (connector checkpoint + fusion fingerprint on `source_guid` / `notable_id`).

## Setup

```bash
pnpm aisoc:splunk
pnpm aisoc:purge-demo
```

**Connectors → Add → Splunk SIEM** (or edit existing):

| Field | Value |
|-------|--------|
| Splunk URL | `https://192.168.0.10:8089` |
| Username / Password | admin (Token empty) |
| Custom SPL | see below — **whatever you save here is what every poll runs** |
| Earliest time | `-90d@d` (first backfill) |
| Poll interval | `1800` (30 minutes) |
| Verify SSL | **off** |

After save, use **Configure** on the connector card to edit Custom SPL (or other
settings) without deleting the instance. The saved Splunk URL and username are
shown again. Leave password blank to keep the vaulted secret.

```spl
search index=agentic*
| extract
| eval notable_id=coalesce(source_event_id, source_guid, detection_id)
| table _time notable_id search_name detection_id dvc dest dest_port src src_ip src_port severity security_domain status owner disposition orig_rule_title orig_rule_description source_event_id source_guid transport is_prohibited
| sort 0 - _time
```

Saving the connector starts one poll at once, so the saved-search catalog and the
first notables arrive without waiting for the 30-minute tick. Click **Sync** any
time to force another poll. Within seconds you should see:

- Connector card: `Events ingested` ≥ 3 (your lab has 3 notables in 90d)
- **`/alerts` → Alerts tab**: one row per notable (not the Entities demo queue)

Ongoing: scheduler re-polls every 30 minutes; only *new* notables become new alerts.

The index name in Custom SPL must match the live notable index exactly.
`index=agentic*` matches `agentic-notable`; `index=agentic_notable` and
`index=notable` do not. A poll can stay healthy with `Events ingested`
unchanged when the saved search points at an index that no longer receives
notables. After you correct Custom SPL, the next poll backfills from
**Earliest time**.

The saved-search catalog (SPL, macro definitions, correlation annotations) is
re-read from Splunk once every 24 hours, not on every poll. **Sync** forces a
fresh read at any time.

## Rule browser and persisted context

Each Splunk connector card exposes a **View rules** action. The modal reads
persisted saved-search context, including enabled/disabled status, schedule,
dispatch window, SPL, and macros. Opening the modal does not call Splunk REST;
it is tenant-scoped and backed by migration `108_splunk_rule_context.sql`.

The connector scheduler refreshes stale context when a connector is prepared for
polling or when **Sync** is used. The durable context is attached to every
poll row through one batched tenant/connector loader, so rule metadata does not
trigger a saved-search or macro REST request on the hot poll path.

## Architecture

```
Splunk (:8089) → connectors poll (30m) → ingest-worker
  → Kafka raw_events → fusion (promote + dedupe) → Postgres → /alerts
```

## Weekly SIEM catalogue (Case Investigate)

Enabled Splunk connectors are inventoried weekly so **Investigate with agent**
can propose grounded SPL. Discovery runs fixed read-only searches:

| Purpose | SPL |
| --- | --- |
| Asset map | `\| inputlookup sai_asset_lookup \| head 500` |
| Log surface | `\| tstats count where index=* by index, source, sourcetype` |
| Field shape | `index=<top> \| fieldsummary maxvals=20` |
| Datamodels | `\| rest /services/datamodel ...` |

Results are summarised into `splunk_siem_inventory` (indexes, sourcetypes,
sample assets, datamodel names, fields). Live Case Investigate **does not**
re-run `inputlookup`; the LLM reads the catalogue, proposes SPL, and
`splunk_search` executes them. Every call is a Ledger `tool_call` on the case
**Ledger / AUDIT** tab (query, status, event count).

| Env | Default | Meaning |
| --- | --- | --- |
| `AISOC_SPLUNK_INVENTORY_CRON` | `15 3 * * 0` | Weekly cron (UTC) |
| `AISOC_SPLUNK_INVENTORY_DISABLE` | off | Disable scheduler |
| `AISOC_SIEM_MAX_SPL_PER_RUN` | `3` | Max SPL per case investigate |
| `SPLUNK_MAX_QUERY_WINDOW_MINUTES` | `1440` | Investigate earliest window (24h) |

Manual refresh: `POST /api/v1/connectors/{id}/siem-inventory/refresh`.
Read catalogue: `GET /api/v1/connectors/{id}/siem-inventory`.
