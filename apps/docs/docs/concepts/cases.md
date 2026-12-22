---
sidebar_position: 1
---

# Cases

A **Case** is the central unit of work in AiSOC. Every security incident, alert,
or investigation is tracked as a Case.

## Case States

`open` → `investigating` → `resolved` | `closed`

## Case Fields

| Field | Type | Description |
|-------|------|-------------|
| `id` | UUID | Unique identifier |
| `title` | string | Short description |
| `severity` | enum | `critical`, `high`, `medium`, `low` |
| `status` | enum | `open`, `investigating`, `resolved`, `closed` |
| `mitre_tactics` | string[] | Associated ATT&CK tactics |
| `indicators` | Indicator[] | IOCs linked to the case |
| `playbook_runs` | PlaybookRun[] | Automation runs |
| `ledger_entries` | LedgerEntry[] | Replayable agent decisions (see below) |

## AI Investigation

Click **Investigate with AI** to launch the multi-agent investigation pipeline:

1. **OrchestratorAgent** — plans the investigation graph and routes work
2. **ReconAgent** — collects case context, threat intel, environmental fit
3. **ForensicAgent** — deep-dives indicators, timeline, attack-graph paths
4. **ResponderAgent** — proposes (dry-run by default) containment steps
5. **ReportWriterAgent** — generates the PDF / Markdown executive report

The full graph lives under
[`services/agents/app/investigator/`](https://github.com/SoorinSecurity/Agentic_SOC/tree/main/services/agents/app/investigator).

## Investigation Ledger

The **Investigation Ledger** is the structural moat that separates AiSOC from
closed-source AI SOC vendors: every prompt sent to an LLM, every response
received, every tool invocation, every evidence citation, and every decision
branch is appended to a tenant-scoped, append-only ledger and rendered as a
scrubbable timeline on the case workspace.

### What gets logged

For every agent step, the ledger captures:

- `agent_id` — which agent emitted the step (`orchestrator`, `recon`, …)
- `step_kind` — `prompt`, `response`, `tool_call`, `tool_result`,
  `decision`, `evidence_citation`, `plan_update`
- `model` — the model name and provider used for the step
- `prompt_hash` — SHA-256 of the prompt (so you can prove what was asked
  without storing every byte twice)
- `payload` — the structured content of the step (redacted per tenant
  config)
- `started_at` / `completed_at` / `latency_ms`
- `tool_name` and `tool_input_hash` for tool calls
- `evidence_uris` — links into PostgreSQL / OpenSearch / Neo4j / Qdrant
  for every cited piece of evidence

### Why it matters

- **Auditability** — every claim the agent makes on a case is backed by
  a logged tool call and evidence citation, scoped to a tenant.
- **Replayability** — analysts can scrub the timeline and replay the
  exact sequence the agent followed, including failed tool calls.
- **Compliance** — feeds the SOC 2 / ISO 27001 / NIST CSF dashboards
  with concrete, human-readable evidence of automated decisions.
- **Debugging** — when an investigation goes wrong, the ledger is the
  first place to look; you can see the exact prompt, response, and
  tool input that produced the bad output.

### Where it lives

- Schema:
  [`services/api/migrations/008_investigation_ledger.sql`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/migrations/008_investigation_ledger.sql)
- Model:
  [`services/api/app/models/investigation.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/models/investigation.py)
- API endpoints:
  [`services/api/app/api/v1/endpoints/investigations.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/api/v1/endpoints/investigations.py)
- Agent-side writer:
  [`services/agents/app/investigator/ledger.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/agents/app/investigator/ledger.py)
- UI:
  [`apps/web/src/components/cases/InvestigationLedger.tsx`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/apps/web/src/components/cases/InvestigationLedger.tsx)

### REST surface

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/cases/{case_id}/investigations` | List ledger entries for a case |
| `GET` | `/api/v1/investigations/{id}` | Get a single ledger entry with full payload |
| `POST` | `/api/v1/cases/{case_id}/investigations:replay` | Replay an investigation deterministically |

The ledger is also surfaced through the [MCP server](../integrations/mcp), so
analysts can replay agent decisions directly from Claude / Cursor / Continue
/ Cody.

## Manual Case creation

Analysts can open **New Case** from the Cases workspace or from an alert detail
surface. The dialog searches canonical, uncased alerts and submits the selected
alert IDs in one API transaction.

Manual creation:

- requires a tenant-authenticated user;
- accepts only alerts with no existing Case and no canonical dedup winner;
- creates `creation_method='manual'` and links every selected alert atomically;
- does not move soft-deduplicated loser rows as independent Case members;
- refreshes entity projection and correlation rebuild work through existing
  database triggers;
- returns distinct rule and live alert counts from the created Case record.

The `case_state=uncased` alert filter exposes the same canonical eligibility
rules used by the dialog, so foreign, missing, already-owned, and deduplicated
alerts cannot enter a manual Case.

## Reading the correlation graph

An **observation** is the engine's record that a set of alerts, on a set of
entities, is one atomic attacker action. It is a relation, and the graph can draw
it either way:

| Projection | What you see |
|---|---|
| **Actions as nodes** | a hexagon per observation, with its hosts/users/IPs/domains as leaves |
| **Actions as edges** | no hexagon: a role-labelled edge between the entities the action related, coloured by ATT&CK role (`credential_access:*` red, `general:intrusion` slate, …) |

The toggle is a server-side projection, not a client-side illusion: the same
choice is available as `?observations=edge|node` on
`GET /api/v1/cases/{id}/correlation` and `GET /api/v1/cases/candidates/{key}`,
and `AISOC_CORRELATION_GRAPH_EDGES=1` flips the default everywhere.

The rules hold whatever the projection:

- Two endpoints → one edge, three or four → every pair, **more than four** → a
  spanning tree over the strongest endpoints (a 20-endpoint action cannot emit
  190 edges; the inspector says `tree projection · N endpoints`).
- Repeated observations on the same entity pair collapse into one edge labelled
  `×N`, which lists every observation and role behind it.
- An observation with fewer than two endpoints keeps its node.
- Switching projection never re-scores: a scored `CORRELATION` pair is
  re-anchored on the strongest entity of each side, with its L1/L2/L3 intact.

The toolbar is a set of type switches rather than a legend — each chip carries
its node count and hides that kind — and observations are always drawn, so
hiding every entity still leaves the campaign. `NBR` caps how many links each
node draws (the strongest win the seats; the rest expand on click), big graphs
are separated into labelled clusters whose pills collapse and expand in place,
and `3D` opens the same partition as a WebGL orbit view for demos and very large
campaigns. `Settings → Auto Details` is off by default: a click only selects,
and the row's `D` action opens details explicitly.

### The scope row

The `Scope` row only exists when there is a scope — an excluded alert or rule, a
`llm_payload` filter, or an open `Field filter` builder. With a clean scope it is
not rendered at all (the tab counts already say `1012 alerts`). `Clear scope`
sits on the count line rather than a row of its own, and excluded chips are
capped at five plus `+N more`.

### What the counts mean

The case header and the correlation graph measure different things on purpose:

| Number | Scope |
|---|---|
| Header line (`9 alerts`, `9 rules`) | counted live on every read: `alerts.case_id` = this case, and the distinct rules those rows carry. The same query backs the list card, so the two always agree |
| Engine snapshot numbers (`73 observations`, `114 alerts`, score, phases) | not shown at all. They were frozen when the case opened and no longer describe the evidence, so the header carries live counts only |
| `Rules (N)` under **Engine details** | measured live from the case record. The engine's own `Rules (17 distinct)` roll-up is not shown: it counted rule occurrences per observation over the pre-dedup alert set, so it disagreed with the rules the alerts actually carry |
| `MITRE ATT&CK` chips | rebuilt from canonical member alerts on every read. Loser occurrence rows do not add techniques or independent evidence |
| `Member alerts` in the graph rail | `aisoc_cases.alert_ids` — the **canonical** winners the engine linked |
| `+N dedup occurrences` under it | hidden soft-dedup **loser** rows represented through canonical winner occurrence counts; not separate members or evidence |
| `Alerts (N)` tab | the canonical evidence set; loser occurrence rows are hidden from the Case member view |
| `Rules (N)` tab | distinct rules, each row counted by the **alerts in view** that fired it |
| `Entities` | every node the canvas draws, **including process GUIDs** |
| `Shared identities` | only the kinds that score L1 links (host/user/IP/domain), which is why it is smaller |
| `Peak link` | the strongest single pair score — the number `θ` gates |

### Deduplicated occurrences in the graph and Alerts tab

Soft-dedup losers remain as PostgreSQL alert rows and occurrence metadata, but
they are not independent Case members. Eligible uncased losers can participate
as witness context in correlation observations regardless of whether exact
dedup ran before or after correlation; the observation ledger retains their IDs
as provenance. A campaign still shows only canonical member winners in
`aisoc_cases.alert_ids` and the case-scoped observation-member projection.
Repeated volume remains visible through `occurrence_count` and
`alert_occurrences` on the canonical winner.

The `dedup hidden N` switch beside `Field filter` (on by default, the same chip
the TKG attribution table uses) applies one decision to both surfaces:

- **Graph** — observations whose alerts are all witnesses leave the canvas with
  their edges, and a shared key left without a live observation goes too.
  `Entities` and `Graph (N)` count what is drawn, so they cannot disagree with
  the canvas.
- **Alerts** — the table shows the canonical rows, and an
  `N hidden dedup occurrences` can be viewed through the canonical winner.

Nothing is excluded and no score changes: the switch is a view, not a scope, so
`Clear scope` does not touch it. An observation carrying at least one canonical
alert always stays.

Any of it can be narrowed from the modal: `Exclude` on an alert drops that one,
`Exclude` on a rule drops every evidence alert that rule fired on, and the scope
bar's `Field filter` drops everything matching a `llm_payload` field. The scope
is applied server-side (graph, timeline and scores are recomputed from what is
left), nothing is deleted, and `Include` restores a rule or an alert.

## Merge and split case membership

The **Merge / Split** tab is an analyst review queue. It never changes membership
automatically: every merge or split requires a reason and an explicit confirmation.

- **Merge** moves only canonical winner alerts from a source case into a target
  case. The source remains as an audit-visible tombstone and can be restored with
  **Unmerge** while the moved alerts still belong to the target.
- **Split** creates child cases from disjoint alert groups and leaves at least one
  canonical alert in the parent. Each group can carry its own title and severity;
  one-alert groups require an explicit opt-in.
- **Undo split** is available from the child case. It restores membership only when
  the child alert set is unchanged after the split.
- Comments and tasks move with a merge. External references and TKG evaluation
  history remain on the source tombstone and are reported as warnings.
- `alerts.case_id` and `aisoc_cases.alert_ids` are rebuilt in one transaction.
  Soft-deduplicated loser rows are never moved as independent case members.

The queue is usable without a TKG. Local candidates use shared identities, event
windows, rules, ATT&CK techniques, and projected purity/cohesion. **Assess with
TKG** adds a bounded read-only graph check; TKG output is evidence for the analyst,
not permission to execute the operation.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/cases/merge-candidates` | Ranked active case pairs |
| `GET` | `/api/v1/cases/{id}/split-proposal` | Local disjoint groups |
| `POST` | `/api/v1/cases/{id}/merge-assessments` | Start pair assessment job |
| `GET` | `/api/v1/cases/merge-assessments/{job_id}` | Read assessment progress |
| `POST` | `/api/v1/cases/{id}/merge` | Merge with optimistic membership checks |
| `POST` | `/api/v1/cases/{id}/unmerge` | Reverse an unchanged merge |
| `POST` | `/api/v1/cases/{id}/split` | Create child cases |
| `POST` | `/api/v1/cases/{id}/unsplit` | Reverse an unchanged child split |
| `GET` | `/api/v1/cases/{id}/merges` | Merge and split audit history |

## Ambient Copilot

The case workspace is **copilot-aware**: the Ambient Copilot panel proposes
the next concrete action based on the current state of the case (e.g.
"contain host", "open jira ticket", "add indicator to threat intel feed").
Each suggestion is one click away from running the right agent tool with
the right payload, and every accepted suggestion is recorded in the
ledger.
