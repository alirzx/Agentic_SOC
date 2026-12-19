<div align="center">

<img src="apps/web/public/logo-mark.svg" alt="Soorin Agentic SOC" width="120" />

# Soorin Agentic SOC

Self-hostable AI Security Operations Center from [Soorin Security](https://soorinsec.ir). Agent prompts, tool calls, and rationale are logged step-by-step and replayable.

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![GitHub](https://img.shields.io/badge/GitHub-SoorinSecurity%2FAgentic__SOC-181717?style=flat-square&logo=github)](https://github.com/SoorinSecurity/Agentic_SOC)

</div>

---

## Run it locally

The local demo builds application images from this checkout. Its seeded data and configuration are for local evaluation. Server 55 uses a separately qualified production revision and operator-managed configuration.

```bash
git clone https://github.com/SoorinSecurity/Agentic_SOC.git
cd Agentic_SOC
pnpm install
cp .env.example .env
pnpm aisoc:demo
```

On a clean Ubuntu 22.04 machine (installs Docker, Node 20, pnpm, then starts the stack):

```bash
curl -fsSL https://raw.githubusercontent.com/SoorinSecurity/Agentic_SOC/main/install.sh | bash
```

Or from inside a clone: `./install.sh`

When it finishes, open:

- Console: http://localhost:5000
- Showcase case: http://localhost:5000/cases/INC-RT-001?tab=ledger

Stop with `pnpm aisoc:demo:down`. Health check: `pnpm aisoc:doctor`.

| If you have… | Run this | What you get |
|---|---|---|
| **Python 3.10+** (no Docker) | `pip install -e packages/aisoc-sandbox && aisoc-sandbox demo` | Offline Detect → Triage → Hunt → Respond walkthrough. No API key. |
| **Docker + pnpm** | `pnpm aisoc:demo` | Local stack (Postgres, Redis, Kafka, api, agents, web). |
| **Nothing** | `./install.sh` | Bootstraps Docker, Node, pnpm, git; then runs the demo. |

For live LLM investigation, put at least one key in `.env`:

```env
OPENAI_API_KEY=sk-...
# or
ANTHROPIC_API_KEY=sk-ant-...
```

Default seeded login (full stack): `admin@aisoc.local` / `changeme`. Demo path auto-logs in as `demo@tryaisoc.com`.

راهنمای نصب گام‌به‌گام روی اوبونتو ۲۲.۰۴: [`docs/INSTALL_UBUNTU.md`](docs/INSTALL_UBUNTU.md). نصب یک‌کلیکی: [`docs/QUICK_INSTALL.md`](docs/QUICK_INSTALL.md). توسعه سرویس‌به‌سرویس: [`docs/runbooks/LOCAL_DEVELOPMENT.md`](docs/runbooks/LOCAL_DEVELOPMENT.md).

---

## What this product is

Soorin Agentic SOC ingests security events, correlates them, runs AI-driven investigation, and surfaces the result in a SOC console. Decisions are stored in an Investigation Ledger (prompt, response, evidence, tool calls). You control what leaves your perimeter; run a hosted LLM or a local model (Ollama/vLLM) for an air-gapped path.

The orchestrator lives in [`services/agents/`](services/agents/). Soorin runtime contracts are in [`services/agents/app/runtime/`](services/agents/app/runtime/). Spec: [`Soorin_Agentic_SOC_Specification.md`](Soorin_Agentic_SOC_Specification.md).

---

## What you'll see in the console

| Page | Description |
|---|---|
| **Alerts** | Queue with SLA, claim, triage, Investigation Rail |
| **Cases** | Workspace + replayable Investigation Ledger |
| **Hunt** | Natural-language hunt → ES\|QL / SPL / KQL |
| **Connectors** | Schema-driven click-and-connect sources |

---

## Architecture

The Server 55 SOC stores alerts, cases, investigations, workspace bindings and delivery receipts in PostgreSQL. ClickHouse and Neo4j support optional adapters in other deployment profiles. Server 55 uses its existing PostgreSQL, Redis, Kafka and ZooKeeper services.

| Component | Responsibility |
|---|---|
| Connectors, Go Ingest, Kafka | Collect, normalize and transport source events. |
| Fusion and PostgreSQL | Correlate alerts and commit eligible alerts with their TKG outbox records. |
| API and Web | Enforce workspace access and present cases, evidence, and investigation status. |
| Agents and privacy gateway | Run the four Investigator stages and protect model-bound data. |
| Redis and Realtime | Maintain the active run poll view and stream updates to the console. |
| TKG Sync and Reconcile | Submit frozen records and track materialization receipts. These workers share the API image. |

### Platform

```mermaid
flowchart LR
  Connectors --> Ingest --> Kafka --> Fusion --> Postgres
  Postgres --> API --> Console
  Agents --> Postgres
  Agents --> Realtime --> Console
```

### Splunk to knowledge

```mermaid
flowchart LR
  Splunk --> Connector --> GoIngest[Go ingest] --> Kafka --> Fusion --> PG[SOC PostgreSQL]
  PG --> Outbox --> Sync[TKG Sync] --> TKG[Soorin TKG] --> Reconcile
  Reconcile --> PG
```

### Workspace bindings

```mermaid
flowchart LR
  Workspace --> Binding[Authorized workspace binding]
  Connector --> Binding
  Binding --> Source[TKG source] --> KB[Knowledge base]
  Binding --> Roles[Scoped reader, ingest and diagnostics credentials]
```

### Investigation

```mermaid
flowchart LR
  Resource[Alert or Case] --> Recon --> SIEM[SIEM planning and evidence] --> Forensic --> Responder --> ReportWriter --> Ledger
  Recon --> Tools[Bounded, read-only TKG tools]
```

### Protected model calls

```mermaid
flowchart LR
  Context[Workspace-scoped prompt] --> Encode[DLP encode] --> Budget[Protected-request admission]
  Budget --> Provider --> Decode[DLP decode] --> Result[Local validated output]
```

### Unified execution runtime (A02 candidate)

The Hermes integration on this feature branch is a **synthetic qualification candidate**, not the deployed production runtime. Native execution remains the operational default.

```mermaid
flowchart LR
  Agent[SOC agents and workflows] --> Prompt[SOC prompts and context]
  Prompt --> Privacy[Privacy projection and admission]
  Privacy --> Native[Native model execution]
  Privacy --> Scope[Explicit synthetic evaluation scope]
  Scope --> Dispatch[Versioned runtime dispatcher]
  Dispatch --> Engine[Isolated Hermes execution]
  Engine --> Fixture[Synthetic model fixture]
  Native --> Restore[SOC privacy restoration]
  Fixture --> Restore
  Restore --> Validate[Domain validation and ledger]
```

SOC retains workflow orchestration, prompt ownership, authorization, budgets, evidence and durable state. The existing Recon harness and TKG interfaces remain SOC-owned; Hermes is not a knowledge authority. The V2 evaluation path dispatches one protected model attempt at a time. Native streaming is retained.

A02 reports 583 passing tests across separate synthetic and regression suites. The tests cover representative agent workflows, bilingual reports, Recon planner and assessment, and runtime lifecycle checks. They do not establish live TKG retrieval, live provider quality, production streaming or real remote DLP acceptance. The independent Python 3.14 image has not yet been built or scanned.

Runtime settings are documented in [the A02 checkpoint](docs/engineering/hermes-integration-v1/A02.md) and [the acceptance guide](docs/engineering/hermes-integration-v1/A02-acceptance.md). See the [invocation coverage matrix](docs/engineering/hermes-integration-v1/A02-invocations.md) for individual paths and remaining limitations. The optional runtime Compose overlay does not activate operational Hermes routing.

### Delivery lifecycle

```mermaid
flowchart LR
  Pending[Not submitted] --> Submitting
  Submitting --> Receipt[Pending materialization] --> Bound
  Submitting --> Retry[Retry scheduled] --> Submitting
  Submitting --> Quarantined
  Receipt -->|Recoverable| Receipt
  Receipt -->|Terminal failure| Quarantined
```

### Runtime budgets

```mermaid
flowchart LR
  Env[Operator environment] --> Compose --> Settings[Validated service settings]
  Profile[Recon profile defaults] --> Settings
  Settings --> Planner[Planner admission]
  Settings --> Reserve[Final assessment reservation]
  Planner --> Provider[Model provider]
  Reserve --> Planner
  Provider --> Reconcile[Reported usage reconciles admission estimates]
  Reconcile --> Ledger[Run ledger and estimated USD costs]
```

### State synchronization

```mermaid
flowchart LR
  Runner[Investigation runner] --> Ledger[PostgreSQL ledger]
  Runner --> Redis[Redis poll store]
  Runner --> Realtime[Realtime step notifications]
  Ledger --> Poll[Authorized run status API]
  Redis --> Poll --> Console
  Realtime --> Console
```

[Runtime configuration](docs/deployment/SOC_INVESTIGATION_CONFIGURATION.md) · [Source qualification](docs/deployment/SOC_RUNTIME_HARDENING.md) · [Server 55 release and acceptance](docs/deployment/SERVER55_SOC_BUILD.md)

Displayed USD costs are usage-based estimates. Provider invoices are reconciled separately.

---

## What's in the box

- **83 click-and-connect data connectors** (EDR/XDR, SIEM, NDR, cloud, CNAPP, identity, SaaS, VCS, K8s audit, network) with schema-driven config, live `Test connection`, and vault-encrypted secrets. Federated search across Splunk SPL / Sentinel KQL / Elastic ES|QL / QRadar AQL. Walkthrough: [`apps/docs/docs/connectors/index.md`](apps/docs/docs/connectors/index.md).
- Connector ingest → Kafka → fused alerts in PostgreSQL, with an optional TKG outbox.
- Autonomous triage with copilot / dry-run response by default (human approval for real actions).
- Investigation Rail + replayable Investigation Ledger.
- Optional workspace-scoped TKG delivery coverage and run-specific historical evidence in the Case TKG tab. [Integration and operator guide](docs/deployment/SERVER55_TKG_QUALIFICATION.md) · [Sprint 4 qualification](docs/deployment/TKG_SPRINT4_FINAL_QUALIFICATION.md) · [Derived decisions and Case membership](docs/deployment/SOC_DERIVED_KNOWLEDGE_V1.md)
- Hunt-as-Code and `/hunt` workbench.
- Soorin golden playbooks and technique mapping under `playbooks/doc/` and `services/agents/app/runtime/playbooks/`.

---

## Extend it

- **Detection rule.** YAML under [`detections/`](detections/) plus fixtures.
- **Connector.** Subclass `BaseConnector` in `services/connectors/app/connectors/`, register it, add `plugins/<id>/plugin.yaml`.
- **Playbook.** YAML under [`playbooks/`](playbooks/).

---

## Company

- Website: [soorinsec.ir](https://soorinsec.ir)
- GitHub: [SoorinSecurity/Agentic_SOC](https://github.com/SoorinSecurity/Agentic_SOC)
- Email: [info@soorinsec.ir](mailto:info@soorinsec.ir)
- LinkedIn: [soorinsec](https://www.linkedin.com/company/soorinsec)

Runtime environment variables use the existing `AISOC_*` prefix.

---

## License

[MIT](LICENSE). Maintained by Soorin Security and the contributor community.

[Report a bug](https://github.com/SoorinSecurity/Agentic_SOC/issues) · [Docs](apps/docs/)
