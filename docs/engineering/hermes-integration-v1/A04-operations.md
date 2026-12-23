# A04 operations and release controls

Current candidate scope is in [A05 workloads](A05-workloads.md) and the [release manifest](../../deployment/A05-release.md). Earlier checkpoints below are historical.

See [qualification results](A04.md) for run IDs and gate scope. This is a local test procedure. No production changes were made.

## Host inference

Ollama is optional. The host reported qwen3:1.7b, ID 8f68893c685c, 2.7 GB, 100% GPU and a 12,288-token context. The listener pins digest 8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7. The model expired from the resident list during other tests and the same installed model reloaded. No alternate provider, model installation, download or billing change.

| Variable | Owner and scope | Operating rule |
| --- | --- | --- |
| AISOC_ENV | Both host processes | test only, no conflicting production markers |
| SOC_ENGINE_LOCAL_MODEL | Engine host only | Optional qwen3:1.7b. Absent selects fixture completions. Discovery and provider handoff check installed digest without generation |
| SOC_ENGINE_BIND, SOC_ENGINE_CONCURRENCY | Engine | Local mode requires 127.0.0.1 and one worker. Private offline Compose uses 0.0.0.0 on its internal network |
| SOC_ENGINE_KEY_FILE, AISOC_RUNTIME_KEY_FILE | Engine, client respectively | Same separate, random, private test key. No model credentials in Hermes |
| AISOC_RUNTIME_LOCAL_MODEL | SOC host only | Optional, explicit exact match, no route overrides, loopback port 8097 only. Keep absent in containers |
| AISOC_RUNTIME_BACKEND, AISOC_RUNTIME_HERMES_ENABLED | Agents and API | Production defaults native and false. Host runner sets hermes and true for the fixture workspace |
| AISOC_RUNTIME_OUTPUT_TOKENS, AISOC_INVESTIGATION_REPORT_OUTPUT_TOKENS | Agents host | 2,048 in the runner. Lower per-profile limits still apply. Tool budget one and investigation LLM calls capped at three |
| A04_EXPORT_AUTO | Test process | Optional 1 writes a single exclusive mode-0600 synthetic record in a new private working directory. Delete after readback |

Other bounds and maps follow the [A03 reference](A03.md). The server accepts 24 local attempts per process, including failures after admission, with a 90-second inference timeout inside the request deadline. It checks projected UTF-8 bytes plus output and a 256-unit margin against 12,288. This conservative check can reject valid multilingual or schema-heavy requests. No silent truncation. Metadata timeout is two seconds. Redirects and proxy inheritance are off. Only the fixed local tags and chat endpoints are used. A client disconnect kills and waits for the worker. Completion of an already dispatched provider request remains uncertain. Do not replay it.

**Measured resources.** RTX 4050 Laptop GPU, 6,141 MiB total. Initial RAM 15,235 MiB with 4,602 available, swap 4,095/4,095 MiB used and GPU 2,729 MiB used. Eleven four-second samples during the final three probes showed minimum available RAM 5,490 MiB, maximum swap used 3,909 MiB, maximum GPU used 2,731 MiB and peak sampled GPU utilization 96%. These are host samples, not process allocations or a capacity benchmark. After stack shutdown RAM available was 6,643 MiB and swap used was 3,801 MiB. Keep inference serial and separate from builds.

From a clean SOC shell use the existing [host setup](A03-acceptance.md). The compatibility interpreter was CPython 3.11.9 with the pre-existing three imports under /tmp/a01-libs. Confirm the installed digest before starting. Never point the runner at a customer tenant. The synthetic OpenAI-compatible settings inside the runner satisfy product configuration checks. The direct provider address is deliberately unreachable and the process audit hook restricts outbound connections to the engine.

```bash
S=$PWD
H=$S/../SOC_HermesAgent_engine
J=$S/scripts/hermes_acceptance
PY=$S/.venv/bin/python
umask 077
Q=$(mktemp -d)
mkdir "$Q/live"
ollama ps
free -m
nvidia-smi --query-gpu=memory.used,memory.free,utilization.gpu --format=csv
"$PY" -c 'import secrets;print(secrets.token_hex(24))' >"$Q/localkey"
engine() (
  cd "$H" || exit 1
  exec env -i PATH=/usr/bin:/bin HOME="$Q/live" HERMES_HOME="$Q/live/state" \
    SOC_ENGINE_KEY_FILE="$Q/localkey" AISOC_ENV=test SOC_ENGINE_LOCAL_MODEL=qwen3:1.7b \
    PYTHONPATH=/tmp/a01-libs "$PY" -B -u -m "soc_engine.$1"
)
engine server >"$Q/server" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
sleep 5
engine ready || exit 1
(cd "$Q/live" && timeout 625 env -i PATH=/usr/bin:/bin HOME="$Q/live" LANG=C.UTF-8 \
  AISOC_ENV=test AISOC_RUNTIME_LOCAL_MODEL=qwen3:1.7b AISOC_RUNTIME_KEY_FILE="$Q/localkey" \
  A04_EXPORT_AUTO=1 PYTHONPATH="$S/services/agents" "$PY" -u -B "$J/real_model.py" \
  auto investigation copilot graph) >"$Q/client" 2>&1
kill "$pid"
wait "$pid" || true
trap - EXIT
"$PY" "$J/receipts.py" "$Q/client" "$Q/server"
```

Other explicit case lists were `triage auto`, `triage investigation copilot contextual identity cloud phishing insider graph threat-intel correlation validation decision report response`, and `simulated_read planner persian`. Use separate private logs and disable export when unnecessary. The first run predated the registry configuration correction. The receipt checker exits nonzero for missing model events or incomplete attempts. It validates transport only. Review domain status, errors, evidence, fallback, tool counts and persistence separately. The synthetic SIEM read has no connector and never evaluates a generated query.

## Selective builds and local service register

All IDs are local image SHA-256 prefixes. Durations cover Docker build only. Cached counts are BuildKit CACHED lines. Engine and Agents used Python 3.11-slim base 7032841967d0. API and the read-only gateway used Python 3.12-slim 57cd7c3a7a27. The application images ran x86_64 as 10001:10001. The development builder stages tracked code and installed package files, excludes Git metadata and private material, and verifies certificate loading offline.

| Service | Source | Image | Bytes | Build and cache | Last health and scope |
| --- | --- | --- | ---: | --- | --- |
| agent-engine | 97aac7f16a61 | 6290defec72f | 783376706 | 6.426 s, 2 | Healthy, discovery and bounded offline turn |
| agents | 4477711e603f | 341e374cffd8 | 694265997 | 16.274 s, 1 | Healthy, privacy projection, coordinator and ledger |
| api | 982915034478 | aff4febe8a32 | 490964463 | 2.157 s, 2 | Healthy, readback 200 and cross-tenant 404 |
| gateway | 226af03eda94 | 57cd7c3a7a27 | 176920566 | Reused base, read-only mounts | Healthy, real local privacy projection and restoration |
| db | pgvector pg16 | 7b822b0aac60 | 630860109 | Reused | Healthy, 122 migrations, replay and leases |
| redis | Alpine 7 | 7f7d30b7fdd0 | 57976413 | Small prerequisite pull | Healthy, zero remaining DLP contexts |

Initial engine bbb1172f2b93 built c2c6430305e8, 783367790 bytes in 18.361 s with one cache hit. Initial API 4477711e603f built d9c51737c2c7, 490964453 bytes in 10.704 s with one cache hit. The latter reproduced the timeline 500. Rebuilds were limited to those two changes. The five local development tags have prefix `socu019720-<component>:dev-<12-character-revision>`, with component engine, agents or api. Keep them local. The final engine smoke measured 7.654 seconds, 346038272 sampled peak bytes, one worker, HTTP 200, concurrent overload 429 and a 64 ms timeout probe. The test engine has a 1 GiB cap. No production sizing conclusion follows.

Use the [A03 selective commands](A03-acceptance.md) with these A04 changes. Stage only engine, api and agents sequentially with a clean checkout. Never stage or build gateway. Keep the temporary directory private and use umask 022 for the staged files. Set A03_GATEWAY to python:3.12-slim and append a temporary third Compose file after hermes-runtime.override.yml with the following gateway definition. Substitute the absolute adjacent checkout for G.

```yaml
services:
  gateway:
    user: "10001:10001"
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    working_dir: /app/backend
    environment:
      HOME: /tmp
      PYTHONDONTWRITEBYTECODE: "1"
      PYTHONPATH: /opt/dlp
    volumes:
      - ${G}/backend/app:/app/backend/app:ro
      - ${G}/profiles:/app/profiles:ro
      - ${G}/.venv/lib/python3.12/site-packages:/opt/dlp:ro
```

```bash
# Inside the staging loop with svc, tag and Q set as above
docker build --network=none --pull=false -t "$tag" "$Q/build/$svc"
docker image inspect "$tag" --format '{{.Id}} {{.Size}}'
# After private services and migrations, with the exported verdict still private
for svc in agents api; do
  a03compose exec -T "$svc" python -B -c "$(cat "$J/readback.py")" "$svc" <"$Q/live/auto.json"
done
```

The Agents side creates the synthetic alert once and calls persist_auto_triage twice. API creates isolated test users and locally signs access tokens. Owner detail, events, replay, artifacts and timeline returned 200. All five returned 404 for the other tenant. Copilot conversation listing returned 401 without credentials and 200 with the signed proxy. No login, browser, Web build, Kafka ingest, actual third-party SIEM, live TKG or frontend realtime acceptance. Neither a signed token nor an exported verdict proves a continuous user journey.

Use the existing A03 proxy, database, projection, cancellation and restart probes. The isolated compose application network has no published ports. Only Agents, API and agent-engine join engine_eval. The engine has a read-only root, private tmpfs, no privilege escalation and a separate key. The gateway uses Redis. Real remote privacy test runs were 3748eb2a-aa3f-4635-b203-9e58fd4c05ff and 8b3b0b6c-c673-47f1-be3c-56e6bf0e1e0a. The adjacent TKG source at e66f84677385 supplied the Python adapter and ontology. For API Contracts, stream the branch workflow's tests into a disposable directory inside API, point app and migrations there at /app/app and /app/migrations, provide the adjacent soorin Python tree and ontology, and set TKG_TEST_CHECKOUT and TKG_DERIVED_TEST_CHECKOUT to its parent. Both test DSNs must address only the isolated database.

Fresh migrations applied 122 then zero. A second disposable database applied the first 119 sorted forward migrations, then the last three using the normal runner, then zero. No new migration. Coordinator rollback, leases and cancellation were tested. Two engine interruptions prevented replay and publication. Stop consumers before dependencies. Engine and gateway exited zero. API and Agents logged application shutdown complete and exited 143 after SIGTERM. The disposable project, private networks and test volumes were removed. No global prune.

## Security and production build preparation

| Severity | Evidence and remaining risk |
| --- | --- |
| Release blocker | No sealed Python 3.14 base or approved image digest. Source hashes pass on 1.0.7. Python 3.11.18 and SQLite 3.46.1 in the engine image fail the release requirement of Python 3.14 and SQLite at least 3.51.3. Host SQLite 3.45.1 triggered the upstream WAL warning |
| Release blocker | Cached OpenAI SDK 2.53.0 vs 2.54.0, pydantic 2.13.4 vs 2.14.1, aiohttp 3.14.1 vs 3.14.5 and ruamel.yaml 0.19.1 vs 0.18.16. psutil 7.2.2 and snowballstemmer 3.1.1 matched. Host pip checks passed. No API poetry.lock at this revision. Agents shared 131 distribution names with its lock and matched those versions. Installed package inventories are not sealed SBOMs |
| High | No installed image vulnerability scanner, SBOM generator or dedicated secret scanner. Targeted checks for temporary values and common credential patterns are limited. Rebuild with locked provenance, reviewed license inventory, SBOM, signature, secret and vulnerability gates before promotion |
| High | Graph status can conceal invalid structured output or stage fallback. Real model tool use, production provider usage, live workspace integration and complete authenticated UI remain open |
| Medium | In-memory replay and admission limits expire on restart. Preserve database fencing and reconcile uncertain outcomes before retry. Host-only model pinning does not authenticate a shared server |

**Server 55 checklist for A05.** No server command has been run.

1. Reconcile the reviewed main changes and compare actual migration names, SQL hashes, constraints, grants and data on an isolated restore. Back up database and retained state, test restore and capture image digests and configuration before changes. Never mark unapplied migrations complete.
2. Use approved immutable revisions. Build the sealed upstream base once from a verified source export with install stamp, lock, image provenance and license files. Follow soc_engine/README.md in the adjacent engine checkout. Require verify_build --image. Ship only verified runtime artifacts. Retest v1.0.8 separately before changing the pin.
3. Selectively build agent-engine, agents and api from their exact release sources. The existing server build helper loops over all applications, so avoid its broad build subcommand. Use the reviewed server config, preflight, APT probe and snapshot stages. Existing Web, Fusion, correlation, connectors, ingest, realtime, DLP, TKG and infrastructure images are outside this release unless separately authorized.
4. Retain the existing application, privacy and TKG networks and TLS verification. Separate the engine on an internal network with DNS agent-engine:8097, no host port and the same read-only independent key in authorized consumers. No host Ollama setting, model downloads or worker egress. Keep the engine profile off for ordinary operation. Native and false with empty maps remain required until operational routing is approved. The root overlay rejected a mutable image tag and local model injection. A placeholder digest tested syntax only.
5. Start and verify PostgreSQL, Redis, Kafka, DLP and TKG, then migrations, optional engine readiness and recreated Agents and API. Verify health, tenant access, DLP canaries, TKG authorization, signed dispatch, queue recovery, provider receipts, real read-only tools, evidence citations, bilingual reports, authenticated UI and realtime. Verify denial of unapproved actions. Rehearse loss of the engine and a consumer during active work.
6. On rollback stop new admissions, fence and reconcile in-flight work, restore prior digests and environment, disable the optional overlay, clear maps and return consumers to native. Restore compatible database state from the verified snapshot if required. Verify ownership, outbox, queue, replay and API checks before reopening. Never blindly replay an uncertain operation.

**A05 engineering work.** Add a separately authorized operational provider path with model-specific token accounting, explicit quota and cost limits, remote privacy, tenant binding and durable run mapping. Prevent degraded stages from passing final acceptance. Validate actual tool requests through approved read-only test peers with grounding and malformed-output denial. Repeat end-to-end ingestion, shadow comparison, bilingual generation and authenticated browser testing. Complete release CI, image provenance, live dependency integration and rollback rehearsal. Keep B01 context and memory and B02 harness optimization separate.

## A05-RC checkpoint

Use the [selective Server 55 procedure](../../deployment/SERVER55_SOC_BUILD.md#a05-rc-selective-candidate) for the next authorized stage. The earlier host-only instructions remain evaluation procedures.

| Input | Reviewed identity |
| --- | --- |
| Both feature branches | feat/soc-hermes-runtime-foundation-v1 |
| SOC code at documentation freeze | f82012cf31645ed654a2abf2dfef2883dd2630f5 |
| SOC main merged at 76bdf008 | d9774c46d4e5fd9f2532288adc9e8279ca111268 |
| Hermes adapter release | dd914653bcf527d9e0739ff3efe8a017976fb8b1 |
| Upstream archive | v1.0.7 at 364f6582025d4c9c85690e1030924699f175b02d |
| Image identities | Record the full SOC checkout HEAD as AISOC_TAG, both SOC image IDs and the verified HERMES_BASE and SOC_ENGINE_IMAGE registry digests at build time |

The SOC release commit adds documentation to the code freeze. Check `git diff --exit-code f82012cf HEAD -- services scripts infra tests .env.example` before building from the release checkout. Protect any private environment and override files. No image digest was assigned during source qualification.

**Runtime selection.** Native remains the default. The existing explicit fixture context and local test model cannot authorize operational dispatch. The operational mode uses a separate allowlist of authenticated tenant workspaces, explicit workload routes, mandatory remote privacy and v2 discovery with provider set to soc. No TKG credentials or workspace bindings are inferred from that allowlist. Agents routes auto through the role-aware ChatOpenAI factory, plus summary and copilot through their existing chat-completions calls. API routes the api alert summary through its independent privacy boundary. Tenant model overrides, provider alias, credentials, destination and transport timeout stay in SOC. The SDK retry count for a delegated turn is zero. Coordinator graphs, planning, tool dispatch, streaming and remaining callers retain native execution and existing ownership controls.

SOC validates projected content and sends only a bounded V2 attempt. A disposable offline worker checks the assembled prompt and request limits. SOC receives the matched attempt ID, invokes the original client once and posts the protected result with usage. The final identity, text and usage must match before restoration. SOC keeps the original provider response for downstream accounting. Missing usage, non-stop finishes, extra tools, mismatched IDs and wrong capabilities fail closed. The internal two-connection exchange requires one engine instance. Its duplicate cache is process-local for 900 seconds. A new single-turn request receives fresh IDs. Loss after provider admission can leave a charge with no delivered result. Reconcile provider records before retry and verify that scenario during server acceptance. Do not infer durable exactly-once billing from this exchange.

The investigator retains public terminal states. A failed run can carry incomplete_evidence, degraded_investigation or context_bundle_unavailable. Stage errors, truncated or malformed responses, unavailable searches, partial history and generated fallback translations can no longer produce a clean completion. The coordinator rejects incomplete reports. Production Copilot returns an availability error instead of synthetic text. The alert explanation surface retains its explicit deterministic fallback indicator.

**Local evidence.** Focused passing cases counted once across incremental checks include 26 V2, 6 operational routing, 8 factory, 19 API privacy, 7 terminal status, 15 native and offline workflow, 6 SIEM, 1 TKG assessment recovery, 4 Server 55 argument and Compose, and 14 Hermes offline cases. The optional API fixture loopback was skipped and Hermes fixture workflow variants were excluded. Two separate operational loopback checks each used one real disposable worker and one mocked SOC completion, including the final bounded transport. Cross-repository contract comparison, Python parse checks, source hashes, stamp generation, shell syntax, merged network and selective build input checks passed. No paid provider, real model, image build, live database, authenticated UI, deployment or rollback was exercised. Server evidence remains mandatory.
