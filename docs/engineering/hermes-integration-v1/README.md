[A04 qualification and agent matrix](A04.md) · [Build, configuration and rollback](A04-operations.md)

[A03 checkpoint](A03.md) · [Local acceptance and image register](A03-acceptance.md)

[A02 checkpoint](A02.md) · [Invocation matrix](A02-invocations.md) · [Acceptance and build](A02-acceptance.md)

# A01 decision · 2026-12-20

SOC owns prompt assembly, identity, authorization, privacy, admission, validation and persistence. The engine executes a single bounded turn. Native remains the default. The integration point is the Agents safe_ainvoke model parameter, after encoding and before decoding. The engine receives protected text only. Core API safe_chat_post, model pins, Coordinator leases, Recon, and operational routing remain independent.

The pinned API builds a server agent with platform tools, session storage, memory and optional fallback. A chat-compatible response cannot demonstrate one protected attempt. Use original discovery and authentication with a dedicated fixture-only turn on the same adapter. No generic proxy, credential forwarding, automatic failover or production selection.

The authoritative contract is services/agents/app/runtime/engine/contract.py. Its frozen v1 profiles bind mode, role and finite ceilings. Structured means SOC validation after decoding. Model-controlled tools, provider URLs, session identifiers and arbitrary model options have no request fields. Native attempts count protected invocations, including possible cache hits. SDK-internal retries are opaque. Missing token counts mean unknown.

## Interface and limits

The default operational path still uses make_chat_model and safe_ainvoke. Only runtime/evaluation/engine.py selects AISOC_EVAL_BACKEND. The test lane requires AISOC_ENV=test, local privacy and the fixed synthetic tenant. The native evaluator requires an injected fixture factory to avoid live credentials. Hermes requires an explicit hermes selection and a service key file. Removing the selection restores native. There is no replay on failure.

| Profile | Mode | Role | Calls | Tools |
| --- | --- | --- | --- | --- |
| soc-single-pass | single_pass | summary | 1 | none |
| soc-structured | structured | triage | 1 | none |
| soc-shadow | structured | triage | 1 | none |
| soc-report | single_pass | report | 1 | none |
| soc-tool-test | bounded_tool_test | summary | 2 | one test.echo |

All profiles use temperature zero, 1–768 requested output tokens and a relative deadline of 1–60000 ms (default 30000). Fixed fixture usage is artificial, 10 input and 2 output tokens per attempt. It does not measure tokenization, cost or model quality. Model names are fixture- plus logical role. SOC creates UUID run and correlation IDs. Two caller messages become three after DLP. The worker joins guidance and system text with two newlines and checks the final model-visible order and values. This preserves order, not separate system-message boundaries. No arbitrary generation fields, native response_format, model selection by URL, retry, durable conversation, remote tools, compression or long-running mode.

The adapter checks bearer discovery before POST /v1/soc/execute and sends the remaining timeout. It caps response bytes, verifies echoed IDs, contract, model, state and usage, then returns an AIMessage for local decoding. Errors have bounded categories. A transport failure can leave usage unknown. Cancellation propagates and the service kills its child on timeout or handler cancellation. One service slot rejects overlap with 429. Native SDK retries and cache behavior remain native. A caller requesting per-call admission cannot use the two-call tool fixture. SOC cannot approve the second request inside a live Hermes loop yet.

## Ownership and scope

The evaluator uses summary.system v1, a fixed synthetic objective and the real registry run_llm_triage prompt, nonce, TriageResult and finding generation. Only a fixture shadow context can inject the backend. The evaluator does not persist alerts or invoke a real tool registry. Existing operational retry handling stays in _native_triage. Investigation structured_step still owns its one repair and was not migrated. The report role is exercised independently of Report Writer. Its output limit and domain schema, Forensic, Auto Triage, full ShadowService persistence and the Investigator harness remain outside this lane.

SOC canonical tenant binding occurs in privacy_context and safe_ainvoke. Test cases check pseudonymized HTTP input, local restoration, missing guidance, wrong tenant and admission denial. No workspace credentials, tenant IDs or evidence fields are part of the wire model. Free text still needs DLP. A test tenant and environment flag cannot prove the provenance of arbitrary text. Restrict entry to the fixed fixture. No operational routing without workspace authorization, remote DLP validation on every attempt, tool-result projection, auxiliary-call interception, budget reconciliation and verified isolation. A Python audit hook is defense in depth. Container network isolation remains untested.

See [pinned API review](compatibility.md) and [reproduction and deployment](validation.md).
