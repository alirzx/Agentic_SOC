# A05.1 and A05.2 execution coverage

The authority is [V2](../../../services/agents/app/runtime/engine/v2.py). Run `python scripts/check_engine_contract.py --hermes ../SOC_HermesAgent_engine` before building. All rows use soc.execution.v2. Native is the default. Hermes requires explicit per-service routes, approved workspace, matching role, required DLP and authenticated operational discovery. Each row identifies the original prompt and parser owner under services/agents/app or services/api/app. Prompts stay in SOC.

## Shared policy and evidence

One nonstreaming turn per attempt with no SDK or worker retry. The workflow retains its existing lower deadline, validation, explicit repair and loop limits. Default runtime timeout 240 s, ceiling 600 s. Projected privacy and task system messages precede the request. Only copilot accepts intermediate dialogue. Limit 3–13 messages, 524288 UTF-8 bytes combined. Output numbers are token ceilings. SOC checks returned identity, bounded text and accounting and restores authorized content. Structured means the caller retains its parser and any JSON object request. It does not imply a provider-enforced schema. No worker tools. The table names SOC-side tool activity where applicable. Otherwise the turn only transforms supplied context.

A means Agents profile/routing tests in test_operational_engine.py. B means API privacy boundary tests in test_privacy_llm_api_boundary.py. W denotes representative workflow coverage in test_engine_workflows.py including fixture turns and synthetic tools. R means an additional authenticated operational worker probe with one mocked SOC provider response. A and B alone do not prove complete prompts or endpoint execution.

|Profile|Provider role|Prompt owner and input|Output and SOC action|Evidence|
|---|---|---|---|---|
|summary|summary|api/explain.py, alert context|768 text explanation|A W|
|registry|triage|runtime/llm_agents/triage.py, registry evidence|768 structured triage|A W|
|auto|triage|agents/auto_triage_agent.py, alert|512 structured verdict|A W|
|specialist|investigation|legacy compatibility slot, no current distinct prompt|768 structured|A|
|identity|investigation|agents/identity_agent.py, identity evidence|768 structured verdict|A W R|
|cloud|investigation|agents/cloud_agent.py, cloud evidence|768 structured verdict|A W|
|phishing|investigation|agents/phishing_agent.py, message evidence|768 structured verdict|A W|
|insider|investigation|agents/insider_threat_agent.py, insider signals|768 structured verdict|A W|
|investigation|investigation|runtime/llm_agents/investigation.py, selected evidence and claims|1024 structured step, authorized tool dispatch and repair|A W|
|planner|recon|integrations/tkg/recon.py, history and graph evidence|2048 structured plan, scoped resolution, neighbors and timeline|A W R|
|assessment|recon|investigator/recon_agent.py, gathered evidence|4096 structured assessment|A W|
|siem|investigation|investigator/siem_agent.py, case and previous observations|900 structured plan, SOC SIEM execution|A W|
|forensic|investigation|investigator/forensic_agent.py, case evidence|8192 structured findings|A W|
|advisory|investigation|investigator/responder_agent.py, findings|8192 structured advice, no direct action|A W|
|report|report|investigator/report_writer_agent.py, validated findings|16384 text report|A W R|
|persian|report|investigator/persian_report.py, source report|16384 text translation|A W|
|copilot|copilot|api/copilot.py, approved dialogue and context|2200 conversation|A W R|
|contextual|copilot|api/contextual.py, selected context|2200 text, nonstreaming only|A W|
|nl|nl|nl_query/translator.py and playbook/nl_drafter.py, user intent|2048 text parsed by translator or drafter|A|
|api|summary|services/alert_explain.py, alert details|2048 text explanation|B|
|api_phishing|investigation|api/v1/endpoints/phishing.py, message|2048 structured assessment|B|
|api_translation|nl|api/v1/endpoints/translation.py, source content|4096 structured translation|B|
|api_detection|nl|api/v1/endpoints/nl_detection.py, detection intent|4096 structured draft|B R|
|api_hunt|nl|api/v1/endpoints/hunts.py, hunt intent|4096 structured hunt|B|
|api_nl|nl|api/v1/endpoints/nl_query.py, query intent|2048 structured query|B|
|api_detection_loop|nl|api/v1/endpoints/detection_loop.py, detection feedback|4096 structured iteration|B|
|api_knowledge|nl|api/v1/endpoints/knowledge_base.py, knowledge context|2048 text answer|B|

Investigation retains its 12 iteration, 15 LLM, 20 tool and 90 s bounds. Standard Recon allows 8 iterations and 12 tools, deep_case 11 and 15. The coordinator and alert/case graphs retain stage ordering, lease checks and publication. They have no independent model prompt. TriageRuntimeAgent and InvestigationRuntimeAgent own the first two registry model roles. ThreatIntelRuntimeAgent uses authorized enrichment, CorrelationRuntimeAgent correlates evidence, DecisionAgent makes the policy decision, ResponseAgent applies dry-run and approval rules, ValidationAgent checks results and ReportAgent assembles output. These six deterministic registry agents have no provider, model budget or streaming requirement. Investigator report generation is separate.

Contextual NDJSON streaming stays native. Provider tool schemas, reasoning effort and arbitrary structured schemas have no qualified Hermes path. Embeddings remain independent. Do not retry an uncertain provider outcome or switch to native mid-attempt. Stop publication and reconcile durable state and provider accounting first. Process-local duplicate suppression does not guarantee exactly-once billing after a crash.
