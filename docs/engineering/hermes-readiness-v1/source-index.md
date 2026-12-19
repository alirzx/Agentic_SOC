# Static source index

Baseline scan covered 2642 tracked source files (1146 non-test/non-plans Python files). Python AST matching uses call expression names; indirect dynamic dispatch and provider SDK internals require manual qualification. Historical plans and tests excluded from call-site counts. No execution or payloads collected. The links use the audit tree source paths.

## Candidate service/package invocation sites (44)

| Source | Enclosing symbol | Call expression |
|---|---|---|
| [services/agents/app/agents/auto_triage_agent.py:262](../../../services/agents/app/agents/auto_triage_agent.py#L262) | run_auto_triage | safe_ainvoke |
| [services/agents/app/agents/cloud_agent.py:206](../../../services/agents/app/agents/cloud_agent.py#L206) | run_cloud | safe_ainvoke |
| [services/agents/app/agents/identity_agent.py:201](../../../services/agents/app/agents/identity_agent.py#L201) | run_identity | safe_ainvoke |
| [services/agents/app/agents/insider_threat_agent.py:224](../../../services/agents/app/agents/insider_threat_agent.py#L224) | run_insider_threat | safe_ainvoke |
| [services/agents/app/agents/phishing_agent.py:193](../../../services/agents/app/agents/phishing_agent.py#L193) | run_phishing | safe_ainvoke |
| [services/agents/app/agents/tool_loop.py:50](../../../services/agents/app/agents/tool_loop.py#L50) | run_with_tools | safe_ainvoke |
| [services/agents/app/api/contextual.py:403](../../../services/agents/app/api/contextual.py#L403) | _call_llm | safe_ainvoke |
| [services/agents/app/api/contextual.py:430](../../../services/agents/app/api/contextual.py#L430) | _stream_llm | safe_astream |
| [services/agents/app/api/copilot.py:220](../../../services/agents/app/api/copilot.py#L220) | _get_openai_reply | safe_chat_completions_request |
| [services/agents/app/api/explain.py:619](../../../services/agents/app/api/explain.py#L619) | _llm_summary | safe_chat_completions_request |
| [services/agents/app/graph/runner.py:145](../../../services/agents/app/graph/runner.py#L145) | _run | graph.astream |
| [services/agents/app/integrations/tkg/recon.py:371](../../../services/agents/app/integrations/tkg/recon.py#L371) | choose | safe_ainvoke |
| [services/agents/app/investigator/forensic_agent.py:116](../../../services/agents/app/investigator/forensic_agent.py#L116) | _llm_forensic | safe_ainvoke |
| [services/agents/app/investigator/orchestrator.py:272](../../../services/agents/app/investigator/orchestrator.py#L272) | InvestigatorOrchestrator.run | self._graph.ainvoke |
| [services/agents/app/investigator/orchestrator.py:417](../../../services/agents/app/investigator/orchestrator.py#L417) | InvestigatorOrchestrator.stream | self._graph.astream |
| [services/agents/app/investigator/persian_report.py:135](../../../services/agents/app/investigator/persian_report.py#L135) | write_persian_soc_report | safe_ainvoke |
| [services/agents/app/investigator/recon_agent.py:118](../../../services/agents/app/investigator/recon_agent.py#L118) | _llm_recon | safe_ainvoke |
| [services/agents/app/investigator/recon_agent.py:120](../../../services/agents/app/investigator/recon_agent.py#L120) | _llm_recon | safe_ainvoke |
| [services/agents/app/investigator/report_writer_agent.py:214](../../../services/agents/app/investigator/report_writer_agent.py#L214) | run_report_writer | safe_ainvoke |
| [services/agents/app/investigator/responder_agent.py:130](../../../services/agents/app/investigator/responder_agent.py#L130) | _llm_responder | safe_ainvoke |
| [services/agents/app/investigator/siem_agent.py:208](../../../services/agents/app/investigator/siem_agent.py#L208) | _propose_searches | safe_ainvoke |
| [services/agents/app/llm/contract.py:545](../../../services/agents/app/llm/contract.py#L545) | safe_ainvoke | llm.ainvoke |
| [services/agents/app/llm/contract.py:594](../../../services/agents/app/llm/contract.py#L594) | safe_astream | llm.astream |
| [services/agents/app/llm/contract.py:630](../../../services/agents/app/llm/contract.py#L630) | safe_astream | llm.astream |
| [services/agents/app/llm/contract.py:669](../../../services/agents/app/llm/contract.py#L669) | make_safe_chat_model._ContractGuardedChatModel.ainvoke | safe_ainvoke |
| [services/agents/app/llm/contract.py:672](../../../services/agents/app/llm/contract.py#L672) | make_safe_chat_model._ContractGuardedChatModel.astream | safe_astream |
| [services/agents/app/nl_query/translator.py:924](../../../services/agents/app/nl_query/translator.py#L924) | enhance_with_llm | safe_chat_completions_request |
| [services/agents/app/playbook/nl_drafter.py:637](../../../services/agents/app/playbook/nl_drafter.py#L637) | _llm_draft | safe_ainvoke |
| [services/agents/app/runtime/llm_agents/structured_step.py:73](../../../services/agents/app/runtime/llm_agents/structured_step.py#L73) | invoke_investigation_step | safe_ainvoke |
| [services/agents/app/runtime/llm_agents/structured_step.py:106](../../../services/agents/app/runtime/llm_agents/structured_step.py#L106) | invoke_investigation_step | safe_ainvoke |
| [services/agents/app/runtime/llm_agents/triage.py:84](../../../services/agents/app/runtime/llm_agents/triage.py#L84) | run_llm_triage | safe_ainvoke |
| [services/agents/app/tools/mitre_full.py:408](../../../services/agents/app/tools/mitre_full.py#L408) | embed_techniques_into_qdrant | oai.embeddings.create |
| [services/agents/app/tools/mitre_full.py:474](../../../services/agents/app/tools/mitre_full.py#L474) | semantic_technique_search | oai.embeddings.create |
| [services/agents/scripts/check_protected_llm_flow.py:33](../../../services/agents/scripts/check_protected_llm_flow.py#L33) | verify | safe_ainvoke |
| [services/api/app/_vendor/nl_query/translator.py:924](../../../services/api/app/_vendor/nl_query/translator.py#L924) | enhance_with_llm | safe_chat_completions_request |
| [services/api/app/api/v1/endpoints/detection_loop.py:117](../../../services/api/app/api/v1/endpoints/detection_loop.py#L117) | _llm_draft_sigma | safe_chat_post |
| [services/api/app/api/v1/endpoints/hunts.py:153](../../../services/api/app/api/v1/endpoints/hunts.py#L153) | _generate_queries | safe_chat_post |
| [services/api/app/api/v1/endpoints/knowledge_base.py:126](../../../services/api/app/api/v1/endpoints/knowledge_base.py#L126) | _synthesise | safe_chat_post |
| [services/api/app/api/v1/endpoints/nl_detection.py:149](../../../services/api/app/api/v1/endpoints/nl_detection.py#L149) | _llm_translate | safe_chat_post |
| [services/api/app/api/v1/endpoints/nl_query.py:247](../../../services/api/app/api/v1/endpoints/nl_query.py#L247) | _enhance_via_api_privacy | safe_chat_post |
| [services/api/app/api/v1/endpoints/phishing.py:109](../../../services/api/app/api/v1/endpoints/phishing.py#L109) | _triage | safe_chat_post |
| [services/api/app/api/v1/endpoints/translation.py:128](../../../services/api/app/api/v1/endpoints/translation.py#L128) | _llm_translate | safe_chat_post |
| [services/api/app/services/alert_explain.py:758](../../../services/api/app/services/alert_explain.py#L758) | _call_llm_for_summary | safe_chat_post |
| [services/api/app/services/tkg_evaluation/judge.py:120](../../../services/api/app/services/tkg_evaluation/judge.py#L120) | judge | call_llm |

## Factory, configuration and other call candidates

| Source | Enclosing symbol | Call expression |
|---|---|---|
| [services/agents/app/agents/auto_triage_agent.py:258](../../../services/agents/app/agents/auto_triage_agent.py#L258) | run_auto_triage | make_chat_model |
| [services/agents/app/agents/cloud_agent.py:202](../../../services/agents/app/agents/cloud_agent.py#L202) | run_cloud | make_chat_model |
| [services/agents/app/agents/identity_agent.py:197](../../../services/agents/app/agents/identity_agent.py#L197) | run_identity | make_chat_model |
| [services/agents/app/agents/insider_threat_agent.py:220](../../../services/agents/app/agents/insider_threat_agent.py#L220) | run_insider_threat | make_chat_model |
| [services/agents/app/agents/phishing_agent.py:189](../../../services/agents/app/agents/phishing_agent.py#L189) | run_phishing | make_chat_model |
| [services/agents/app/agents/tool_loop.py:44](../../../services/agents/app/agents/tool_loop.py#L44) | run_with_tools | protect_model_options |
| [services/agents/app/api/contextual.py:402](../../../services/agents/app/api/contextual.py#L402) | _call_llm | make_chat_model |
| [services/agents/app/api/contextual.py:429](../../../services/agents/app/api/contextual.py#L429) | _stream_llm | make_chat_model |
| [services/agents/app/integrations/tkg/recon.py:367](../../../services/agents/app/integrations/tkg/recon.py#L367) | choose | make_chat_model |
| [services/agents/app/investigator/forensic_agent.py:65](../../../services/agents/app/investigator/forensic_agent.py#L65) | _llm_forensic | make_chat_model |
| [services/agents/app/investigator/persian_report.py:130](../../../services/agents/app/investigator/persian_report.py#L130) | write_persian_soc_report | make_chat_model |
| [services/agents/app/investigator/recon_agent.py:69](../../../services/agents/app/investigator/recon_agent.py#L69) | _llm_recon | make_chat_model |
| [services/agents/app/investigator/report_writer_agent.py:213](../../../services/agents/app/investigator/report_writer_agent.py#L213) | run_report_writer | make_chat_model |
| [services/agents/app/investigator/responder_agent.py:68](../../../services/agents/app/investigator/responder_agent.py#L68) | _llm_responder | make_chat_model |
| [services/agents/app/investigator/siem_agent.py:185](../../../services/agents/app/investigator/siem_agent.py#L185) | _propose_searches | make_chat_model |
| [services/agents/app/playbook/nl_drafter.py:612](../../../services/agents/app/playbook/nl_drafter.py#L612) | _llm_factory | make_chat_model |
| [services/agents/app/runtime/llm_agents/investigation.py:102](../../../services/agents/app/runtime/llm_agents/investigation.py#L102) | run_llm_investigation | make_chat_model |
| [services/agents/app/runtime/llm_agents/triage.py:79](../../../services/agents/app/runtime/llm_agents/triage.py#L79) | run_llm_triage | make_chat_model |
| [services/agents/app/runtime/llm_gateway.py:25](../../../services/agents/app/runtime/llm_gateway.py#L25) | LLMGateway.make_model | make_chat_model |

## Non-Python provider candidates

| Source | Candidate |
|---|---|
| [packages/aisoc-lite/src/llm.ts:60](../../../packages/aisoc-lite/src/llm.ts#L60) | provider request or URL reference |
| [packages/aisoc-lite/src/llm.ts:81](../../../packages/aisoc-lite/src/llm.ts#L81) | provider request or URL reference |

## Registered HTTP/WebSocket entry decorators

| Source | Symbol | Method | Relative route |
|---|---|---|---|
| [services/agents/app/api/alert_investigate.py:247](../../../services/agents/app/api/alert_investigate.py#L247) | investigate_alert | post | /investigate |
| [services/agents/app/api/alert_investigate.py:338](../../../services/agents/app/api/alert_investigate.py#L338) | get_alert_investigation | get | /investigations/{run_id} |
| [services/agents/app/api/alert_investigate.py:413](../../../services/agents/app/api/alert_investigate.py#L413) | llm_status | get | /llm-status |
| [services/agents/app/api/contextual.py:459](../../../services/agents/app/api/contextual.py#L459) | list_actions | get | /actions |
| [services/agents/app/api/contextual.py:470](../../../services/agents/app/api/contextual.py#L470) | run_action | post | /action |
| [services/agents/app/api/contextual.py:532](../../../services/agents/app/api/contextual.py#L532) | run_action_stream | post | /action/stream |
| [services/agents/app/api/copilot.py:239](../../../services/agents/app/api/copilot.py#L239) | list_conversations | get | /conversations |
| [services/agents/app/api/copilot.py:260](../../../services/agents/app/api/copilot.py#L260) | get_conversation | get | /conversations/{conversation_id} |
| [services/agents/app/api/copilot.py:285](../../../services/agents/app/api/copilot.py#L285) | chat | post | /chat |
| [services/agents/app/api/copilot.py:331](../../../services/agents/app/api/copilot.py#L331) | chat_stream | post | /chat/stream |
| [services/agents/app/api/explain.py:708](../../../services/agents/app/api/explain.py#L708) | explain | post | /explain |
| [services/agents/app/api/hunt_search.py:141](../../../services/agents/app/api/hunt_search.py#L141) | hunt_search | post | /search |
| [services/agents/app/api/hunt_search.py:159](../../../services/agents/app/api/hunt_search.py#L159) | list_saved_searches | get | /saved |
| [services/agents/app/api/hunt_search.py:165](../../../services/agents/app/api/hunt_search.py#L165) | save_search | post | /saved |
| [services/agents/app/api/hunt_search.py:179](../../../services/agents/app/api/hunt_search.py#L179) | delete_saved_search | delete | /saved/{search_id} |
| [services/agents/app/api/hunts.py:68](../../../services/agents/app/api/hunts.py#L68) | list_hunts | get |  |
| [services/agents/app/api/hunts.py:74](../../../services/agents/app/api/hunts.py#L74) | get_hunt | get | /{hunt_id} |
| [services/agents/app/api/hunts.py:83](../../../services/agents/app/api/hunts.py#L83) | reload_hunts | post | /reload |
| [services/agents/app/api/hunts.py:96](../../../services/agents/app/api/hunts.py#L96) | run_hunt | post | /{hunt_id}/run |
| [services/agents/app/api/hunts.py:110](../../../services/agents/app/api/hunts.py#L110) | list_runs | get | /runs |
| [services/agents/app/api/hunts.py:117](../../../services/agents/app/api/hunts.py#L117) | list_findings | get | /findings |
| [services/agents/app/api/investigate.py:269](../../../services/agents/app/api/investigate.py#L269) | launch_investigation | post | /cases/{case_id}/investigate |
| [services/agents/app/api/investigate.py:323](../../../services/agents/app/api/investigate.py#L323) | cancel_investigation | post | /investigations/{run_id}/cancel |
| [services/agents/app/api/investigate.py:374](../../../services/agents/app/api/investigate.py#L374) | get_investigation | get | /investigations/{run_id} |
| [services/agents/app/api/investigate.py:385](../../../services/agents/app/api/investigate.py#L385) | get_report_md | get | /investigations/{run_id}/report.md |
| [services/agents/app/api/investigate.py:409](../../../services/agents/app/api/investigate.py#L409) | generate_report_fa | post | /investigations/{run_id}/report.fa |
| [services/agents/app/api/investigate.py:492](../../../services/agents/app/api/investigate.py#L492) | get_report_html | get | /investigations/{run_id}/report.html |
| [services/agents/app/api/investigate.py:502](../../../services/agents/app/api/investigate.py#L502) | get_report_pdf | get | /investigations/{run_id}/report.pdf |
| [services/agents/app/api/investigate.py:535](../../../services/agents/app/api/investigate.py#L535) | stream_investigation | websocket | /investigations/{run_id}/stream |
| [services/agents/app/api/outcomes.py:34](../../../services/agents/app/api/outcomes.py#L34) | post_outcome_feedback | post | /feedback |
| [services/agents/app/api/playbooks.py:76](../../../services/agents/app/api/playbooks.py#L76) | draft_playbook_from_nl | post | /draft-from-nl |
| [services/agents/app/api/playbooks.py:136](../../../services/agents/app/api/playbooks.py#L136) | list_playbooks | get |  |
| [services/agents/app/api/playbooks.py:142](../../../services/agents/app/api/playbooks.py#L142) | create_playbook | post |  |
| [services/agents/app/api/playbooks.py:155](../../../services/agents/app/api/playbooks.py#L155) | list_runs | get | /runs |
| [services/agents/app/api/playbooks.py:185](../../../services/agents/app/api/playbooks.py#L185) | get_run | get | /runs/{run_id} |
| [services/agents/app/api/playbooks.py:211](../../../services/agents/app/api/playbooks.py#L211) | resume_run_endpoint | post | /runs/{run_id}/resume |
| [services/agents/app/api/playbooks.py:275](../../../services/agents/app/api/playbooks.py#L275) | get_playbook | get | /{playbook_id} |
| [services/agents/app/api/playbooks.py:284](../../../services/agents/app/api/playbooks.py#L284) | update_playbook | put | /{playbook_id} |
| [services/agents/app/api/playbooks.py:293](../../../services/agents/app/api/playbooks.py#L293) | delete_playbook | delete | /{playbook_id} |
| [services/agents/app/api/playbooks.py:318](../../../services/agents/app/api/playbooks.py#L318) | run_playbook | post | /{playbook_id}/run |
| [services/agents/app/api/router.py:61](../../../services/agents/app/api/router.py#L61) | start_investigation | post | /investigations |
| [services/agents/app/api/router.py:93](../../../services/agents/app/api/router.py#L93) | get_investigation | get | /investigations/{run_id} |
| [services/agents/app/api/router.py:113](../../../services/agents/app/api/router.py#L113) | health | get | /health |
| [services/agents/app/api/siem_inventory.py:29](../../../services/agents/app/api/siem_inventory.py#L29) | get_inventory | get |  |
| [services/agents/app/api/siem_inventory.py:40](../../../services/agents/app/api/siem_inventory.py#L40) | refresh_inventory | post | /refresh |
| [services/agents/app/api/triage.py:265](../../../services/agents/app/api/triage.py#L265) | launch_triage | post | /cases/{case_id}/triage |
| [services/agents/app/api/triage.py:330](../../../services/agents/app/api/triage.py#L330) | get_triage | get | /triage/{run_id} |
| [services/api/app/api/v1/endpoints/agents.py:335](../../../services/api/app/api/v1/endpoints/agents.py#L335) | list_agent_tools | get | /tools |
| [services/api/app/api/v1/endpoints/agents.py:414](../../../services/api/app/api/v1/endpoints/agents.py#L414) | investigate_alert | post | /investigate |
| [services/api/app/api/v1/endpoints/agents.py:514](../../../services/api/app/api/v1/endpoints/agents.py#L514) | get_alert_investigation | get | /investigations/{run_id} |
| [services/api/app/api/v1/endpoints/agents.py:565](../../../services/api/app/api/v1/endpoints/agents.py#L565) | cancel_investigation | post | /investigations/{run_id}/cancel |
| [services/api/app/api/v1/endpoints/investigations.py:294](../../../services/api/app/api/v1/endpoints/investigations.py#L294) | list_runs | get |  |
| [services/api/app/api/v1/endpoints/investigations.py:319](../../../services/api/app/api/v1/endpoints/investigations.py#L319) | aggregate_costs | get | /costs/aggregate |
| [services/api/app/api/v1/endpoints/investigations.py:387](../../../services/api/app/api/v1/endpoints/investigations.py#L387) | get_run | get | /{run_id} |
| [services/api/app/api/v1/endpoints/investigations.py:417](../../../services/api/app/api/v1/endpoints/investigations.py#L417) | list_events | get | /{run_id}/events |
| [services/api/app/api/v1/endpoints/investigations.py:456](../../../services/api/app/api/v1/endpoints/investigations.py#L456) | replay_run | get | /{run_id}/replay |
| [services/api/app/api/v1/endpoints/investigations.py:479](../../../services/api/app/api/v1/endpoints/investigations.py#L479) | explain_step | get | /{run_id}/explain |
| [services/api/app/api/v1/endpoints/investigations.py:593](../../../services/api/app/api/v1/endpoints/investigations.py#L593) | list_artifacts | get | /{run_id}/artifacts |
| [services/api/app/api/v1/endpoints/investigations.py:615](../../../services/api/app/api/v1/endpoints/investigations.py#L615) | get_artifact | get | /{run_id}/artifacts/{artifact_id} |
| [services/api/app/api/v1/endpoints/investigations.py:781](../../../services/api/app/api/v1/endpoints/investigations.py#L781) | get_timeline | get | /{run_id}/timeline |
| [services/api/app/api/v1/endpoints/investigations.py:909](../../../services/api/app/api/v1/endpoints/investigations.py#L909) | close_investigation | post | /{run_id}/close |
| [services/api/app/api/v1/endpoints/investigations.py:960](../../../services/api/app/api/v1/endpoints/investigations.py#L960) | export_summary_pdf | get | /{run_id}/summary.pdf |

## Static literal prompt size baseline

Unicode character and UTF-8 byte lengths are directly measured from source literals and files. Counts exclude dynamic context, tool definitions, message framing, privacy encoding and provider-tokenizer overhead. Bytes are not provider tokens.

| Source | Prompt | Characters | UTF-8 bytes |
|---|---|---|---|
| [services/agents/app/agents/auto_triage_agent.py:101](../../../services/agents/app/agents/auto_triage_agent.py#L101) | _SYSTEM_PROMPT | 3894 | 3922 |
| [services/agents/app/agents/cloud_agent.py:28](../../../services/agents/app/agents/cloud_agent.py#L28) | _SYSTEM_PROMPT | 1482 | 1494 |
| [services/agents/app/agents/identity_agent.py:27](../../../services/agents/app/agents/identity_agent.py#L27) | _SYSTEM_PROMPT | 1395 | 1407 |
| [services/agents/app/agents/insider_threat_agent.py:28](../../../services/agents/app/agents/insider_threat_agent.py#L28) | _SYSTEM_PROMPT | 1678 | 1692 |
| [services/agents/app/agents/phishing_agent.py:28](../../../services/agents/app/agents/phishing_agent.py#L28) | _SYSTEM_PROMPT | 1064 | 1076 |
| [services/agents/app/investigator/forensic_agent.py:38](../../../services/agents/app/investigator/forensic_agent.py#L38) | _SYSTEM_PROMPT | 1228 | 1238 |
| [services/agents/app/investigator/persian_report.py:22](../../../services/agents/app/investigator/persian_report.py#L22) | _PERSIAN_SYSTEM_PROMPT | 1624 | 2748 |
| [services/agents/app/investigator/prompts/recon/CASE_INVESTIGATION.md:1](../../../services/agents/app/investigator/prompts/recon/CASE_INVESTIGATION.md#L1) | CASE_INVESTIGATION | 1401 | 1401 |
| [services/agents/app/investigator/prompts/recon/EVIDENCE_POLICY.md:1](../../../services/agents/app/investigator/prompts/recon/EVIDENCE_POLICY.md#L1) | EVIDENCE_POLICY | 2491 | 2491 |
| [services/agents/app/investigator/prompts/recon/FINAL_ASSESSMENT.md:1](../../../services/agents/app/investigator/prompts/recon/FINAL_ASSESSMENT.md#L1) | FINAL_ASSESSMENT | 1593 | 1593 |
| [services/agents/app/investigator/prompts/recon/PLANNER.md:1](../../../services/agents/app/investigator/prompts/recon/PLANNER.md#L1) | PLANNER | 3565 | 3565 |
| [services/agents/app/investigator/prompts/recon/SYSTEM.md:1](../../../services/agents/app/investigator/prompts/recon/SYSTEM.md#L1) | SYSTEM | 1496 | 1496 |
| [services/agents/app/investigator/prompts/recon/TOOL_GUIDE.md:1](../../../services/agents/app/investigator/prompts/recon/TOOL_GUIDE.md#L1) | TOOL_GUIDE | 2557 | 2557 |
| [services/agents/app/investigator/recon_agent.py:33](../../../services/agents/app/investigator/recon_agent.py#L33) | _SYSTEM_PROMPT | 899 | 899 |
| [services/agents/app/investigator/report_writer_agent.py:41](../../../services/agents/app/investigator/report_writer_agent.py#L41) | _SYSTEM_PROMPT | 876 | 880 |
| [services/agents/app/investigator/responder_agent.py:37](../../../services/agents/app/investigator/responder_agent.py#L37) | _SYSTEM_PROMPT | 1261 | 1265 |
| [services/agents/app/investigator/siem_agent.py:36](../../../services/agents/app/investigator/siem_agent.py#L36) | _SYSTEM_PROMPT | 916 | 916 |
| [services/agents/app/playbook/nl_drafter.py:562](../../../services/agents/app/playbook/nl_drafter.py#L562) | _SYSTEM_PROMPT | 1494 | 1498 |
| [services/agents/app/runtime/llm_agents/prompts.py:12](../../../services/agents/app/runtime/llm_agents/prompts.py#L12) | TRIAGE_SYSTEM_PROMPT | 948 | 948 |
| [services/agents/app/runtime/llm_agents/prompts.py:36](../../../services/agents/app/runtime/llm_agents/prompts.py#L36) | INVESTIGATION_SYSTEM_PROMPT | 3100 | 3104 |
| [services/agents/app/runtime/llm_agents/prompts.py:95](../../../services/agents/app/runtime/llm_agents/prompts.py#L95) | INVESTIGATION_REPAIR_PROMPT | 325 | 325 |

## Parse exceptions

None.
