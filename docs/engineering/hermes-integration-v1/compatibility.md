# Upstream compatibility

SOC baseline 77c88a8c54e766d4b2150caecee264272a760bab. Hermes v1.0.7 at 364f6582025d4c9c85690e1030924699f175b02d. Health returned 1.0.7 while pyproject.toml reports 1.0.6. Verify commit provenance. No tag upgrades or upstream edits.

## Original route matrix

APIServerAdapter in gateway/platforms/api_server.py registers routes via _http_route_table. With a configured key, health is public. Other listed endpoints rejected anonymous requests in original-handler tests with aiohttp request doubles. Authenticated discovery also ran over loopback except toolsets, checked in-process only.

| Method and path | Pinned semantics | A01 disposition |
| --- | --- | --- |
| GET /health | _handle_health L2213 returns status, platform, version | Original handler |
| GET /health/detailed | L2218 process and gateway snapshot | Original handler, restricted |
| GET /v1/models | L2263 primary virtual model and aliases | Original list, not provider authorization |
| GET /v1/capabilities | L2300 auth, server-side tools and features | Original auth and discovery with features and endpoints narrowed |
| GET /v1/toolsets | L2340 configured and enabled platform tools | Handler 200 with key, unpublished |
| POST /v1/chat/completions | api_server_openai_routes.py L888 messages, stream, derived history, session key and ID, choices, finish reason, usage | Empty JSON 400, not routed |
| POST /v1/responses | Same file L1386 input, instructions, previous_response_id, streaming, output and usage | Empty JSON 400, not routed |
| POST /v1/runs | api_server_runs.py L805 input, session_id, chained history, Idempotency-Key, immediate run ID | Empty JSON 400, not routed |
| GET /v1/runs/{run_id} | L1287 owned status, status grant | Auth rejection only |
| GET /v1/runs/{run_id}/events | L1294 scoped lifecycle stream, ownership check | Auth rejection only |
| POST /v1/runs/{run_id}/stop | L1546 stop grant, terminal status or interruption, inactive 409 | Auth rejection only |

The native server uses _check_auth L1383, shared admission via _admit_api_agent_request and _resolve_max_concurrent_runs L1184 (default 10, zero disables, saturation 429, draining 503). Profile and room grants have additional scope. No successful stock chat, Responses, SSE, idempotency, run stop, timeout or token reconciliation claim. Session polling is not a request deadline.

api_server_request_options.py resolves provider, optional bare model passthrough, reasoning and service tier. _runtime_options_from_model_options L1794 and _create_agent L2134 do not guarantee arbitrary OpenAI options. _create_agent supplies an ephemeral prompt, platform tools, session store, memory checkout and possible fallback. Generic compatibility cannot guarantee prompt or attempt fidelity.

## Execution evidence

run_agent.py AIAgent L238 delegates to agent/agent_init.py init_agent L1995, _load_tools L967 and _init_memory L1112. The product subclass skips memory, background review and context files, supplies no enabled toolsets, disables compression and intercepts both sync and streaming provider methods. The original conversation_loop.run_conversation L1802 owns the loop. turn_context.build_turn_context L1267 and turn_api_call.perform_api_call L73 assemble and dispatch attempts. turn_api_error.handle_api_error L56 handles recovery. Fixture policy stops additional calls. turn_tool_round.run_tool_round L50 and AIAgent._execute_tool_calls L1371 dispatch the registered fixture via tools/registry.py. A second synthetic response requires the actual tool result. The SDK response object is synthetic. No external provider adapter was qualified.

Recheck private overrides on every upgrade. Review gateway, agent, provider profiles, tool discovery, session storage, plugins and the lock together. Retain the upstream MIT license. Keep execution code and generated graph data separate.
