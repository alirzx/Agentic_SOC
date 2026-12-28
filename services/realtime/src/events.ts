export type AgentEvent = {
  type: 'agent.event';
  run_id: string;
  kind: string;
  agent: string;
  summary?: string;
  data: Record<string, unknown> | null;
  timestamp: string;
};

export type AgentEventInput = {
  tenant_id?: string;
  run_id: string;
  kind: string;
  agent: string;
  summary?: string;
  data?: Record<string, unknown> | null;
};

export function buildAgentEvent(input: AgentEventInput): AgentEvent {
  return {
    type: 'agent.event',
    run_id: input.run_id,
    kind: input.kind,
    agent: input.agent,
    summary: input.summary,
    data: input.data ?? null,
    timestamp: new Date().toISOString(),
  };
}
