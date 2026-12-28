import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildAgentEvent } from '../src/events';

test('agent event keeps the same payload shape for WebSocket and SSE', () => {
  const event = buildAgentEvent({
    tenant_id: 'tenant-a',
    run_id: 'run-1',
    kind: 'recon',
    agent: 'Investigator',
    summary: 'step complete',
    data: { stage: 'recon', count: 2 },
  });

  assert.equal(event.type, 'agent.event');
  assert.equal(event.run_id, 'run-1');
  assert.equal(event.kind, 'recon');
  assert.equal(event.agent, 'Investigator');
  assert.equal(event.summary, 'step complete');
  assert.deepEqual(event.data, { stage: 'recon', count: 2 });
  assert.ok(Number.isFinite(Date.parse(event.timestamp)));
  assert.deepEqual(JSON.parse(JSON.stringify(event)), {
    type: 'agent.event',
    run_id: 'run-1',
    kind: 'recon',
    agent: 'Investigator',
    summary: 'step complete',
    data: { stage: 'recon', count: 2 },
    timestamp: event.timestamp,
  });
});

test('agent event data defaults to null for both transports', () => {
  const event = buildAgentEvent({
    run_id: 'run-2',
    kind: 'completed',
    agent: 'Router',
  });

  assert.equal(event.data, null);
  assert.equal(JSON.parse(JSON.stringify(event)).data, null);
});

test('agent events preserve the generation used to reject stale attempts', () => {
  const input = { run_id: 'run', kind: 'completed', agent: 'orchestrator' };
  for (const generation of [0, 7]) {
    const event = buildAgentEvent({ ...input, generation });
    assert.equal(JSON.parse(JSON.stringify(event)).generation, generation);
  }
  for (const generation of [-1, 0.25, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(buildAgentEvent({ ...input, generation }).generation, undefined);
  }
});
