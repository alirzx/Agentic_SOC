import { describe, expect, it } from 'vitest';

import { investigationPollDelay, investigationRetryKey } from './investigationPolling';

describe('investigation polling', () => {
  it('continues polling long-running investigations at the configured slower rate', () => {
    const settings = { interval_ms: 5000, slow_interval_ms: 20000, slow_after_ms: 300000 };
    expect(investigationPollDelay(299999, settings)).toBe(5000);
    expect(investigationPollDelay(360000, settings)).toBe(20000);
  });

  it('generates independent UUIDs for distinct launches', () => {
    const key = investigationRetryKey();
    expect(key).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(investigationRetryKey()).not.toBe(key);
  });
});
