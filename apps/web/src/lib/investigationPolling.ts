import useSWR from 'swr';
import { request } from './api';

const DEFAULTS = { interval_ms: 4000, slow_interval_ms: 15000, slow_after_ms: 300_000 };

export function useInvestigationPolling(workspace?: string) {
  const { data } = useSWR(
    workspace ? ['investigation-polling-settings', workspace] as const : null,
    ([, id]) => request<typeof DEFAULTS>('/api/v1/investigation-polling-settings', { headers: { 'X-Tenant-Id': id } }),
    { revalidateOnFocus: false, shouldRetryOnError: false },
  );
  return data ?? DEFAULTS;
}

export function investigationPollDelay(ageMs: number, settings: typeof DEFAULTS) {
  return ageMs >= settings.slow_after_ms ? settings.slow_interval_ms : settings.interval_ms;
}

export function investigationRetryKey() {
  // getRandomValues is available on HTTP LAN deployments as well.
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}
