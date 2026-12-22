import useSWR from 'swr';

import { techniqueName } from '@/lib/attackCoverage';
import { safeFetcher } from '@/lib/fetcher';

export interface MitreTacticCatalogItem {
  domain: string;
  external_id: string;
  stix_id: string;
  name: string;
  shortname: string;
  description?: string | null;
  url?: string | null;
  deprecated: boolean;
  revoked: boolean;
}

export interface MitreTechniqueCatalogItem {
  domain: string;
  external_id: string;
  stix_id: string;
  name: string;
  description?: string | null;
  is_subtechnique: boolean;
  parent_external_id?: string | null;
  url?: string | null;
  platforms: string[];
  data_sources: string[];
  mitre_version?: string | null;
  deprecated: boolean;
  revoked: boolean;
  tactics: Array<{
    id: string;
    name: string;
    shortname: string;
  }>;
}

export function mitreCatalogTechniqueName(
  techniqueId: string,
  techniques: readonly MitreTechniqueCatalogItem[]
): string {
  const normalized = techniqueId.trim().toUpperCase();
  const exact = techniques.find((item) => item.external_id.toUpperCase() === normalized);
  if (exact) return exact.name;
  return techniqueName(normalized) ?? normalized;
}

export function useMitreCatalog(limit = 5000) {
  const safeLimit = Math.max(1, Math.min(limit, 5000));
  const { data, error, isLoading, mutate } = useSWR<MitreTechniqueCatalogItem[]>(
    `/api/v1/mitre/techniques?limit=${safeLimit}`,
    safeFetcher,
    {
      revalidateOnFocus: false,
      revalidateOnReconnect: true,
      dedupingInterval: 60_000,
    }
  );

  const techniques = data ?? [];
  const byId = new Map(
    techniques.map((item) => [item.external_id.toUpperCase(), item] as const)
  );

  return {
    techniques,
    byId,
    loading: isLoading,
    error,
    mutate,
  };
}

export async function resolveMitreTechnique(
  techniqueId: string,
  domain?: string
): Promise<MitreTechniqueCatalogItem | null> {
  const normalized = techniqueId.trim().toUpperCase();
  if (!normalized) return null;
  const params = domain ? `?domain=${encodeURIComponent(domain)}` : '';
  const response = await safeFetcher<MitreTechniqueCatalogItem>(
    `/api/v1/mitre/techniques/${encodeURIComponent(normalized)}${params}`
  ).catch(() => null);
  return response;
}
