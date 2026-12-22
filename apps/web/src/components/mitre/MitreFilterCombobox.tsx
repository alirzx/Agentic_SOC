'use client';

import { useMemo, useState } from 'react';
import useSWR from 'swr';
import { clsx } from 'clsx';
import { Check, ChevronDown, Search } from 'lucide-react';
import type { AlertFacetItem, AlertFilters } from '@/lib/api';
import { safeFetcher } from '@/lib/fetcher';
import { useMitreCatalog } from '@/lib/mitreCatalog';

interface MitreTacticItem {
  domain: string;
  external_id: string;
  name: string;
  shortname: string;
  deprecated?: boolean;
  revoked?: boolean;
}

interface MitreFilterComboboxProps {
  filters: AlertFilters;
  facets?: {
    tactics?: AlertFacetItem[];
    techniques?: AlertFacetItem[];
  };
  onChange: (patch: Partial<AlertFilters>) => void;
  /** Optional override for the trigger label (defaults to "MITRE"). */
  triggerLabel?: string;
  /** Dashed outline when no MITRE filter is selected (matches design). */
  dashed?: boolean;
}

// Fixed kill-chain order from the ATT&CK Enterprise matrix. Names that are
// renamed between versions (Stealth / Defense Impairment) sit next to their
// historical slot.
const TACTIC_ORDER = [
  'reconnaissance',
  'resource-development',
  'initial-access',
  'execution',
  'persistence',
  'privilege-escalation',
  'defense-evasion',
  'stealth',
  'defense-impairment',
  'credential-access',
  'discovery',
  'lateral-movement',
  'collection',
  'command-and-control',
  'exfiltration',
  'impact',
];

function tacticRank(shortname: string, name: string): number {
  const key = (shortname || name).trim().toLowerCase().replace(/\s+/g, '-');
  const idx = TACTIC_ORDER.indexOf(key);
  return idx === -1 ? TACTIC_ORDER.length : idx;
}

export function MitreFilterCombobox({
  filters,
  facets,
  onChange,
  triggerLabel = 'MITRE',
  dashed = false,
}: MitreFilterComboboxProps) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const selectedTactics = filters.mitre_tactic ?? [];
  const selectedTechniques = filters.mitre_technique ?? [];

  const { data: tacticsCatalog = [] } = useSWR<MitreTacticItem[]>(
    open ? '/api/v1/mitre/tactics?domain=enterprise-attack' : null,
    safeFetcher,
    { revalidateOnFocus: false, dedupingInterval: 60_000 },
  );
  const { techniques: catalogTechniques } = useMitreCatalog(5000);

  const enterpriseTechniques = useMemo(
    () =>
      catalogTechniques.filter(
        (item) =>
          item.domain === 'enterprise-attack' &&
          !item.deprecated &&
          !item.revoked,
      ),
    [catalogTechniques],
  );

  const tacticFacets = facets?.tactics ?? [];
  const techniqueFacets = facets?.techniques ?? [];

  const tacticOptions = useMemo(() => {
    const byValue = new Map<string, AlertFacetItem>();
    for (const item of tacticFacets) byValue.set(item.value.toLowerCase(), item);
    const catalogByShort = new Map(
      tacticsCatalog.map((t) => [t.shortname.toLowerCase(), t]),
    );
    // Include selected tactics that have no current count so they stay removable.
    for (const value of selectedTactics) {
      const key = value.toLowerCase();
      if (!byValue.has(key)) {
        const cat = catalogByShort.get(key);
        byValue.set(key, {
          value: key,
          label: cat?.name ?? value,
          count: 0,
        });
      }
    }
    return [...byValue.values()].sort((a, b) => {
      const catA = catalogByShort.get(a.value.toLowerCase());
      const catB = catalogByShort.get(b.value.toLowerCase());
      return (
        tacticRank(catA?.shortname ?? a.value, catA?.name ?? a.label) -
          tacticRank(catB?.shortname ?? b.value, catB?.name ?? b.label) ||
        b.count - a.count
      );
    });
  }, [tacticFacets, selectedTactics, tacticsCatalog]);

  const selectedTacticKeys = useMemo(
    () => new Set(selectedTactics.map((v) => v.toLowerCase())),
    [selectedTactics],
  );

  const techniqueOptions = useMemo(() => {
    const term = search.trim().toLowerCase();
    const facetByValue = new Map<string, AlertFacetItem>();
    for (const item of techniqueFacets) {
      facetByValue.set(item.value.toUpperCase(), item);
    }
    const catalogById = new Map(
      enterpriseTechniques.map((item) => [item.external_id.toUpperCase(), item]),
    );
    const values = new Set<string>(facetByValue.keys());
    for (const id of selectedTechniques) values.add(id.toUpperCase());

    return [...values]
      .map((id) => {
        const facet = facetByValue.get(id);
        const catalog = catalogById.get(id);
        const name = catalog?.name ?? null;
        const label = name
          ? `${id} · ${name}`
          : `${id} (not in catalog)`;
        const tactics = catalog?.tactics ?? [];
        const tacticKeys = tactics.flatMap((t) => [
          t.shortname.toLowerCase(),
          t.id.toLowerCase(),
          t.name.toLowerCase(),
        ]);
        return {
          id,
          label,
          name: name ?? '',
          count: facet?.count ?? 0,
          parent: catalog?.parent_external_id ?? null,
          isSubtechnique: Boolean(catalog?.is_subtechnique),
          tacticKeys,
          inCatalog: Boolean(catalog),
        };
      })
      .filter((item) => {
        if (
          selectedTacticKeys.size > 0 &&
          item.tacticKeys.length > 0 &&
          !item.tacticKeys.some((key) => selectedTacticKeys.has(key))
        ) {
          return false;
        }
        if (!term) return true;
        return (
          item.id.toLowerCase().includes(term) ||
          item.name.toLowerCase().includes(term) ||
          item.label.toLowerCase().includes(term)
        );
      })
      .sort((a, b) => {
        const parentA = a.parent ?? a.id;
        const parentB = b.parent ?? b.id;
        return (
          a.count - b.count ||
          parentA.localeCompare(parentB) ||
          a.id.localeCompare(b.id)
        );
      })
      .reverse();
  }, [enterpriseTechniques, search, selectedTactics, selectedTacticKeys, techniqueFacets]);

  // Group by parent technique for readability.
  const groupedTechniques = useMemo(() => {
    const groups = new Map<string, typeof techniqueOptions>();
    for (const item of techniqueOptions) {
      const parent = item.parent ?? (item.isSubtechnique ? item.id.split('.')[0] : item.id);
      const list = groups.get(parent) ?? [];
      list.push(item);
      groups.set(parent, list);
    }
    return [...groups.entries()].map(([parent, items]) => ({
      parent,
      items: items.sort((a, b) =>
        a.isSubtechnique === b.isSubtechnique
          ? a.id.localeCompare(b.id)
          : a.isSubtechnique
            ? 1
            : -1,
      ),
    }));
  }, [techniqueOptions]);

  const selectedCount = selectedTactics.length + selectedTechniques.length;

  const toggleTactic = (value: string) => {
    const next = selectedTactics.includes(value)
      ? selectedTactics.filter((v) => v !== value)
      : [...selectedTactics, value];
    onChange({ mitre_tactic: next.length ? next : undefined, page: 1 });
  };

  const toggleTechnique = (id: string) => {
    const next = selectedTechniques.includes(id)
      ? selectedTechniques.filter((v) => v !== id)
      : [...selectedTechniques, id];
    onChange({ mitre_technique: next.length ? next : undefined, page: 1 });
  };

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="dialog"
        aria-expanded={open}
        className={clsx(
          'inline-flex h-[38px] items-center gap-1.5 rounded-full border px-3.5 text-xs transition-colors',
          selectedCount > 0
            ? 'border-teal-20/70 bg-teal-20/10 text-teal-10'
            : clsx(
                'bg-surface-card text-fg-secondary hover:text-fg-primary',
                dashed ? 'border-dashed border-fg-subtle/60' : 'border-surface-border',
              ),
        )}
      >
        {triggerLabel}
        {selectedCount > 0 && (
          <span className="rounded-full bg-teal-20/20 px-1.5 text-[11px] tabular-nums">
            {selectedCount}
          </span>
        )}
        <ChevronDown className="h-3.5 w-3.5" aria-hidden />
      </button>

      {open && (
        <>
          <div
            className="fixed inset-0 z-30"
            aria-hidden
            onClick={() => setOpen(false)}
          />
          <div
            role="dialog"
            aria-label="MITRE ATT&CK filter"
            className="absolute left-0 top-full z-40 mt-2 w-[420px] max-w-[90vw] rounded-2xl border border-surface-border bg-surface-card p-4 shadow-xl"
          >
            <div className="flex items-center justify-between gap-2">
              <p className="text-sm font-gilroy-semibold text-fg-primary">MITRE ATT&amp;CK</p>
              {selectedCount > 0 && (
                <button
                  type="button"
                  onClick={() =>
                    onChange({
                      mitre_tactic: undefined,
                      mitre_technique: undefined,
                      page: 1,
                    })
                  }
                  className="text-xs text-teal-10 hover:underline"
                >
                  Clear
                </button>
              )}
            </div>
            <label className="relative mt-3 block">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-subtle" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by ID or name: T1003, credential…"
                aria-label="Search MITRE techniques"
                className="h-9 w-full rounded-lg border border-surface-border bg-surface-card pl-9 pr-3 text-xs text-fg-primary placeholder:text-fg-subtle focus:outline-none focus:ring-2 focus:ring-teal-20/30"
              />
            </label>

            <div className="mt-3 max-h-[340px] space-y-4 overflow-y-auto pr-1">
              <div>
                <p className="text-[11px] font-gilroy-medium text-fg-muted">
                  Tactic ({tacticOptions.length} in your alerts)
                </p>
                <div className="mt-1.5 space-y-0.5">
                  {tacticOptions.length === 0 && (
                    <p className="text-xs text-fg-subtle">No tactics in the current filter.</p>
                  )}
                  {tacticOptions.map((tactic) => {
                    const checked = selectedTactics.some(
                      (v) => v.toLowerCase() === tactic.value.toLowerCase(),
                    );
                    return (
                      <button
                        key={tactic.value}
                        type="button"
                        onClick={() => toggleTactic(tactic.value)}
                        className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-fg-primary hover:bg-surface-hover"
                      >
                        <span
                          className={clsx(
                            'flex h-4 w-4 items-center justify-center rounded border',
                            checked
                              ? 'border-teal-10 bg-teal-20/30 text-teal-10'
                              : 'border-surface-border',
                          )}
                        >
                          {checked && <Check className="h-3 w-3" aria-hidden />}
                        </span>
                        <span className="flex-1 truncate">{tactic.label}</span>
                        <span className="text-[11px] tabular-nums text-fg-subtle">
                          {tactic.count.toLocaleString('en-US')}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div>
                <p className="text-[11px] font-gilroy-medium text-fg-muted">
                  Technique {selectedTactics.length > 0 ? '(narrowed by the tactic above)' : ''}
                </p>
                <div className="mt-1.5 space-y-1.5">
                  {groupedTechniques.length === 0 && (
                    <p className="text-xs text-fg-subtle">No techniques match.</p>
                  )}
                  {groupedTechniques.map((group) => (
                    <div key={group.parent}>
                      {group.parent && (
                        <p className="px-2 text-[11px] text-fg-subtle">{group.parent}</p>
                      )}
                      {group.items.map((item) => {
                        const checked = selectedTechniques.includes(item.id);
                        return (
                          <button
                            key={item.id}
                            type="button"
                            onClick={() => toggleTechnique(item.id)}
                            className={clsx(
                              'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-fg-primary hover:bg-surface-hover',
                              item.isSubtechnique && 'pl-6',
                            )}
                          >
                            <span
                              className={clsx(
                                'flex h-4 w-4 shrink-0 items-center justify-center rounded border',
                                checked
                                  ? 'border-teal-10 bg-teal-20/30 text-teal-10'
                                  : 'border-surface-border',
                              )}
                            >
                              {checked && <Check className="h-3 w-3" aria-hidden />}
                            </span>
                            <span className="flex-1 truncate">{item.label}</span>
                            <span className="text-[11px] tabular-nums text-fg-subtle">
                              {item.count.toLocaleString('en-US')}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  ))}
                </div>
              </div>
            </div>
            <p className="mt-3 text-[11px] text-fg-subtle">
              Names come from the MITRE catalog. Unknown IDs stay visible as “T9999
              (not in catalog)”.
            </p>
          </div>
        </>
      )}
    </div>
  );
}
