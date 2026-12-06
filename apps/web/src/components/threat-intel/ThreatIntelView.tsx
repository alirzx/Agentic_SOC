'use client';

import { useState } from 'react';
import useSWR from 'swr';
import {
  threatIntelApi,
  type AlertSeverity,
  type IndicatorType,
  type ThreatIndicator,
} from '@/lib/api';
import { clsx } from 'clsx';
import { format } from 'date-fns';
import { EmptyState, EmptyStateIcons } from '@/components/ui/EmptyState';

// ─── Type badges ──────────────────────────────────────────────────────────────

const TYPE_CONFIG: Record<IndicatorType, { label: string; color: string }> = {
  ip: { label: 'IP', color: 'text-purple-400 bg-purple-500/10 border-purple-500/20' },
  domain: { label: 'Domain', color: 'text-brand-400 bg-brand-500/10 border-brand-500/20' },
  hash: { label: 'Hash', color: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20' },
  url: { label: 'URL', color: 'text-orange-400 bg-orange-500/10 border-orange-500/20' },
  email: { label: 'Email', color: 'text-green-400 bg-green-500/10 border-green-500/20' },
};

const SEVERITY_CONFIG: Record<AlertSeverity, string> = {
  critical: 'text-red-400 bg-red-500/10 border-red-500/20',
  high: 'text-orange-400 bg-orange-500/10 border-orange-500/20',
  medium: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
  low: 'text-brand-400 bg-brand-500/10 border-brand-500/20',
  info: 'text-slate-400 bg-slate-500/10 border-slate-500/20',
};

// ─── Lookup Form ──────────────────────────────────────────────────────────────

function LookupForm() {
  const [query, setQuery] = useState('');
  const [result, setResult] = useState<ThreatIndicator | null>(null);
  const [isLooking, setIsLooking] = useState(false);
  const [notFound, setNotFound] = useState(false);

  const handleLookup = async () => {
    if (!query.trim()) return;
    setIsLooking(true);
    setNotFound(false);
    setResult(null);
    try {
      const r = await threatIntelApi.lookup(query.trim());
      setResult(r);
    } catch {
      setNotFound(true);
    } finally {
      setIsLooking(false);
    }
  };

  return (
    <div className="bg-dark-60 border border-[#374151]/60 rounded-xl p-5">
      <h3 className="text-sm font-medium text-gray-300 mb-3">IOC Lookup</h3>
      <div className="flex gap-2">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && handleLookup()}
          placeholder="Enter IP, domain, hash, or URL…"
          className="flex-1 bg-dark-20 border border-[#333A47] rounded-lg text-sm text-gray-300 placeholder-gray-600 px-3 py-2 focus:outline-none focus:border-brand-500/50"
        />
        <button
          onClick={handleLookup}
          disabled={isLooking || !query.trim()}
          className="bg-brand-600 hover:bg-brand-500 disabled:opacity-50 text-white text-sm px-4 py-2 rounded-lg transition-colors"
        >
          {isLooking ? 'Looking up…' : 'Lookup'}
        </button>
      </div>

      {notFound && (
        <div className="mt-3 flex items-center gap-2 text-sm text-green-400 bg-green-500/10 border border-green-500/20 rounded-lg px-3 py-2">
          <span className="text-[10px] font-semibold uppercase tracking-wider">clean</span>
          <span>No threat indicators found for this IOC</span>
        </div>
      )}

      {result && (
        <div className="mt-3 bg-red-500/5 border border-red-500/20 rounded-lg p-3 space-y-2">
          <div className="flex items-center gap-2">
            <span className="text-red-400 font-medium text-sm">Malicious indicator</span>
            <span className="text-xs text-gray-500">Confidence: {result.confidence}%</span>
          </div>
          {result.description ? (
            <p className="text-xs text-gray-400">{result.description}</p>
          ) : null}
          <div className="flex flex-wrap gap-1">
            {(result.tags ?? []).map((t) => (
              <span key={t} className="text-xs bg-dark-20 text-gray-400 px-1.5 py-0.5 rounded">{t}</span>
            ))}
          </div>
          <div className="text-xs text-gray-500">
            Sources: {result.sources.join(', ')}
          </div>
        </div>
      )}
    </div>
  );
}

// ─── IOC Row ──────────────────────────────────────────────────────────────────

function IOCRow({ ioc }: { ioc: ThreatIndicator }) {
  const typeCfg = TYPE_CONFIG[ioc.type] || TYPE_CONFIG.ip;

  return (
    <div className="flex items-center gap-4 py-3 border-b border-[#374151]/60 last:border-0 hover:bg-dark-20/20 px-4 -mx-4 transition-colors rounded-lg">
      <span className={clsx('text-xs font-medium px-2 py-0.5 rounded border shrink-0', typeCfg.color)}>
        {typeCfg.label}
      </span>

      <div className="flex-1 min-w-0">
        <p className="text-sm font-mono text-gray-300 truncate">{ioc.value}</p>
        <p className="text-xs text-gray-600 mt-0.5 truncate">{ioc.description ?? ''}</p>
      </div>

      <span className={clsx('text-xs font-medium px-2 py-0.5 rounded border shrink-0', SEVERITY_CONFIG[ioc.severity])}>
        {ioc.severity}
      </span>

      <div className="text-right shrink-0">
        <div className="flex items-center gap-1 justify-end">
          <span className="text-xs text-gray-500">Confidence:</span>
          <span className={clsx(
            'text-xs font-medium',
            ioc.confidence >= 80 ? 'text-red-400' : ioc.confidence >= 60 ? 'text-yellow-400' : 'text-gray-400'
          )}>
            {ioc.confidence}%
          </span>
        </div>
        <p className="text-xs text-gray-600 mt-0.5" suppressHydrationWarning>
          {ioc.lastSeen || ioc.firstSeen
            ? format(new Date(ioc.lastSeen ?? ioc.firstSeen ?? 0), 'MMM dd HH:mm')
            : '—'}
        </p>
      </div>

      <div className="flex flex-wrap gap-1 max-w-32 shrink-0">
        {ioc.sources.slice(0, 2).map((src) => (
          <span key={src} className="text-xs bg-dark-20 text-gray-500 px-1.5 py-0.5 rounded">
            {src}
          </span>
        ))}
      </div>
    </div>
  );
}

// ─── Main View ────────────────────────────────────────────────────────────────

export function ThreatIntelView() {
  const [typeFilter, setTypeFilter] = useState<ThreatIndicator['type'] | 'all'>('all');
  const [search, setSearch] = useState('');

  const { data, error, isLoading } = useSWR(
    'threat-intel-indicators',
    () => threatIntelApi.list({}),
  );

  // Live feed / tenant IOCs only — never present mock indicators as real intel.
  const allIndicators = data?.indicators ?? [];
  const totalAvailable = data?.total ?? allIndicators.length;

  const indicators = allIndicators.filter((ioc) => {
    if (typeFilter !== 'all' && ioc.type !== typeFilter) return false;
    if (
      search &&
      !ioc.value.toLowerCase().includes(search.toLowerCase()) &&
      !(ioc.description ?? '').toLowerCase().includes(search.toLowerCase())
    ) {
      return false;
    }
    return true;
  });

  const startOfToday = (() => {
    const d = new Date();
    d.setHours(0, 0, 0, 0);
    return d.getTime();
  })();
  const addedToday = allIndicators.filter((i) => {
    const raw = i.firstSeen ?? i.lastSeen;
    if (!raw) return false;
    const ts = new Date(raw).getTime();
    return Number.isFinite(ts) && ts >= startOfToday;
  }).length;

  const typeCounts = {
    // Prefer API total so the chip isn't capped by the page size (~100/500).
    all: totalAvailable,
    ip: allIndicators.filter(i => i.type === 'ip').length,
    domain: allIndicators.filter(i => i.type === 'domain').length,
    hash: allIndicators.filter(i => i.type === 'hash').length,
    url: allIndicators.filter(i => i.type === 'url').length,
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div>
        <h1 className="text-xl font-semibold text-gray-100">Threat Intelligence</h1>
        <p className="text-sm text-gray-500 mt-0.5">
          Indicators of compromise aggregated from multiple intel feeds
        </p>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-4 gap-3">
        {[
          { label: 'Total IOCs', value: totalAvailable, color: 'text-brand-400' },
          { label: 'Malicious', value: allIndicators.filter(i => i.malicious).length, color: 'text-red-400' },
          { label: 'High Confidence', value: allIndicators.filter(i => i.confidence >= 80).length, color: 'text-orange-400' },
          { label: 'Added Today', value: addedToday, color: 'text-green-400' },
        ].map((stat) => (
          <div key={stat.label} className="bg-dark-60 border border-[#374151]/60 rounded-xl p-4">
            <p className={clsx('text-2xl font-bold mb-1', stat.color)}>{stat.value}</p>
            <p className="text-xs text-gray-500">{stat.label}</p>
          </div>
        ))}
      </div>

      {/* Lookup */}
      <LookupForm />

      {/* Filters */}
      <div className="flex items-center gap-3">
        <div className="relative flex-1 max-w-sm">
          <svg className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search indicators…"
            className="w-full pl-9 pr-4 py-2 bg-dark-60 border border-[#374151] rounded-lg text-sm text-gray-300 placeholder-gray-600 focus:outline-none focus:border-brand-500/50"
          />
        </div>

        <div className="flex gap-1">
          {(['all', 'ip', 'domain', 'hash', 'url'] as const).map((t) => (
            <button
              key={t}
              onClick={() => setTypeFilter(t)}
              className={clsx(
                'text-xs px-3 py-1.5 rounded-lg transition-colors',
                typeFilter === t
                  ? 'bg-brand-600 text-white'
                  : 'text-gray-400 bg-dark-20/60 hover:bg-dark-20'
              )}
            >
              {t === 'all' ? 'All' : t.toUpperCase()} ({typeCounts[t] ?? 0})
            </button>
          ))}
        </div>
      </div>

      {/* IOC List */}
      <div className="bg-dark-60 border border-[#374151]/60 rounded-xl p-4">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-medium text-gray-300">Indicators of Compromise</h3>
          <span className="text-xs text-gray-500">
            {indicators.length === totalAvailable
              ? `${indicators.length} indicators`
              : `Showing ${indicators.length} of ${totalAvailable}`}
          </span>
        </div>
        {isLoading ? (
          <p className="text-xs text-gray-500 py-8 text-center">Loading indicators…</p>
        ) : error ? (
          <EmptyState
            icon={EmptyStateIcons.shield}
            title="Threat intel unavailable"
            description="Could not reach the Threat Intel API. Check that the threatintel service is running and SOORIN_TIP_API_KEY is configured."
            className="bg-transparent py-8"
          />
        ) : indicators.length === 0 ? (
          typeFilter !== 'all' || search ? (
            <EmptyState
              icon={EmptyStateIcons.search}
              title="No indicators match these filters"
              description="Try a different IOC type or clear the search to see the full feed."
              action={
                <button
                  onClick={() => {
                    setTypeFilter('all');
                    setSearch('');
                  }}
                  className="text-xs px-3 py-1.5 rounded-md border border-brand-500/40 bg-brand-500/10 text-brand-300 hover:bg-brand-500/20 transition-colors"
                >
                  Clear filters
                </button>
              }
              className="bg-transparent py-8"
            />
          ) : (
            <EmptyState
              icon={EmptyStateIcons.shield}
              title="No threat intel ingested yet"
              description="Configure SOORIN_TIP_API_KEY on the API service (demo stack) or MISP/OTX/TAXII on threatintel. The Soorin TIP feed polls every 24h, fans out to every active workspace, and backfills ~90 days on first run."
              className="bg-transparent py-8"
            />
          )
        ) : (
          <div>
            {indicators.map((ioc) => <IOCRow key={ioc.id} ioc={ioc} />)}
          </div>
        )}
      </div>
    </div>
  );
}
