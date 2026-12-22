'use client';

import { useState } from 'react';
import useSWR from 'swr';
import toast from 'react-hot-toast';
import { clsx } from 'clsx';
import { X } from 'lucide-react';
import { savedViewsApi, type AlertFilters, type SavedView } from '@/lib/api';
import { HoverTooltip } from '@/components/ui/HoverTooltip';
import {
  SYSTEM_VIEWS,
  savedFilters,
  type SystemViewDef,
} from '@/components/alerts/alertsSystemViews';

interface AlertsViewsBarProps {
  activeViewId: string | null;
  counts?: Record<string, number>;
  filters: AlertFilters;
  onSelectView: (view: SystemViewDef) => void;
  onClearSystemView: () => void;
  onApplyFilters: (filters: AlertFilters) => void;
}

export function AlertsViewsBar({
  activeViewId,
  counts,
  filters,
  onSelectView,
  onClearSystemView,
  onApplyFilters,
}: AlertsViewsBarProps) {
  const {
    data: userViews = [],
    mutate,
  } = useSWR(['saved-views', 'alerts'], () => savedViewsApi.list('alerts'), {
    revalidateOnFocus: false,
  });
  const [activeUserViewId, setActiveUserViewId] = useState<string | null>(null);
  const [showSave, setShowSave] = useState(false);
  const [name, setName] = useState('');
  const [saving, setSaving] = useState(false);

  const workViews = SYSTEM_VIEWS.filter(
    (view) => view.group === 'work' && !view.hidden,
  );
  const auditViews = SYSTEM_VIEWS.filter(
    (view) => view.group === 'audit' && !view.hidden,
  );

  const handleSystemViewClick = (view: SystemViewDef) => {
    setActiveUserViewId(null);
    if (activeViewId === view.id) {
      onClearSystemView();
      return;
    }
    onSelectView(view);
  };

  const applyUserView = (view: SavedView) => {
    if (activeUserViewId === view.id) {
      setActiveUserViewId(null);
      onApplyFilters({ page: 1 });
      return;
    }
    setActiveUserViewId(view.id);
    onApplyFilters({ ...(view.filters as AlertFilters), page: 1 });
  };

  const handleSave = async () => {
    const trimmed = name.trim();
    if (!trimmed || saving) return;
    setSaving(true);
    try {
      const created = await savedViewsApi.create({
        view_type: 'alerts',
        name: trimmed,
        filters: savedFilters(filters) as Record<string, unknown>,
        is_default: false,
      });
      await mutate();
      setActiveUserViewId(created.id);
      setShowSave(false);
      setName('');
      toast.success(`Saved view "${created.name}"`);
    } catch (err) {
      const message =
        err instanceof Error && err.message.includes('409')
          ? `A view named "${trimmed}" already exists`
          : err instanceof Error
            ? err.message
            : 'Failed to save view';
      toast.error(message);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (view: SavedView) => {
    try {
      await savedViewsApi.delete(view.id);
      await mutate();
      if (activeUserViewId === view.id) {
        setActiveUserViewId(null);
        onApplyFilters({ page: 1 });
      }
      toast.success(`Deleted "${view.name}"`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const chipClass = (active: boolean) =>
    clsx(
      'inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs transition-colors',
      active
        ? 'border-teal-10 bg-teal-10 font-gilroy-medium text-white'
        : 'border-surface-border bg-surface-card text-fg-secondary hover:border-teal-20/50 hover:text-fg-primary',
    );

  const countBadge = (value: number | undefined, active = false) => (
    <span
      className={clsx(
        'rounded-full px-1.5 text-[11px] tabular-nums',
        active ? 'bg-white/20 text-white' : 'bg-surface-hover text-fg-muted',
      )}
    >
      {(value ?? 0).toLocaleString('en-US')}
    </span>
  );

  return (
    <div
      className="flex flex-col gap-2.5 rounded-2xl border border-surface-border bg-surface-card px-5 py-4"
      data-testid="alerts-views-bar"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="w-10 text-[11px] font-gilroy-medium uppercase tracking-wide text-fg-subtle">
          Work
        </span>
        {workViews.map((view) => (
          <HoverTooltip
            key={view.id}
            text={view.tooltip ?? `Show ${view.name}`}
            width="w-80"
            align="left"
          >
            <button
              type="button"
              onClick={() => handleSystemViewClick(view)}
              className={chipClass(activeViewId === view.id)}
              aria-label={`${view.name}: ${view.tooltip ?? ''}`.trim()}
            >
              {view.name}
              {countBadge(counts?.[view.id], activeViewId === view.id)}
            </button>
          </HoverTooltip>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <span className="w-10 text-[11px] font-gilroy-medium uppercase tracking-wide text-fg-subtle">
          Audit
        </span>
        {auditViews.map((view) => (
          <HoverTooltip
            key={view.id}
            text={view.tooltip ?? `Show ${view.name}`}
            width="w-80"
            align="left"
          >
            <button
              type="button"
              onClick={() => handleSystemViewClick(view)}
              className={chipClass(activeViewId === view.id)}
              aria-label={`${view.name}: ${view.tooltip ?? ''}`.trim()}
            >
              {view.name}
              {countBadge(counts?.[view.id], activeViewId === view.id)}
            </button>
          </HoverTooltip>
        ))}

        {!showSave && (
          <HoverTooltip
            text="Save the current filters, sorting and columns as your own view."
            width="w-64"
            align="right"
          >
            <button
              type="button"
              onClick={() => setShowSave(true)}
              className="inline-flex items-center rounded-full border border-dashed border-surface-border px-3 py-1.5 text-xs text-fg-muted transition-colors hover:border-teal-20/60 hover:text-fg-primary"
              data-testid="save-current-view-btn"
            >
              + Save current view
            </button>
          </HoverTooltip>
        )}
        {showSave && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSave();
            }}
            className="inline-flex items-center gap-1.5"
          >
            <input
              autoFocus
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  setShowSave(false);
                  setName('');
                }
              }}
              placeholder="View name"
              maxLength={120}
              aria-label="New saved view name"
              className="h-8 w-40 rounded-lg border border-surface-border bg-surface-card px-2.5 text-xs text-fg-primary placeholder:text-fg-subtle focus:outline-none focus:ring-2 focus:ring-teal-20/30"
            />
            <button
              type="submit"
              disabled={!name.trim() || saving}
              className="h-8 rounded-lg bg-teal-10 px-3 text-xs text-white disabled:cursor-not-allowed disabled:opacity-40"
            >
              Save
            </button>
            <button
              type="button"
              onClick={() => {
                setShowSave(false);
                setName('');
              }}
              className="h-8 rounded-lg px-2 text-xs text-fg-muted hover:text-fg-primary"
            >
              Cancel
            </button>
          </form>
        )}
      </div>

      {userViews.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 border-t border-surface-border pt-2.5">
          <span className="w-10 text-[11px] font-gilroy-medium uppercase tracking-wide text-fg-subtle">
            Mine
          </span>
          {userViews.map((view) => (
            <span key={view.id} className="inline-flex items-center">
              <button
                type="button"
                onClick={() => applyUserView(view)}
                className={clsx(
                  chipClass(activeUserViewId === view.id),
                  'rounded-r-none border-r-0',
                )}
                title={`Apply ${view.name}`}
                data-testid={`saved-view-chip-${view.id}`}
              >
                {view.name}
              </button>
              <button
                type="button"
                onClick={() => void handleDelete(view)}
                aria-label={`Delete ${view.name}`}
                className="inline-flex h-[30px] items-center rounded-r-full border border-surface-border bg-surface-card px-1.5 text-fg-subtle hover:text-[#FD4E4E]"
              >
                <X className="h-3 w-3" aria-hidden />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
