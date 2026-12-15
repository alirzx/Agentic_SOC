/** Dashboard-style controls shared by the graph filters and canvas toolbar. */
export const GRAPH_CONTROL = 'h-[36px] min-w-0 rounded-xl border border-surface-border bg-surface-card px-3 text-sm font-gilroy-medium text-fg-primary motion-safe:transition-colors hover:border-teal-20/50 focus:border-teal-20 focus:outline-none focus:ring-2 focus:ring-teal-20/30';
const GRAPH_BUTTON = 'inline-flex min-h-[36px] items-center justify-center gap-2 rounded-xl border px-3 py-2 text-sm font-gilroy-medium motion-safe:transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-20/50 disabled:cursor-not-allowed disabled:opacity-50';
export const GRAPH_ACTION = `${GRAPH_BUTTON} border-surface-border bg-surface-card text-fg-primary hover:border-teal-20/50 hover:bg-surface-hover`;
export const GRAPH_PRIMARY_ACTION = `${GRAPH_BUTTON} border-transparent bg-teal-20 text-dark-80 hover:bg-teal-10`;
export const GRAPH_FIELD = 'flex min-w-0 flex-col gap-1 text-xs font-gilroy-medium text-fg-muted';
export const GRAPH_TOGGLE = 'inline-flex min-h-[36px] cursor-pointer items-center gap-2 rounded-xl border border-surface-border bg-surface-card px-3 py-2 text-sm font-gilroy-medium text-fg-secondary motion-safe:transition-colors hover:border-teal-20/50 has-[:checked]:border-teal-20/40 has-[:checked]:bg-teal-20/10 has-[:checked]:text-fg-primary';

export const GRAPH_DETAILS = 'rounded-2xl border border-surface-border bg-surface-card p-3 text-sm';
export const GRAPH_INSET_DETAILS = 'rounded-xl border border-surface-border bg-surface-hover/50 p-3 text-sm';
export const GRAPH_ROW = 'w-full rounded-xl px-3 py-2 text-left text-sm text-fg-secondary motion-safe:transition-colors hover:bg-surface-hover hover:text-fg-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-20/50';
export const GRAPH_LINK = 'rounded text-left text-fg-primary underline decoration-teal-20/50 underline-offset-4 motion-safe:transition-colors hover:decoration-teal-20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-20/50';
export const GRAPH_NOTICE = 'rounded-xl border border-surface-border bg-surface-hover/50 p-3 text-sm leading-relaxed text-fg-secondary';
export const GRAPH_ERROR = 'rounded-xl border border-red-500/25 bg-red-500/5 p-3 text-sm leading-relaxed text-fg-primary';
