export const SEARCH_WINDOW_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;

export type GraphKindShape =
  | 'polygon'
  | 'hexagon'
  | 'diamond'
  | 'tag'
  | 'octagon'
  | 'ellipse'
  | 'clock';

export interface GraphKindMeta {
  kind: string;
  label: string;
  color: string;
  hint: string;
  shape: GraphKindShape;
  points?: number[];
  width: number;
  height: number;
  fill: number;
}

// Clockwise from the roof apex: eave right, wall right, base, wall left, eave left.
export const HOUSE_POINTS = [
  0, -1, 0.9, -0.22, 0.62, -0.22, 0.62, 1,
  -0.62, 1, -0.62, -0.22, -0.9, -0.22,
];

// Head + shoulders as one silhouette (a person, not a blob).
export const PERSON_POINTS = [
  0, -1, 0.3, -0.86, 0.44, -0.55, 0.34, -0.26, 0.22, -0.14,
  0.58, -0.02, 0.86, 0.34, 0.96, 0.72, 0.96, 1, -0.96, 1,
  -0.96, 0.72, -0.86, 0.34, -0.58, -0.02, -0.22, -0.14,
  -0.34, -0.26, -0.44, -0.55, -0.3, -0.86,
];

// Process GUID: a compact cut rectangle with an asymmetric notch.
export const PROCESS_GUID_POINTS = [
  -0.72, -1, 0.72, -1, 1, -0.68,
  0.72, -0.32, 0.72, 0.32,
  1, 0.68, 0.72, 1, -0.72, 1,
  -1, 0.68, -1, -0.68,
];

// Process name: a square stencil with clipped corners. It used to be a wide flat
// plate (y ±0.62), which read as a rectangle next to the square GUID tile even
// though both are process-scoped entities.
export const PROCESS_NAME_POINTS = [
  -0.82, -1, 0.82, -1, 1, -0.82,
  1, 0.82, 0.82, 1,
  -0.82, 1, -1, 0.82, -1, -0.82,
];

// Folded document: a distinct file silhouette rather than another domain tag.
export const FILE_POINTS = [
  -0.72, -1, 0.32, -1, 1, -0.32, 1, 1,
  -0.72, 1,
];

// Registry hive: bracketed vertical rails with a broad base, distinct from a file.
export const REGISTRY_POINTS = [
  -1, -0.72, -0.62, -0.72, -0.62, -0.28,
  -0.82, -0.28, -0.82, 0.28, -0.62, 0.28,
  -0.62, 0.72, -1, 0.72, -1, 1,
  1, 1, 1, 0.72, 0.62, 0.72,
  0.62, 0.28, 0.82, 0.28, 0.82, -0.28,
  0.62, -0.28, 0.62, -0.72, 1, -0.72,
];

// URL/link identity: a wide, symmetric clipped plaque. Both ends keep the
// same visual footprint instead of tapering one side into a narrower shape.
export const URL_LINK_POINTS = [
  -1, -0.72, -0.72, -1, 0.72, -1,
  1, -0.72, 1, 0.72, 0.72, 1,
  -0.72, 1, -1, 0.72,
];

export const SHAPE_POINTS: Record<string, number[]> = {
  hexagon: [-0.5, 1, -1, 0, -0.5, -1, 0.5, -1, 1, 0, 0.5, 1],
  diamond: [0, 1, 1, 0, 0, -1, -1, 0],
  tag: [-1, -1, 0.25, -1, 1, 0, 0.25, 1, -1, 1],
  octagon: [
    0.414, 1, -0.414, 1, -1, 0.414, -1, -0.414,
    -0.414, -1, 0.414, -1, 1, -0.414, 1, 0.414,
  ],
};

export const FALLBACK_SHAPE_POINTS = [0, -1, 1, 0, 0, 1, -1, 0];

export const CANONICAL_CORRELATION_KINDS = [
  'time_window',
  'host',
  'user',
  'ip',
  'domain',
  'hash',
  'process_guid',
  'process_name',
  'url',
  'file',
  'registry',
  'command',
  'user_agent',
  'signature',
  'email_address',
  'email_subject',
  'service',
  'registry_value',
  'cloud_resource',
  'certificate',
] as const;

export const GRAPH_KIND_META: readonly GraphKindMeta[] = [
  {
    kind: 'observation',
    label: 'Observations',
    color: '#e11d48',
    hint: 'The attacker actions the engine deduplicated alerts into. Colour follows the ATT&CK role; the silhouette is always a hexagon.',
    shape: 'hexagon',
    width: 52,
    height: 40,
    fill: 0.8,
  },
  {
    kind: 'time_window',
    label: 'Search window',
    color: '#fde68a',
    hint: 'Absolute Splunk search/provenance window. Observed-only in v1: never changes pair score or Case membership.',
    shape: 'clock',
    width: 44,
    height: 44,
    fill: 0.72,
  },
  {
    kind: 'host',
    label: 'Host',
    color: '#8b5cf6',
    hint: 'Host the action was observed on.',
    shape: 'polygon',
    points: HOUSE_POINTS,
    width: 36,
    height: 36,
    fill: 0.62,
  },
  {
    kind: 'user',
    label: 'User',
    color: '#ec4899',
    hint: 'Account involved in the action.',
    shape: 'polygon',
    points: PERSON_POINTS,
    width: 34,
    height: 34,
    fill: 0.6,
  },
  {
    kind: 'ip',
    label: 'IP',
    color: '#3b82f6',
    hint: 'Remote or source address.',
    shape: 'diamond',
    width: 28,
    height: 28,
    fill: 0.6,
  },
  {
    kind: 'domain',
    label: 'Domain',
    color: '#f59e0b',
    hint: 'Domain or FQDN referenced by the action.',
    shape: 'tag',
    width: 36,
    height: 28,
    fill: 0.9,
  },
  {
    kind: 'hash',
    label: 'Hash',
    color: '#22c55e',
    hint: 'File or artifact hash.',
    shape: 'octagon',
    width: 26,
    height: 26,
    fill: 0.8,
  },
  {
    kind: 'process_guid',
    label: 'Process GUID',
    color: '#14b8a6',
    hint: 'Host-scoped process GUID.',
    shape: 'polygon',
    points: PROCESS_GUID_POINTS,
    width: 32,
    height: 24,
    fill: 0.86,
  },
  {
    kind: 'process_name',
    label: 'Process name',
    color: '#06b6d4',
    hint: 'Host-scoped executable or process name.',
    shape: 'polygon',
    points: PROCESS_NAME_POINTS,
    // Square, not the old 32×24 plate: the silhouette now fills both axes, so a
    // process name reads as a tile of the same weight as its GUID.
    width: 32,
    height: 32,
    fill: 0.8,
  },
  {
    kind: 'url',
    label: 'URL',
    color: '#84cc16',
    hint: 'HTTP URL or URI identity.',
    shape: 'polygon',
    points: URL_LINK_POINTS,
    width: 44,
    height: 28,
    fill: 0.82,
  },
  {
    kind: 'file',
    label: 'File',
    color: '#F2B94B',
    hint: 'Host-scoped file name or path identity.',
    shape: 'polygon',
    points: FILE_POINTS,
    width: 34,
    height: 28,
    fill: 0.86,
  },
  {
    kind: 'registry',
    label: 'Registry',
    color: '#d946ef',
    hint: 'Host-scoped registry key or object identity.',
    shape: 'polygon',
    points: REGISTRY_POINTS,
    width: 34,
    height: 34,
    fill: 0.82,
  },
  {
    kind: 'command',
    label: 'Command',
    color: '#0e7490',
    hint: 'Host-scoped command invocation identity.',
    shape: 'ellipse',
    width: 34,
    height: 24,
    fill: 0.78,
  },
  {
    kind: 'user_agent',
    label: 'User agent',
    color: '#0ea5e9',
    hint: 'Declared HTTP or client user agent.',
    shape: 'ellipse',
    width: 34,
    height: 24,
    fill: 0.72,
  },
  {
    kind: 'signature',
    label: 'Signature',
    color: '#f97316',
    hint: 'Declared analytic or network signature.',
    shape: 'octagon',
    width: 30,
    height: 24,
    fill: 0.72,
  },
  {
    kind: 'email_address',
    label: 'Email',
    color: '#2563eb',
    hint: 'Sender or recipient email identity.',
    shape: 'tag',
    width: 34,
    height: 26,
    fill: 0.82,
  },
  {
    kind: 'email_subject',
    label: 'Email subject',
    color: '#0891b2',
    hint: 'Bounded email subject evidence.',
    shape: 'tag',
    width: 34,
    height: 26,
    fill: 0.72,
  },
  {
    kind: 'service',
    label: 'Service',
    color: '#16a34a',
    hint: 'Host-scoped service identity.',
    shape: 'octagon',
    width: 28,
    height: 28,
    fill: 0.78,
  },
  {
    kind: 'registry_value',
    label: 'Registry value',
    color: '#c026d3',
    hint: 'Host-scoped registry value.',
    shape: 'ellipse',
    width: 32,
    height: 22,
    fill: 0.72,
  },
  {
    kind: 'cloud_resource',
    label: 'Cloud resource',
    color: '#ca8a04',
    hint: 'Bucket, object, or cloud resource identity.',
    shape: 'diamond',
    width: 30,
    height: 30,
    fill: 0.76,
  },
  {
    kind: 'certificate',
    label: 'Certificate',
    color: '#7c3aed',
    hint: 'Certificate serial or identity.',
    shape: 'octagon',
    width: 28,
    height: 28,
    fill: 0.8,
  },
  {
    kind: 'key',
    label: 'Other key',
    color: '#94a3b8',
    hint: 'A correlation key outside the entity buckets.',
    shape: 'ellipse',
    width: 20,
    height: 20,
    fill: 0.74,
  },
];

export const GRAPH_KIND_BY_NAME: Record<string, GraphKindMeta> = Object.fromEntries(
  GRAPH_KIND_META.map((meta) => [meta.kind, meta]),
);

export const GRAPH_KIND_LABEL: Record<string, string> = Object.fromEntries(
  GRAPH_KIND_META.map((meta) => [meta.kind, meta.label]),
);

const KIND_ALIASES: Record<string, string> = {
  hostname: 'host',
  computer: 'host',
  endpoint: 'host',
  system: 'host',
  server: 'host',
  account: 'user',
  identity: 'user',
  principal: 'user',
  username: 'user',
  src_ip: 'ip',
  dst_ip: 'ip',
  destination_ip: 'ip',
  source_ip: 'ip',
  ipv4: 'ip',
  ipv6: 'ip',
  fqdn: 'domain',
  dns_query: 'domain',
  sha1: 'hash',
  sha256: 'hash',
  md5: 'hash',
  file_hash: 'hash',
  process_hash: 'hash',
  process: 'process_name',
  process_exec: 'process_name',
  executable: 'process_name',
  binary: 'process_name',
  uri: 'url',
  http_url: 'url',
  link: 'url',
  filename: 'file',
  file_name: 'file',
  file_path: 'file',
  filepath: 'file',
  registry_key: 'registry',
  registry_path: 'registry',
  regkey: 'registry',
  command_line: 'command',
  powershell: 'command',
  script: 'command',
  http_user_agent: 'user_agent',
  ua: 'user_agent',
  rule: 'signature',
  signature_id: 'signature',
  detection: 'signature',
  email: 'email_address',
  sender: 'email_address',
  recipient: 'email_address',
  subject: 'email_subject',
  daemon: 'service',
  windows_service: 'service',
  registry_value_name: 'registry_value',
  registry_value_data: 'registry_value',
  bucket: 'cloud_resource',
  bucket_name: 'cloud_resource',
  container: 'cloud_resource',
  aws_resource: 'cloud_resource',
  azure_resource: 'cloud_resource',
  gcp_resource: 'cloud_resource',
  tls_certificate: 'certificate',
  certificate_serial: 'certificate',
  x509: 'certificate',
};

export function normalizeGraphKind(kind: string): string {
  const normalized = String(kind ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return KIND_ALIASES[normalized] ?? normalized;
}

export function stableHash(value: string): number {
  let hash = 2166136261;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

export function hslToHex(hue: number, saturation: number, lightness: number): string {
  const h = ((hue % 360) + 360) % 360;
  const s = Math.max(0, Math.min(100, saturation)) / 100;
  const l = Math.max(0, Math.min(100, lightness)) / 100;
  const chroma = (1 - Math.abs(2 * l - 1)) * s;
  const segment = h / 60;
  const x = chroma * (1 - Math.abs((segment % 2) - 1));
  let red = 0;
  let green = 0;
  let blue = 0;
  if (segment < 1) [red, green, blue] = [chroma, x, 0];
  else if (segment < 2) [red, green, blue] = [x, chroma, 0];
  else if (segment < 3) [red, green, blue] = [0, chroma, x];
  else if (segment < 4) [red, green, blue] = [0, x, chroma];
  else if (segment < 5) [red, green, blue] = [x, 0, chroma];
  else [red, green, blue] = [chroma, 0, x];
  const match = l - chroma / 2;
  const toHex = (channel: number) =>
    Math.round((channel + match) * 255).toString(16).padStart(2, '0');
  return `#${toHex(red)}${toHex(green)}${toHex(blue)}`;
}

export function dynamicKindColor(kind: string): string {
  const normalized = normalizeGraphKind(kind);
  const hue = stableHash(normalized) % 360;
  return hslToHex(hue, 68, 52);
}

export function humanizeGraphKind(kind: string): string {
  const normalized = normalizeGraphKind(kind);
  const words = normalized.replace(/[_-]+/g, ' ').trim();
  return words
    ? words
        .split(/\s+/)
        .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
        .join(' ')
    : 'Other';
}

const FALLBACK_SHAPES: GraphKindShape[] = [
  'ellipse',
  'diamond',
  'tag',
  'octagon',
];

export function metaForKind(kind: string): GraphKindMeta {
  const normalized = normalizeGraphKind(kind);
  const known = GRAPH_KIND_BY_NAME[normalized];
  if (known) return known;

  const fallbackShape = FALLBACK_SHAPES[stableHash(normalized) % FALLBACK_SHAPES.length];
  const points = SHAPE_POINTS[fallbackShape];
  return {
    kind: normalized || 'key',
    label: humanizeGraphKind(normalized),
    color: dynamicKindColor(normalized),
    hint: 'A correlation kind not listed in the canonical visual vocabulary.',
    shape: fallbackShape,
    ...(points ? { points } : {}),
    width: 28,
    height: 26,
    fill: 0.76,
  };
}

export function kindColorFor(kind: string): string {
  return metaForKind(kind).color;
}

function parseSearchWindowTimestamp(value: string | null | undefined): {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
} | null {
  const match = String(value ?? '').match(
    /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})(?::[0-9]{2}(?:\.[0-9]+)?|)(?:Z|[+-][0-9]{2}:?[0-9]{2})?$/,
  );
  if (!match) return null;
  return {
    year: Number(match[1]),
    month: Number(match[2]),
    day: Number(match[3]),
    hour: Number(match[4]),
    minute: Number(match[5]),
  };
}

export function formatSearchWindowNodeLabel(
  earliest: string | null | undefined,
  latest: string | null | undefined,
): string {
  const start = parseSearchWindowTimestamp(earliest);
  const end = parseSearchWindowTimestamp(latest);
  if (!start || !end) return 'Search window';

  const time = (value: { hour: number; minute: number }) =>
    `${String(value.hour).padStart(2, '0')}:${String(value.minute).padStart(2, '0')}`;
  const date = (value: { day: number; month: number }) =>
    `${String(value.day).padStart(2, '0')} ${SEARCH_WINDOW_MONTHS[value.month - 1]}`;

  if (start.year === end.year && start.month === end.month && start.day === end.day) {
    return `${date(start)} · ${time(start)}–${time(end)}`;
  }
  return `${date(start)} ${time(start)} → ${date(end)} ${time(end)}`;
}

export function formatSearchWindowDetail(
  earliest: string | null | undefined,
  latest: string | null | undefined,
  searchTime: string | null | undefined,
): string {
  const parts: string[] = [];
  if (earliest) parts.push(`Start: ${earliest}`);
  if (latest) parts.push(`End: ${latest}`);
  if (searchTime) parts.push(`Search time: ${searchTime}`);
  return parts.join('\n');
}

export function kindShapeFor(kind: string): {
  points?: number[];
  round?: boolean;
  clock?: boolean;
  height: number;
} {
  const meta = metaForKind(kind);
  if (meta.points) return { points: meta.points, height: meta.height };
  if (meta.shape === 'clock') return { round: true, clock: true, height: meta.height };
  if (meta.shape === 'ellipse') return { round: true, height: meta.height };
  return {
    points: SHAPE_POINTS[meta.shape] ?? FALLBACK_SHAPE_POINTS,
    height: meta.height,
  };
}

const KNOWN_ROLE_FAMILIES: Record<string, string> = {
  'initial-access': '#f97316',
  initial_access: '#f97316',
  supply_chain: '#f59e0b',
  execution: '#dc2626',
  persistence: '#ea580c',
  privilege_escalation: '#ef4444',
  defense_evasion: '#fbbf24',
  stealth: '#fbbf24',
  credential_access: '#e11d48',
  discovery: '#fb923c',
  reconnaissance: '#fb923c',
  lateral_movement: '#f97316',
  collection: '#d97706',
  exfiltration: '#be123c',
  command_and_control: '#dc2626',
  impact: '#b91c1c',
  resource_development: '#c2410c',
};

export function normalizeRoleFamily(role: string): string {
  const first = String(role ?? '')
    .trim()
    .split(':', 1)[0]
    .trim()
    .toLowerCase();
  return first
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

export function dynamicRoleColor(role: string): string {
  const normalized = String(role ?? '').trim().toLowerCase().replace(/\s+/g, ' ');
  const warmSlots = [5, 18, 28, 38, 48, 0, 332, 348, 358];
  const hue = warmSlots[stableHash(normalized) % warmSlots.length];
  return hslToHex(hue, 82, 52);
}

export function observationColor(role?: string | null): string {
  const value = String(role ?? '').trim();
  if (!value) return '#64748b';

  if (normalizeRoleFamily(value) === 'general' && value.toLowerCase() === 'general:intrusion') {
    return '#f97316';
  }

  const family = normalizeRoleFamily(value);
  const known = KNOWN_ROLE_FAMILIES[family];
  if (known) return known;
  return dynamicRoleColor(value);
}

export function graphNodeVisualColor(kind: string, label?: string | null): string {
  const normalized = normalizeGraphKind(kind);
  return normalized === 'observation'
    ? observationColor(label)
    : kindColorFor(normalized);
}

const EDGE_KIND_ENTITY_KINDS: Record<string, string> = {
  OBSERVED_ON: 'host',
  INVOLVES_USER: 'user',
  USES_IP: 'ip',
  QUERIED_DOMAIN: 'domain',
  MATCHES_HASH: 'hash',
  INVOKES_PROCESS: 'process_guid',
  INVOLVES_PROCESS: 'process_name',
  USES_URL: 'url',
  TOUCHES_FILE: 'file',
  WRITES_REGISTRY: 'registry',
  EXECUTES_COMMAND: 'command',
  CONTRIBUTES_KEY: 'key',
};

export function graphEdgeVisualColor(
  kind: string,
  role?: string | null,
  entityKind?: string | null,
  correlationColor = '#334155',
): string {
  if (kind === 'CORRELATION') return correlationColor;
  if (kind === 'OBSERVATION') return observationColor(role);
  return kindColorFor(entityKind ?? EDGE_KIND_ENTITY_KINDS[kind] ?? 'key');
}
