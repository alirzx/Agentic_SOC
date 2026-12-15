import { displayGraphName, type KnowledgeNode } from '@/lib/tkgGraph';

type Theme = 'light' | 'dark';
type Family = readonly [string, string, string, string];
export const categories: Family[] = [
  ['Infrastructure', '#0369a1', '#38bdf8', 'host ip_address network'],
  ['Identity', '#7c3aed', '#c4b5fd', 'user_account'],
  ['Security activity', '#b45309', '#fbbf24', 'security_event security_alert splunk_notable'],
  ['Detection and intelligence', '#4f46e5', '#a5b4fc', 'detection_rule mitre_technique indicator'],
  ['Investigation', '#047857', '#34d399', 'incident soc_case investigation_run triage_decision'],
  ['Evidence and artifacts', '#475569', '#cbd5e1', 'report evidence_reference ticket'],
];
export const relations: Family[] = [
  ['Observation', '#37749b', '#80bde3', 'observed_on host_observed originated_from involves_user destination_address'],
  ['Detection', '#6156ae', '#aaa4f7', 'detected_by triggered mapped_to_technique'],
  ['Correlation', '#865398', '#d2a4e8', 'correlated_with part_of_case'],
  ['Evidence', '#56697c', '#9db1c3', 'supported_by'],
  ['Investigation', '#197568', '#61ceba', 'has_decision has_report tracked_by_ticket'],
  ['Identity and time', '#485b98', '#93aff8', 'had_ip supersedes'],
];

export function family(groups: Family[], key?: string | null) {
  return groups.find(group => group[3].split(' ').includes(key ?? ''));
}

export function tone(group: Family | undefined, theme: Theme) {
  return group ? group[theme === 'light' ? 1 : 2] : theme === 'light' ? '#526c82' : '#8ea5bd';
}

export function nodeVisual(key: string | null, color?: string | null, shape?: string | null, theme: Theme = 'dark') {
  const group = family(categories, key);
  let fill = tone(group, theme);
  if (!group && color && /^#(?:[\da-f]{3}|[\da-f]{6})$/i.test(color)) {
    const hex = color.length === 4 ? color.slice(1).split('').map(c => c+c).join('') : color.slice(1);
    const [r,g,b] = [0,2,4].map(i => {
      const c = parseInt(hex.slice(i,i+2),16)/255;
      return c <= .04045 ? c/12.92 : ((c+.055)/1.055)**2.4;
    });
    const luminance = .2126*r + .7152*g + .0722*b;
    if (theme === 'light' ? luminance <= .29 : luminance >= .18) fill = color;
  }
  return { color: fill, shape: shape === 'square' ? 'square' : 'circle' };
}

export function nodeLabel(node: KnowledgeNode, duplicate = false) {
  const name = displayGraphName(node.name);
  return node.disambiguator || duplicate ? `${name} · ${node.disambiguator || node.id.slice(-8)}` : name;
}
