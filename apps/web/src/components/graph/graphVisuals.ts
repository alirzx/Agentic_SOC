import { displayGraphName, type KnowledgeNode } from '@/lib/tkgGraph';

type Theme = 'light' | 'dark';
type Family = readonly [string, string, string, string];
export const categories: Family[] = [
  ['Infrastructure', '#2563AB', '#60A5E8', 'host ip_address network'],
  ['Identity', '#7046B8', '#AC91ED', 'user_account'],
  ['Security activity', '#475569', '#718096', 'security_event security_alert splunk_notable'],
  ['Detection and intelligence', '#4338CA', '#9295F5', 'detection_rule mitre_technique indicator'],
  ['Investigation', '#047857', '#34C99A', 'incident soc_case investigation_run triage_decision'],
  ['Evidence and artifacts', '#57534E', '#A8A29E', 'report evidence_reference ticket'],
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

const accents = new Map([
  ['indicator', ['#B45309', '#F2AE55']],
  ['ip_address', ['#087F8C', '#36C4D5']],
  ['network', ['#315C80', '#739BC4']],
  ['mitre_technique', ['#BE185D', '#F472B6']],
]);

export function isActivity(key: string | null) {
  return family(categories, key)?.[0] === 'Security activity';
}

export function compactName(node: KnowledgeNode) {
  const name = displayGraphName(node.name);
  if (node.type_key === 'host' && /[a-z]/i.test(name) && !name.includes(':')) return name.split('.')[0] || name;
  if (node.type_key === 'mitre_technique') return name.match(/^T\d{4}(?:\.\d{3})?\b/i)?.[0] ?? name;
  if (node.type_key === 'ip_address' || node.type_key === 'user_account') return name;
  if (name.length <= 24) return name;
  return (name.slice(0, 25).replace(/\s+\S*$/, '') || name.slice(0, 24)) + '…';
}

export function compactRelation(value: string) {
  if (value === 'mapped_to_technique') return 'Mapped to';
  return value.replaceAll('_', ' ').replace(/^./, c => c.toUpperCase());
}

export function nodeVisual(key: string | null, color?: string | null, shape?: string | null, theme: Theme = 'dark') {
  const group = family(categories, key);
  const special = accents.get(key ?? '');
  let fill = special ? special[theme === 'light' ? 0 : 1] : tone(group, theme);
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
