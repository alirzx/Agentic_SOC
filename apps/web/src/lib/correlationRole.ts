/**
 * Human-readable labels for correlation engine roles (`family:detail`).
 *
 * `general:intrusion` is the engine catch-all when the rule name and MITRE
 * techniques do not match a known family — not a specific ATT&CK tactic.
 */

const ROLE_LABELS: Record<string, string> = {
  'general:intrusion': 'Unclassified intrusion',
  'credential_access:lsass': 'Credential access · LSASS',
  'credential_access:ntds': 'Credential access · NTDS',
  'credential_access:spray': 'Credential access · password spray',
  'credential_access:kerberos': 'Credential access · Kerberos',
  'lateral_movement:smb_share': 'Lateral movement · SMB',
  'lateral_movement:remote_service': 'Lateral movement · remote service',
  'command_and_control:http': 'Command & control · HTTP',
  'exfiltration:dns': 'Exfiltration · DNS',
  'privilege_escalation:msi': 'Privilege escalation · MSI',
  'execution:powershell': 'Execution · PowerShell',
  'initial_access:web': 'Initial access · web attack',
  'initial_access:remote_services': 'Initial access · remote services',
  'initial_access:exploit_public': 'Initial access · public exploit',
  'persistence:webshell': 'Persistence · webshell',
  'persistence:server_software': 'Persistence · server software',
  'supply_chain:3cx_dns': 'Supply chain · 3CX DNS',
  'supply_chain:3cx_app': 'Supply chain · 3CX app',
  'supply_chain:software': 'Supply chain',
  'aggregation:risk': 'Risk aggregation',
};

const FAMILY_LABELS: Record<string, string> = {
  general: 'Unclassified',
  credential_access: 'Credential access',
  lateral_movement: 'Lateral movement',
  command_and_control: 'Command & control',
  c2: 'Command & control',
  exfiltration: 'Exfiltration',
  privilege_escalation: 'Privilege escalation',
  execution: 'Execution',
  initial_access: 'Initial access',
  persistence: 'Persistence',
  supply_chain: 'Supply chain',
  discovery: 'Discovery',
  aggregation: 'Aggregation',
};

export function formatCorrelationRole(role?: string | null): string {
  const raw = (role ?? '').trim();
  if (!raw) return 'Observation';
  if (ROLE_LABELS[raw]) return ROLE_LABELS[raw];
  const [family, detail] = raw.split(':', 2);
  const familyLabel = FAMILY_LABELS[family] ?? family.replace(/_/g, ' ');
  if (!detail) return familyLabel;
  if (family === 'general' && detail === 'intrusion') return 'Unclassified intrusion';
  return `${familyLabel} · ${detail.replace(/_/g, ' ')}`;
}

export function correlationRoleHint(role?: string | null): string {
  const raw = (role ?? '').trim();
  if (raw === 'general:intrusion' || raw.startsWith('general:')) {
    return 'Catch-all role: the correlation engine could not map this alert’s rule name or MITRE techniques to a specific ATT&CK family. Use the techniques, kill-chain phases and alert titles below for the real behaviour.';
  }
  return `Correlation role ${raw} — used for case narrative and C2 merge vetoes.`;
}

/** Circled step glyph for attack-path order (①…⑳), else `#N`. */
export function pathStepGlyph(step?: number | null): string | null {
  if (typeof step !== 'number' || step < 1) return null;
  if (step <= 20) return String.fromCodePoint(0x2460 + step - 1);
  return `#${step}`;
}
