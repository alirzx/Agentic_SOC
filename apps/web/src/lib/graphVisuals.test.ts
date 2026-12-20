import { describe, expect, it } from 'vitest';

import {
  CANONICAL_CORRELATION_KINDS,
  GRAPH_KIND_BY_NAME,
  URL_LINK_POINTS,
  dynamicRoleColor,
  graphEdgeVisualColor,
  graphNodeVisualColor,
  kindShapeFor,
  metaForKind,
  observationColor,
} from './graphVisuals';

describe('graph visual metadata', () => {
  it('covers every canonical correlation kind with a stable shape and color', () => {
    expect(new Set(CANONICAL_CORRELATION_KINDS).size).toBe(
      CANONICAL_CORRELATION_KINDS.length,
    );

    for (const kind of CANONICAL_CORRELATION_KINDS) {
      const meta = metaForKind(kind);
      expect(meta.kind).toBe(kind);
      expect(meta.label.length).toBeGreaterThan(0);
      expect(meta.color).toMatch(/^#[0-9a-f]{6}$/i);
      expect(meta.shape.length).toBeGreaterThan(0);
    }
  });

  it('gives only observation nodes a hexagon and entity kinds distinct silhouettes', () => {
    expect(metaForKind('observation').shape).toBe('hexagon');
    expect(metaForKind('time_window').shape).toBe('clock');
    expect(metaForKind('time_window').color).toBe('#fde68a');
    expect(kindShapeFor('time_window')).toMatchObject({ round: true, clock: true });
    expect(metaForKind('host').shape).toBe('polygon');
    expect(metaForKind('user').shape).toBe('polygon');
    expect(metaForKind('ip').shape).toBe('diamond');
    expect(metaForKind('domain').shape).toBe('tag');
    expect(metaForKind('process_guid').shape).toBe('polygon');
    expect(metaForKind('process_name').shape).toBe('polygon');
    expect(metaForKind('url').shape).toBe('polygon');
    expect(metaForKind('url').points).toEqual(URL_LINK_POINTS);
    expect(metaForKind('url').shape).not.toBe('ellipse');
    expect(metaForKind('url').shape).not.toBe('hexagon');
    expect(metaForKind('url').shape).not.toBe('octagon');

    for (const kind of CANONICAL_CORRELATION_KINDS) {
      expect(metaForKind(kind).shape).not.toBe('hexagon');
    }

    const domain = metaForKind('domain');
    const file = metaForKind('file');
    const registry = metaForKind('registry');
    const url = metaForKind('url');

    expect(file.shape).toBe('polygon');
    expect(file.color).toBe('#F2B94B');
    expect(registry.shape).toBe('polygon');
    expect(file.points).not.toEqual(registry.points);
    expect(file.points).not.toEqual(domain.points);
    expect(url.points).not.toEqual(file.points);
    expect(url.points).not.toEqual(registry.points);
  });

  it('adds deterministic metadata for unknown kinds', () => {
    const first = metaForKind('future_telemetry_token');
    const second = metaForKind('future_telemetry_token');

    expect(second).toEqual(first);
    expect(first.label).toBe('Future Telemetry Token');
    expect(first.color).toMatch(/^#[0-9a-f]{6}$/i);
    expect(first.hint).toContain('canonical visual vocabulary');
    expect(kindShapeFor('future_telemetry_token')).toHaveProperty('height');
  });

  it('normalizes aliases into the canonical kind vocabulary', () => {
    expect(metaForKind('sha256')).toBe(GRAPH_KIND_BY_NAME.hash);
    expect(metaForKind('process_exec')).toBe(GRAPH_KIND_BY_NAME.process_name);
    expect(metaForKind('http_user_agent')).toBe(GRAPH_KIND_BY_NAME.user_agent);
  });

  it('keeps every observation role in a warm red, orange, amber, or magenta palette', () => {
    const warmRoles = [
      'initial_access:exploit',
      'execution:process',
      'persistence:registry',
      'privilege_escalation:msi',
      'defense_evasion:impair_defenses',
      'credential_access:lsass',
      'lateral_movement:remote_share',
      'collection:data',
      'exfiltration:web',
      'command_and_control:cobalt',
      'impact:ransomware',
      'general:intrusion',
      'future_family:rare_detail',
    ];

    for (const role of warmRoles) {
      const color = observationColor(role);
      expect(color).toMatch(/^#[0-9a-f]{6}$/i);
      expect(['#0d9488', '#0891b2', '#2563eb', '#65a30d', '#6366f1', '#7c3aed'].includes(color)).toBe(false);

      const hue = (() => {
        const red = Number.parseInt(color.slice(1, 3), 16);
        const green = Number.parseInt(color.slice(3, 5), 16);
        const blue = Number.parseInt(color.slice(5, 7), 16);
        const max = Math.max(red, green, blue);
        const min = Math.min(red, green, blue);
        const delta = max - min;
        if (delta === 0) return 0;
        let h = 0;
        if (max === red) h = ((green - blue) / delta) % 6;
        else if (max === green) h = (blue - red) / delta + 2;
        else h = (red - green) / delta + 4;
        return ((h * 60) + 360) % 360;
      })();

      const warmHue = hue <= 75 || hue >= 300;
      expect(warmHue, `${role} resolves to warm color ${color}`).toBe(true);
    }
  });

  it('reserves gray colors for Other key and removes gray kind/role collisions', () => {
    const gray = new Set(['#94a3b8', '#64748b', '#a3a3a3', '#78716c']);

    for (const kind of [...CANONICAL_CORRELATION_KINDS, 'key']) {
      if (kind !== 'key') {
        expect(gray.has(metaForKind(kind).color)).toBe(false);
      }
    }

    expect(metaForKind('key').color).toBe('#94a3b8');
    expect(observationColor('general:intrusion')).not.toBe('#94a3b8');
    expect(observationColor('general:intrusion')).not.toBe('#64748b');
  });

  it('keeps process GUID and process name silhouettes distinct', () => {
    const guid = metaForKind('process_guid');
    const processName = metaForKind('process_name');

    expect(guid.points).not.toEqual(processName.points);
    expect(guid.shape).toBe('polygon');
    expect(processName.shape).toBe('polygon');
  });

  it('returns stable colors for dynamic unknown roles instead of general:intrusion', () => {
    const role = 'future_family:rare_detail';
    expect(observationColor(role)).toBe(dynamicRoleColor(role));
    expect(observationColor(role)).toBe(observationColor(role));
    expect(observationColor(role)).not.toBe(observationColor('future_family:other_detail'));
  });

  it('keeps canonical MITRE role families fixed and distinct C2 roles dynamic', () => {
    expect(observationColor('execution:process')).toBe('#dc2626');
    expect(observationColor('credential_access:lsass')).toBe('#e11d48');
    expect(observationColor('lateral_movement:remote_share')).toBe('#f97316');
    expect(observationColor('general:intrusion')).toBe('#f97316');

    const cobalt = observationColor('c2:cobaltstrike');
    const sliver = observationColor('c2:sliver');
    expect(cobalt).toMatch(/^#[0-9a-f]{6}$/i);
    expect(sliver).toMatch(/^#[0-9a-f]{6}$/i);
    expect(cobalt).not.toBe(sliver);
  });

  it('does not convert unknown general-detail roles into general:intrusion', () => {
    const unknown = 'general:future_variant';
    expect(observationColor(unknown)).toBe(dynamicRoleColor(unknown));
    expect(observationColor(unknown)).not.toBe('#94a3b8');
  });

  it('uses the same node and edge color helpers for 2D and 3D', () => {
    expect(graphNodeVisualColor('observation', 'execution:process')).toBe('#dc2626');
    expect(graphNodeVisualColor('host', 'win-dc')).toBe(GRAPH_KIND_BY_NAME.host.color);
    expect(graphNodeVisualColor('future_telemetry_token', 'future')).toBe(
      metaForKind('future_telemetry_token').color,
    );

    expect(graphEdgeVisualColor('OBSERVATION', 'credential_access:lsass')).toBe('#e11d48');
    expect(graphEdgeVisualColor('CORRELATION', null, null, '#0f766e')).toBe('#0f766e');
    expect(graphEdgeVisualColor('USES_IP', null, 'ip')).toBe(GRAPH_KIND_BY_NAME.ip.color);
    expect(graphEdgeVisualColor('USES_URL')).toBe(GRAPH_KIND_BY_NAME.url.color);
    expect(graphEdgeVisualColor('WRITES_REGISTRY')).toBe(GRAPH_KIND_BY_NAME.registry.color);
    expect(graphEdgeVisualColor('EXECUTES_COMMAND')).toBe(GRAPH_KIND_BY_NAME.command.color);
  });
});
