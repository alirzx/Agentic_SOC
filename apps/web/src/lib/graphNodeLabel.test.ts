import { describe, expect, it } from 'vitest';

import {
  floatingLabelInkFor,
  labelHaloFor,
  labelInkFor,
  nodeLabelBox,
  nodeLabelMinFontSize,
  wrapNodeLabel,
} from './graphNodeLabel';

describe('wrapNodeLabel', () => {
  it('keeps a short name on one line', () => {
    expect(wrapNodeLabel('localuser')).toEqual(['localuser']);
  });

  it('breaks a long name at a separator', () => {
    expect(wrapNodeLabel('win-dc-974.attackrange.local')).toEqual([
      'win-dc-974.',
      'attackrange.',
      'local',
    ]);
  });

  it('chunks a name with no separators', () => {
    const lines = wrapNodeLabel('abcdefghijklmnopqrst', 8, 4);
    expect(lines.length).toBeGreaterThan(1);
    for (const line of lines) expect(line.length).toBeLessThanOrEqual(8);
  });

  it('elides the tail beyond the line budget', () => {
    const lines = wrapNodeLabel('a-b-c-d-e-f-g-h-i-j-k-l', 4, 2);
    expect(lines).toHaveLength(2);
    expect(lines[1].endsWith('…')).toBe(true);
  });
});

describe('nodeLabelBox', () => {
  it('fits an address on one line and reports the text', () => {
    const box = nodeLabelBox('255.255.255.254');
    expect(box.lines).toEqual(['255.255.255.', '254']);
    expect(box.label).toContain('\n');
    expect(box.width).toBeGreaterThan(28);
  });

  it('grows a node taller for a multi-line label', () => {
    const single = nodeLabelBox('host1', { minHeight: 1 });
    const triple = nodeLabelBox('win-dc-974.attackrange.local', { minHeight: 1 });
    expect(triple.height).toBeGreaterThan(single.height);
  });

  it('widens a narrow silhouette to fit the same text', () => {
    const tag = nodeLabelBox('attackrange.', { fill: 0.9 });
    const diamond = nodeLabelBox('attackrange.', { fill: 0.6 });
    expect(diamond.width).toBeGreaterThan(tag.width);
  });

  it('never shrinks below the kind minimum', () => {
    const box = nodeLabelBox('a', { minWidth: 60, minHeight: 40 });
    expect(box.width).toBe(60);
    expect(box.height).toBe(40);
  });

  it('scales both silhouette dimensions uniformly', () => {
    const standard = nodeLabelBox('host1');
    const doubled = nodeLabelBox('host1', { scale: 2 });
    expect(doubled.width).toBeGreaterThanOrEqual(standard.width * 1.95);
    expect(doubled.width).toBeLessThanOrEqual(standard.width * 2.05);
    expect(doubled.height).toBeGreaterThanOrEqual(standard.height * 1.95);
    expect(doubled.height).toBeLessThanOrEqual(standard.height * 2.05);
  });

  it('uses a larger readable font and compact label for observations', () => {
    const box = nodeLabelBox('powershell', {
      maxChars: 12,
      fontSize: 16,
      lineHeight: 18,
      scale: 1.5,
      labelWidthMultiplier: 1.5,
    });
    expect(box.lines).toEqual(['powershell']);
    expect(box.fontSize).toBe(24);
    expect(box.labelWidth).toBeGreaterThanOrEqual(box.width * 1.49);
  });
});

describe('nodeLabelMinFontSize', () => {
  it('keeps names readable after Cytoscape has fitted a dense graph', () => {
    expect(nodeLabelMinFontSize(4)).toBeGreaterThanOrEqual(11);
    expect(nodeLabelMinFontSize(3)).toBeGreaterThanOrEqual(10);
    expect(nodeLabelMinFontSize(2)).toBeGreaterThanOrEqual(9);
  });

  it('clamps unknown node scales to the dense-graph floor', () => {
    expect(nodeLabelMinFontSize(1)).toBe(9);
    expect(nodeLabelMinFontSize(8)).toBe(12);
  });
});

describe('labelInkFor', () => {
  it('prints dark ink on a light fill', () => {
    expect(labelInkFor('#84cc16')).toBe('#0b1220');
    expect(labelInkFor('#f59e0b')).toBe('#0b1220');
  });

  it('prints white ink on a dark fill', () => {
    expect(labelInkFor('#e11d48')).toBe('#ffffff');
    expect(labelInkFor('#64748b')).toBe('#ffffff');
    expect(labelInkFor('rgb(100, 116, 139)')).toBe('#ffffff');
  });

  it('picks whichever ink is legible on a mid-tone fill', () => {
    // #8b5cf6 sits near the crossover: dark ink measures slightly better.
    expect(labelInkFor('#8b5cf6')).toBe('#0b1220');
  });
});

describe('labelHaloFor', () => {
  it('outlines dark ink with the light halo, in either theme', () => {
    expect(labelHaloFor(labelInkFor('#84cc16'))).toBe('rgba(248, 250, 252, 0.92)');
  });

  it('outlines light ink with the dark halo', () => {
    expect(labelHaloFor(labelInkFor('#e11d48'))).toBe('rgba(2, 6, 23, 0.85)');
  });
});

describe('floatingLabelInkFor', () => {
  it('prints a 3D name white in the dark theme, whatever the node fill is', () => {
    // The bright fills are exactly the ones `labelInkFor` turns near-black, which
    // is what left every 3D name wearing a light halo on the dark canvas.
    expect(labelInkFor('#7cd4fd')).toBe('#0b1220');
    expect(floatingLabelInkFor('dark', '#7cd4fd')).toBe('#ffffff');
    expect(floatingLabelInkFor('dark', '#1f2937')).toBe('#ffffff');
  });

  it('keeps the per-fill pick in the light theme', () => {
    expect(floatingLabelInkFor('light', '#7cd4fd')).toBe(labelInkFor('#7cd4fd'));
    expect(floatingLabelInkFor('light', '#1f2937')).toBe(labelInkFor('#1f2937'));
  });

  it('pairs the white ink with the dark halo', () => {
    expect(labelHaloFor(floatingLabelInkFor('dark', '#7cd4fd'))).toBe('rgba(2, 6, 23, 0.85)');
  });
});
