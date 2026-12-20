/**
 * The box a 2D correlation-graph node needs to hold its own label.
 *
 * The canvas used to print a node's name *under* it, one truncated line wide
 * enough for `win-dc-974.attackrang…`. On a campaign of sixty nodes those
 * lines collided with the next leaf's line and the picture had no names left
 * once the analyst zoomed out. The label now lives inside the silhouette, so the
 * silhouette has to be sized from the text instead of the other way round.
 *
 * Two rules make that sizing stable:
 *
 * * The design unit is a line as wide as an IPv4 address (`255.255.255.254`).
 *   Longer names wrap onto a second and third line, so a leaf grows taller and
 *   wider instead of growing a single line the width of the canvas.
 * * Each shape can only give the text part of its width — a diamond or a roof
 *   is narrow where the text sits — so the box is widened by the kind's own
 *   usable fraction (`fill`).
 *
 * Pure functions: no canvas, no DOM, so the wrap and the box are testable and
 * the element builder stays a single call per node.
 */

export interface NodeLabelBox {
  /** The label with explicit breaks, ready to hand to cytoscape. */
  label: string;
  lines: string[];
  width: number;
  height: number;
  /** Maximum text plate width, which may intentionally exceed the silhouette. */
  labelWidth: number;
  /** Font size in Cytoscape pixels after the uniform scale is applied. */
  fontSize: number;
}

export interface NodeLabelBoxOptions {
  /** Longest line, in characters. 12 ≈ the width of an address without the port. */
  maxChars?: number;
  /** Lines a node may grow to before the tail is elided. */
  maxLines?: number;
  fontSize?: number;
  /** Distance between two baselines, in px. */
  lineHeight?: number;
  /**
   * Fraction of the node's width the text may use at its own vertical band.
   * A square-ish silhouette (roof, diamond, person) gives less than a tag.
   */
  fill?: number;
  /** Inner margin, so the text never touches the outline. */
  padX?: number;
  padY?: number;
  minWidth?: number;
  minHeight?: number;
  /** Uniform silhouette scale after text and kind minimums are calculated. */
  scale?: number;
  /** Permit a label plate wider than the silhouette, such as 1.5 for observations. */
  labelWidthMultiplier?: number;
}

/** Where a name may be broken without inventing a character boundary. */
const SEPARATORS = new Set([' ', '.', '-', '_', ':', '/', '\\', '@']);

/**
 * Average glyph width as a fraction of the font size.
 *
 * Cytoscape's own metrics are only available after the first render, and the
 * box has to exist before the element does. Mixed-case Latin text at 9px runs
 * a little over half the font size per character; the estimate only has to be
 * generous enough that the label fits, never exact.
 */
const CHAR_EM = 0.56;

/**
 * Break a name into lines no longer than `maxChars`.
 *
 * Breaks prefer a separator inside the window (`win-dc-974.` / `attackrange.local`)
 * because a hard cut through a hostname is harder to read than a sentence-sized
 * cut, but a name with no separators is still chunked rather than left long.
 * Text beyond `maxLines` is elided on the last line — the full value is already
 * in the hover card and the inspector, so nothing is lost from the model.
 */
export function wrapNodeLabel(
  value: string,
  maxChars = 12,
  maxLines = 3
): string[] {
  const text = value.replace(/\s+/g, ' ').trim();
  if (!text) return [];
  const lines: string[] = [];
  let rest = text;
  while (rest.length > 0 && lines.length < maxLines) {
    if (rest.length <= maxChars) {
      lines.push(rest);
      rest = '';
      break;
    }
    let cut = maxChars;
    for (let index = maxChars; index > Math.ceil(maxChars / 2); index -= 1) {
      if (SEPARATORS.has(rest[index - 1])) {
        cut = index;
        break;
      }
    }
    lines.push(rest.slice(0, cut).trimEnd());
    rest = rest.slice(cut).trimStart();
  }
  if (rest.length > 0 && lines.length > 0) {
    const last = lines[lines.length - 1];
    lines[lines.length - 1] = `${last.slice(0, Math.max(1, maxChars - 1)).trimEnd()}…`;
  }
  return lines;
}

/**
 * The label and the silhouette that fits it.
 *
 * The width comes from the longest line and the kind's usable fraction; the
 * height from the line count. Both are clamped by the kind's minimum, so a
 * two-letter name does not collapse into a dot.
 */
export function nodeLabelBox(
  value: string,
  options: NodeLabelBoxOptions = {}
): NodeLabelBox {
  const {
    maxChars = 12,
    maxLines = 3,
    fontSize = 12,
    lineHeight = 13,
    fill = 0.8,
    padX = 6,
    padY = 8,
    minWidth = 34,
    minHeight = 28,
    scale = 1,
    labelWidthMultiplier = 1,
  } = options;

  const dimensionScale = Number.isFinite(scale) ? Math.max(0.25, scale) : 1;
  const safeLabelWidthMultiplier = Number.isFinite(labelWidthMultiplier)
    ? Math.max(1, labelWidthMultiplier)
    : 1;
  const lines = wrapNodeLabel(value, maxChars, maxLines);
  const longest = lines.reduce((max, line) => Math.max(max, line.length), 0);
  const textWidth = longest * fontSize * CHAR_EM;
  const width = Math.max(minWidth, textWidth / Math.max(0.2, fill) + padX);
  const height = Math.max(minHeight, lines.length * lineHeight + padY);
  const scaledWidth = Math.round(width * dimensionScale);
  return {
    label: lines.join('\n'),
    lines,
    width: scaledWidth,
    height: Math.round(height * dimensionScale),
    labelWidth: Math.round(scaledWidth * safeLabelWidthMultiplier),
    fontSize: Math.round(fontSize * dimensionScale),
  };
}

/**
 * Minimum rendered font for a 2D node name after Cytoscape fits the graph.
 * Dense campaigns use a 10px floor, while smaller campaigns keep 11-12px.
 */
export function nodeLabelMinFontSize(nodeScale: number): number {
  if (!Number.isFinite(nodeScale) || nodeScale < 2) return 9;
  const scale = Math.max(2, Math.min(4, Math.round(nodeScale)));
  if (scale === 4) return 12;
  if (scale === 3) return 11;
  return 10;
}

/** Relative luminance of an sRGB channel, per WCAG. */
function channelLuminance(channel: number): number {
  const value = channel / 255;
  return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  return (
    0.2126 * channelLuminance(r) + 0.7152 * channelLuminance(g) + 0.0722 * channelLuminance(b)
  );
}

/** `#rrggbb`, `#rgb` and `rgb()/rgba()` — what cytoscape hands back and stores. */
function parseColor(value: string): [number, number, number] | null {
  const text = value.trim();
  const rgba = text.match(/rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)/i);
  if (rgba) return [Number(rgba[1]), Number(rgba[2]), Number(rgba[3])];
  const hex = text.replace('#', '');
  if (hex.length === 3) {
    const [r, g, b] = hex.split('').map((char) => parseInt(char + char, 16));
    return [r, g, b];
  }
  if (hex.length === 6) {
    return [0, 2, 4].map((index) => parseInt(hex.slice(index, index + 2), 16)) as [
      number,
      number,
      number,
    ];
  }
  return null;
}

const LIGHT_INK = '#ffffff';
const DARK_INK = '#0b1220';

/**
 * The readable ink for a label printed *on* a node's fill.
 *
 * Node fills are fixed brand colours shared by both themes, so the label colour
 * cannot follow the theme's ink token: white text on the lime URL chip is
 * invisible, dark text on the purple host is too. Whichever of the two inks has
 * the better WCAG contrast against the fill wins, so every kind stays readable
 * when the graph drops its labels inside the node.
 */
export function labelInkFor(fill: string): string {
  const rgb = parseColor(fill);
  if (!rgb) return LIGHT_INK;
  const luminance = relativeLuminance(rgb);
  const againstLight = 1.05 / (luminance + 0.05);
  const againstDark = (luminance + 0.05) / (relativeLuminance(parseColor(DARK_INK)!) + 0.05);
  return againstDark >= againstLight ? DARK_INK : LIGHT_INK;
}

const LIGHT_HALO = 'rgba(248, 250, 252, 0.92)';
const DARK_HALO = 'rgba(2, 6, 23, 0.85)';

/**
 * The halo a node name needs to stay readable wherever it lands.
 *
 * The ink is chosen against the node's own fill, but a name is not confined to
 * it: the label plate is wider than some silhouettes, and the 3D names float
 * beside their marks with no plate at all. Taking the halo from the theme
 * therefore drew a near-black outline around near-black ink in the dark theme,
 * so those names vanished into the canvas while the light theme read fine. The
 * halo follows the ink instead — dark ink gets the light halo, light ink the
 * dark one — which keeps the name legible on the fill and off it.
 */
export function labelHaloFor(ink: string): string {
  return ink === DARK_INK ? LIGHT_HALO : DARK_HALO;
}

/**
 * The ink for a name that floats *beside* its node instead of on it.
 *
 * `labelInkFor` picks the ink against the node's own fill, which is right for the
 * 2D view where the label is printed inside the silhouette. A 3D name is not on
 * the fill: it hangs next to a small mark on the canvas, so the fill only decides
 * a minority of the pixels behind it. In the dark theme the contrast pick chose
 * near-black ink for the bright marks, and the light halo that came with it made
 * every name a white-outlined block on a near-black canvas. The canvas ink wins
 * there instead — white text with the dark halo — while the light theme keeps the
 * per-fill pick, because a white name on a near-white canvas has nothing to sit
 * against.
 */
export function floatingLabelInkFor(theme: 'light' | 'dark', fill: string): string {
  return theme === 'dark' ? LIGHT_INK : labelInkFor(fill);
}
