/**
 * Fitting the 2D correlation graph into the canvas it is actually drawn in.
 *
 * Two things went wrong with a plain `cy.fit()`:
 *
 * * The canvas is a rectangle and a force layout is roughly round, so fitting a
 *   square picture into a wide panel scales to the height and leaves the sides
 *   empty — the analyst then zooms in by hand to read anything, which is exactly
 *   the zoom the fit just threw away. {@link frameFor} widens the *short* axis of
 *   the settled layout until the picture has the panel's aspect, so the fit can
 *   spend that space on bigger nodes instead of margin.
 * * A relationship label rendered as horizontal text sits across a steep or
 *   vertical edge, which reads as a caption for the wrong line.
 *   {@link readableEdgeAngle} gives each label the angle of its own edge,
 *   flipped by 180° when that would print it upside down.
 *
 * The frame is always expressed *relative to the settled layout*, so opening and
 * closing a side panel — which resizes the canvas over and over — reframes from
 * the same picture instead of stretching whatever was on screen last time.
 *
 * Pure functions: no cytoscape, no DOM.
 */

export interface FramePoint {
  x: number;
  y: number;
}

/**
 * A scale about a fixed centre, expressed against the settled layout.
 *
 * `scaleX`/`scaleY` are 1 for an axis that was left alone and grow (never
 * shrink) for the axis that had to fill more canvas.
 */
export interface FrameTransform {
  scaleX: number;
  scaleY: number;
  centreX: number;
  centreY: number;
}

/**
 * The transform that makes a settled layout fill a canvas of `targetAspect`.
 *
 * Only the deficient axis grows: shrinking would pull node outlines into each
 * other, while growing one axis is free — it is space the canvas already had.
 * The growth is capped so a very wide panel does not turn the picture into a
 * ribbon, and a picture already within 8% of the target is left alone (the
 * distortion would not buy a pixel of zoom).
 *
 * `null` when the layout has no extent to measure (empty or a single point).
 */
export function frameFor(
  natural: ReadonlyMap<string, FramePoint>,
  targetAspect: number,
  maxStretch = 2
): FrameTransform | null {
  if (!Number.isFinite(targetAspect) || targetAspect <= 0) return null;
  if (natural.size < 2) return null;

  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const point of natural.values()) {
    minX = Math.min(minX, point.x);
    maxX = Math.max(maxX, point.x);
    minY = Math.min(minY, point.y);
    maxY = Math.max(maxY, point.y);
  }
  const width = maxX - minX;
  const height = maxY - minY;
  if (width <= 0 || height <= 0) return null;

  const centreX = (minX + maxX) / 2;
  const centreY = (minY + maxY) / 2;
  const currentAspect = width / height;
  if (Math.abs(currentAspect / targetAspect - 1) < 0.08) {
    return { scaleX: 1, scaleY: 1, centreX, centreY };
  }

  const alongX = currentAspect < targetAspect;
  const raw = alongX ? targetAspect / currentAspect : currentAspect / targetAspect;
  const factor = Math.min(Math.max(1, maxStretch), Math.max(1, raw));
  return {
    scaleX: alongX ? factor : 1,
    scaleY: alongX ? 1 : factor,
    centreX,
    centreY,
  };
}

/**
 * Move one point from the frame it is drawn in to the next one.
 *
 * Working in ratios between two transforms — rather than scaling the current
 * positions in place — is what makes repeated reframes safe: the transform is
 * always the same function of the settled layout, so panels opening and closing
 * cannot ratchet the picture wider and wider.
 */
export function reframe(
  point: FramePoint,
  from: FrameTransform,
  to: FrameTransform
): FramePoint {
  const ratioX = from.scaleX === 0 ? 1 : to.scaleX / from.scaleX;
  const ratioY = from.scaleY === 0 ? 1 : to.scaleY / from.scaleY;
  return {
    x: to.centreX + (point.x - to.centreX) * ratioX,
    y: to.centreY + (point.y - to.centreY) * ratioY,
  };
}

/**
 * The angle, in degrees, at which a label on an edge still reads left-to-right.
 *
 * `autorotate` follows the source→target direction blindly, so every edge that
 * points leftward is printed upside down. Normalising the angle into
 * (−90°, 90°] keeps the label on its own line and readable at the same time.
 */
export function readableEdgeAngle(dx: number, dy: number): number {
  if (dx === 0 && dy === 0) return 0;
  const degrees = (Math.atan2(dy, dx) * 180) / Math.PI;
  let angle = degrees;
  if (angle > 90) angle -= 180;
  else if (angle < -90) angle += 180;
  return Math.round(angle * 10) / 10;
}

/**
 * Breathing room for a fit: a few percent of the shorter side.
 *
 * The fixed 56px this replaces was 9% of a 600px-tall panel on every side, so a
 * small graph floated in the middle of the canvas while a large one lost the
 * zoom it could have had.
 */
export function fitPadding(width: number, height: number): number {
  const shorter = Math.min(Math.max(1, width), Math.max(1, height));
  return Math.max(16, Math.min(48, Math.round(shorter * 0.045)));
}
