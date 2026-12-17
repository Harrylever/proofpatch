// The proofpatch mark and palette, shared by the header, the icons and the share cards.
//
// The mark is the old ink square cut along its rising diagonal: the upper-left half is the
// flaw as found (exploit), the lower-right half is the patch that closes it (fixed). The gap
// between them is the seam the proof runs along. Drawn on a 32-unit grid.

export const BRAND = {
  ink: "#101114",
  canvas: "#ffffff",
  inkDark: "#f1f2f4",
  canvasDark: "#0d0e11",
  muted: "#6b6f78",
  hairline: "#e3e4e8",
  exploit: "#c0262d",
  fixed: "#1e7a4c",
  route: "#3949ab",
} as const

export const MARK_VIEWBOX = "0 0 32 32"

export const MARK_PATHS = {
  broken: "M0 0H30L0 30Z",
  patched: "M32 2V32H2Z",
} as const

/** The mark as a standalone SVG string, for files and data URLs. */
export function markSvg({
  broken = BRAND.ink,
  patched = BRAND.ink,
  background,
  size = 32,
}: { broken?: string; patched?: string; background?: string; size?: number } = {}) {
  const bg = background ? `<rect width="32" height="32" fill="${background}"/>` : ""
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="${MARK_VIEWBOX}">${bg}<path d="${MARK_PATHS.broken}" fill="${broken}"/><path d="${MARK_PATHS.patched}" fill="${patched}"/></svg>`
}
