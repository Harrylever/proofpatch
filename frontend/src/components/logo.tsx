import { MARK_PATHS, MARK_VIEWBOX } from "@/lib/brand"
import { cn } from "@/lib/utils"

/**
 * The proofpatch mark. Mono (currentColor) by default, so it follows the theme's ink;
 * `color` paints the found half exploit red and the patched half fixed green.
 */
export function Mark({ color = false, className }: { color?: boolean; className?: string }) {
  return (
    <svg viewBox={MARK_VIEWBOX} aria-hidden focusable="false" className={cn("size-3.5 shrink-0", className)}>
      <path d={MARK_PATHS.broken} fill={color ? "var(--exploit)" : "currentColor"} />
      <path d={MARK_PATHS.patched} fill={color ? "var(--fixed)" : "currentColor"} />
    </svg>
  )
}
