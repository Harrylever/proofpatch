import { cn } from "@/lib/utils";

/** Mono eyebrow above a section. Numbered only where every section is always present. */
export function SectionLabel({
  index,
  children,
  className,
}: {
  index?: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <p className={cn("text-xs font-semibold uppercase tracking-[0.1em] text-muted-foreground", className)}>
      {index && <span className="tabular-nums">{index} — </span>}
      {children}
    </p>
  );
}
