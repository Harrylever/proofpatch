import type { ReactNode } from "react";

/** The dependency scan on a run page. The list can run to dozens of advisories, so it starts folded
 *  under its heading and counts; with nothing to list it is a plain card. */
export function DependencyCard({ list, children }: { list: ReactNode; children: ReactNode }) {
  if (!list)
    return (
      <section aria-labelledby="deps-title" className="bg-card px-5 py-6 shadow-card sm:px-7">
        {children}
      </section>
    );
  return (
    <section aria-labelledby="deps-title" className="bg-card shadow-card">
      <details className="group">
        <summary className="flex cursor-pointer list-none items-start justify-between gap-4 px-5 py-6 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50 sm:px-7 [&::-webkit-details-marker]:hidden">
          <div className="min-w-0">{children}</div>
          <span aria-hidden className="shrink-0 text-2xl leading-none text-muted-foreground transition-transform group-open:rotate-45 motion-reduce:transition-none">
            +
          </span>
        </summary>
        {list}
      </details>
    </section>
  );
}
