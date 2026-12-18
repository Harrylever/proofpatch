import { StackIcon, SUPPORTED } from "@/components/stack-badge";
import { Badge } from "@/components/ui/badge";
import type { StackApp } from "@/lib/useRun";
import { cn } from "@/lib/utils";

// Detected but not scanned yet — the "none" entries in backend/proofpatch/detect.py. No timeline
// is promised, so none is claimed.
const DETECTED_ONLY: StackApp[] = [
  { path: ".", framework: "Django", language: "Python", support: "none" },
  { path: ".", framework: "Fastify", language: "JavaScript", support: "none" },
  { path: ".", framework: "Koa", language: "JavaScript", support: "none" },
  { path: ".", framework: "Next.js", language: "JavaScript", support: "none" },
];

const TIERS: {
  key: string;
  label: string;
  variant: "yes" | "default" | "secondary";
  note: string;
  apps: StackApp[];
  muted?: boolean;
}[] = [
  {
    key: "full",
    label: "Proven and fixed",
    variant: "yes",
    note: "JavaScript, TypeScript and Python. Exploited in a sandbox, patched, and re-attacked.",
    apps: SUPPORTED.filter((a) => a.support === "full"),
  },
  {
    key: "map",
    label: "Found, not yet proven",
    variant: "default",
    note: "Routes already mapped and risks ranked. Sandbox step coming soon.",
    apps: SUPPORTED.filter((a) => a.support === "map"),
  },
  {
    key: "none",
    label: "Detected, no timeline",
    variant: "secondary",
    note: "Recognised in a repo, not scanned yet. Other major frameworks too.",
    apps: DETECTED_ONLY,
    muted: true,
  },
];

/** The landing page's answer to "will it work on my repo?", before anything is pasted. */
export function Coverage() {
  return (
    <section id="coverage" aria-labelledby="coverage-title" className="mt-24 flex flex-col gap-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 id="coverage-title" className="font-heading text-4xl font-black tracking-[-0.03em]">
          What it scans
        </h2>
        <p className="max-w-[60ch] text-sm text-muted-foreground">
          Server code where user input reaches a risky call. Detected from the repo, no setup.
        </p>
      </div>

      <ul className="list-none bg-card p-0 shadow-card">
        {/* A tier with no frameworks (e.g. "found, not yet proven" once everything mapped is proven) is left out. */}
        {TIERS.filter((t) => t.apps.length > 0).map((t) => (
          <li
            key={t.key}
            className="grid gap-x-8 gap-y-4 border-t border-border px-6 py-6 first:border-t-0 md:grid-cols-[240px_minmax(0,1fr)] md:items-center"
          >
            <div className="flex flex-col gap-2">
              <Badge variant={t.variant}>{t.label}</Badge>
              <span className="text-[13px] leading-normal text-muted-foreground">{t.note}</span>
            </div>
            <ul
              className={cn(
                "list-none gap-2 p-0",
                t.muted ? "flex flex-wrap" : "grid grid-cols-2 lg:grid-cols-4",
              )}
            >
              {t.apps.map((a) => (
                <li
                  key={a.framework}
                  className={cn(
                    "flex min-w-0 items-center gap-3 px-4 shadow-popover",
                    t.muted ? "h-11 text-muted-foreground" : "h-14 bg-background",
                  )}
                >
                  <StackIcon app={a} size={t.muted ? 18 : 22} />
                  <span className="flex flex-col leading-tight">
                    <span className={cn("font-medium", t.muted ? "text-sm" : "text-[15px] text-foreground")}>
                      {a.framework}
                    </span>
                    {!t.muted && <span className="font-mono text-[11px] text-muted-foreground">{a.language}</span>}
                  </span>
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
    </section>
  );
}
