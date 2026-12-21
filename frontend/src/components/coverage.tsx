import { StackIcon, SUPPORTED } from "@/components/stack-badge";
import { Badge } from "@/components/ui/badge";
import type { StackApp } from "@/lib/useRun";

// Detected but not scanned yet — the "none" entries in backend/proofpatch/detect.py. No timeline
// is promised, so none is claimed.
const DETECTED_ONLY: StackApp[] = [
  { path: ".", framework: "Koa", language: "JavaScript", support: "none" },
  { path: ".", framework: "Hapi", language: "JavaScript", support: "none" },
  { path: ".", framework: "AdonisJS", language: "TypeScript", support: "none" },
  { path: ".", framework: "Sails", language: "JavaScript", support: "none" },
  { path: ".", framework: "LoopBack", language: "TypeScript", support: "none" },
  { path: ".", framework: "Starlette", language: "Python", support: "none" },
  { path: ".", framework: "aiohttp", language: "Python", support: "none" },
  { path: ".", framework: "Sanic", language: "Python", support: "none" },
  { path: ".", framework: "Bottle", language: "Python", support: "none" },
  { path: ".", framework: "Other PHP", language: "PHP", support: "none" },  // plain PHP, Symfony, WordPress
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
    note: "JavaScript, TypeScript, Go, Python and PHP. Exploited in a sandbox, patched, and re-attacked.",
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

/** The landing page's answer to "will it work on my repo?", before anything is pasted. A logo wall:
 *  the frameworks proven end to end, big; the ones only detected, small and muted. */
export function Coverage() {
  const full = TIERS.find((t) => t.key === "full")!.apps;
  const mapped = TIERS.find((t) => t.key === "map")!.apps;
  return (
    <section id="coverage" aria-labelledby="coverage-title" className="mt-24 flex flex-col gap-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 id="coverage-title" className="font-heading text-4xl font-black tracking-[-0.03em]">
          What it scans
        </h2>
        <p className="max-w-[60ch] text-sm text-muted-foreground">
          Detected from the repo, no setup. Each one is exploited in a sandbox, patched and re-attacked.
        </p>
      </div>

      <ul className="grid list-none grid-cols-2 gap-px bg-border p-0 shadow-card sm:grid-cols-4 lg:grid-cols-7">
        {[...full, ...mapped].map((a) => (
          <li
            key={a.framework}
            className="group/stack flex flex-col items-center justify-center gap-3 bg-card px-4 py-8 text-center"
            title={`${a.framework} · ${a.language}`}
          >
            <StackIcon app={a} size={40} />
            <span className="text-sm font-medium">{a.framework}</span>
            {a.support === "map" && <Badge variant="default">Found, not yet proven</Badge>}
          </li>
        ))}
      </ul>

      <p className="flex flex-wrap items-center gap-x-3 gap-y-2 text-xs text-muted-foreground">
        <span>Detected, not scanned yet:</span>
        {DETECTED_ONLY.map((a) => (
          <span key={a.framework} className="inline-flex items-center gap-1.5">
            <StackIcon app={a} size={14} />
            {a.framework}
          </span>
        ))}
        <span>and other major frameworks.</span>
      </p>
    </section>
  );
}
