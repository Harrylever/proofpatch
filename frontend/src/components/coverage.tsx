import { SUPPORTED } from "@/components/stack-badge";
import { cn } from "@/lib/utils";

// Detected but not scanned yet — the "none" entries in backend/proofpatch/detect.py. No timeline
// is promised, so none is claimed.
const DETECTED_ONLY = "Django, Fastify, Koa, Next.js and other major frameworks";

function join(names: string[]): string {
  return names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}` : (names[0] ?? "");
}

/** The landing page's answer to "will it work on my repo?", before anything is pasted. */
export function Coverage() {
  // "map" support is the coming-soon tier: routes are already mapped, the sandbox proof is not.
  const full = SUPPORTED.filter((a) => a.support === "full").map((a) => a.framework);
  const soon = SUPPORTED.filter((a) => a.support === "map").map((a) => a.framework);

  const cells: { figure: string; text: string; accent?: boolean }[] = [
    { figure: String(full.length), text: `Proven and fixed in a sandbox: ${join(full)}` },
    {
      figure: String(soon.length),
      text: `Found, not yet proven: ${join(soon)}. Routes already mapped, sandbox step coming soon.`,
    },
    { figure: "4+", text: `Detected, no timeline yet: ${DETECTED_ONLY}` },
    {
      figure: "auto",
      text: "Every model call goes to Nexus, which picks the model. Each one is shown as the run goes.",
      accent: true,
    },
  ];

  return (
    <section
      id="coverage"
      aria-label="Coverage: what proofpatch scans"
      className="mt-24 grid border-t border-foreground sm:grid-cols-2 lg:grid-cols-4"
    >
      {cells.map((c, i) => (
        <div
          key={c.figure + c.text}
          className={cn(
            "flex flex-col gap-3 pt-7",
            i > 0 && "sm:border-l sm:border-border sm:pl-7",
            i === 2 && "sm:border-l-0 sm:pl-0 lg:border-l lg:pl-7",
            i > 0 && "lg:pr-7",
            i === 0 && "pr-7",
          )}
        >
          <span
            className={cn(
              "font-mono text-5xl font-bold tracking-[-0.03em]",
              c.accent ? "text-primary" : "text-foreground",
            )}
          >
            {c.figure}
          </span>
          <span className="text-sm leading-normal text-muted-foreground">{c.text}</span>
        </div>
      ))}
    </section>
  );
}
