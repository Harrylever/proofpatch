import { SectionLabel } from "@/components/section-label";
import { SUPPORT, SUPPORTED, StackIcon } from "@/components/stack-badge";
import { cn } from "@/lib/utils";

// Detected but not scanned yet — the "none" entries in backend/proofpatch/detect.py. No timeline
// is promised, so none is claimed.
const DETECTED_ONLY = "Django, Fastify, Koa, Next.js and other major frameworks";

/** The landing page's answer to "will it work on my repo?", before anything is pasted. */
export function SupportedStacks() {
  // "map" support is the coming-soon tier: routes are already mapped, the sandbox proof is not.
  const comingSoon = SUPPORTED.filter((a) => a.support === "map").map((a) => a.framework);
  const soonList = comingSoon.length > 1 ? `${comingSoon.slice(0, -1).join(", ")} and ${comingSoon[comingSoon.length - 1]}` : comingSoon[0];

  return (
    <section aria-labelledby="supported-title">
      <SectionLabel>What it scans</SectionLabel>
      <h2 id="supported-title" className="sr-only">
        Frameworks proofpatch scans
      </h2>
      <ul className="mt-4 divide-y divide-border border-y border-border">
        {SUPPORTED.map((a) => {
          const s = SUPPORT[a.support] ?? SUPPORT.none;
          return (
            <li key={a.framework} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-3.5">
              <span className="inline-flex items-center gap-2">
                <StackIcon app={a} size={18} />
                <span className="text-[15px] font-medium">{a.framework}</span>
              </span>
              <span className="text-sm text-muted-foreground">{a.language}</span>
              <span className={cn("ml-auto inline-flex items-center gap-1.5 text-sm", s.tone)}>
                <span aria-hidden className={cn("inline-block size-2 rounded-full", s.dot)} />
                {s.text}
              </span>
            </li>
          );
        })}
      </ul>
      <div className="mt-4 space-y-1.5 text-sm">
        {soonList && (
          <p>
            <span className="font-medium">Coming soon</span>
            <span className="text-muted-foreground">
              {" "}
              — the sandbox proof and fix step for {soonList}, whose routes are already mapped.
            </span>
          </p>
        )}
        <p className="text-muted-foreground">Also detected, no timeline yet: {DETECTED_ONLY}.</p>
      </div>
    </section>
  );
}
