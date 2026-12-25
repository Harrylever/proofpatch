import type { FindingCard } from "@/lib/api";
import { cn } from "@/lib/utils";
import { CollapsibleSection } from "./collapsible-section";
import { TagLinks } from "./tag-links";

function status(f: FindingCard, provenId: string | null, mode: string | null, chainIds: string[], alsoProvenIds: string[]) {
  if (f.id === provenId) return { text: "Proven", className: "text-exploit" };
  if (chainIds.includes(f.id)) return { text: "Proven (chain)", className: "text-exploit" };
  if (alsoProvenIds.includes(f.id)) return { text: "Proven, not patched", className: "text-exploit" };
  if (!f.parsed) return { text: "Not scored", className: "text-muted-foreground" };
  if (f.exploitable) return { text: mode === "reason" ? "Found, not yet proven" : "Found, not proven", className: "text-foreground" };
  return { text: "Unlikely", className: "text-muted-foreground" };
}

/** Every path triage scored, most likely first. Only proven paths are facts; the rest are leads. */
export function Findings({
  findings,
  provenId,
  mode,
  chainIds = [],
  alsoProvenIds = [],
}: {
  findings: FindingCard[];
  provenId: string | null;
  mode: string | null;
  /** Findings proven as part of an attack chain (not individually). */
  chainIds?: string[];
  /** Confirmed by a marker after the first proof (a benchmark tries every path); only the first is patched. */
  alsoProvenIds?: string[];
}) {
  if (findings.length === 0) return null;
  const count = `${findings.length} ${findings.length === 1 ? "path" : "paths"}`;
  return (
    <CollapsibleSection title="What the scan found" count={count} note="Only a proven path is a confirmed flaw.">
      <ul className="list-none bg-card p-0 shadow-card">
        {findings.map((f) => {
          const st = status(f, provenId, mode, chainIds, alsoProvenIds);
          const proven = f.id === provenId || chainIds.includes(f.id) || alsoProvenIds.includes(f.id);
          return (
            <li
              key={f.id}
              className={cn(
                "grid gap-x-6 gap-y-2 border-t border-border px-5 py-4 first:border-t-0 sm:grid-cols-[minmax(0,1fr)_auto]",
                proven && "bg-no-surface/60",
              )}
            >
              <span className="min-w-0 text-[15px]">
                <b className="font-mono font-semibold">{f.route}</b>{" "}
                <span className="text-muted-foreground">{f.label ?? f.tags?.title ?? f.vuln_type}</span>
                {f.app && (
                  <span className="ml-2 border border-border px-1.5 font-mono text-[11px] text-muted-foreground">
                    {f.app}
                  </span>
                )}
              </span>
              {f.parsed && (
                <span className="font-mono text-[13px] tabular-nums sm:text-right" aria-label={`risk score ${f.score} of 10`}>
                  {f.score}/10
                </span>
              )}
              <span className="truncate font-mono text-xs text-muted-foreground">
                {f.where} via {f.call}
                {f.via && <>, through {f.via}</>}
              </span>
              <span className={cn("text-sm font-medium sm:text-right", st.className)}>
                {st.text}
              </span>
              {f.reason && <p className="text-sm sm:col-span-2">{f.reason}</p>}
              {(f.guards?.length || f.unresolved?.length) ? (
                <p className="text-xs text-muted-foreground sm:col-span-2">
                  {f.guards?.length ? (
                    <>
                      Recorded guards/decorators: <code className="font-mono">{f.guards.join(", ")}</code> (access
                      control not evaluated).{" "}
                    </>
                  ) : null}
                  {f.unresolved?.length ? (
                    <>The code that decides this was not available to the scan (<code className="font-mono">{f.unresolved[0]}</code>{f.unresolved.length > 1 ? ` and ${f.unresolved.length - 1} more` : ""}), so the score is capped.</>
                  ) : null}
                </p>
              ) : null}
              {f.tags && <TagLinks tags={f.tags} className="sm:col-span-2" />}
            </li>
          );
        })}
      </ul>
    </CollapsibleSection>
  );
}
