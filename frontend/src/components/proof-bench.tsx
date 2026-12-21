import type { FindingCard, PlanStep, ProbeResponse } from "@/lib/api";
import { requestText, splitMarker, visibleText } from "@/lib/format";
import type { Fix, Proof } from "@/lib/useRun";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { SectionLabel } from "./section-label";
import { markerEvidence } from "@/components/run-view";
import { TagLinks } from "./tag-links";

/** One request: the method line in grey, the body in ink. */
function Request({ step }: { step: PlanStep }) {
  const [head, ...rest] = requestText(step).split("\n");
  return (
    <div className="min-w-0">
      <span className="block text-muted-foreground break-all whitespace-pre-wrap">{head}</span>
      {rest.length > 0 && (
        <span className="block break-all whitespace-pre-wrap wrap-anywhere">{rest.join("\n")}</span>
      )}
    </div>
  );
}

function Response({ r, marker, tone }: { r: ProbeResponse; marker: string; tone: "exploit" | "fixed" }) {
  const color = tone === "exploit" ? "text-exploit" : "text-fixed";
  const surface = tone === "exploit" ? "bg-no-surface" : "bg-yes-surface";
  if (r.error) {
    return (
      <div className="border-t border-dashed border-border pt-3.5">
        <span className={cn("block font-bold", color)}>← request failed</span>
        <span className="block break-all whitespace-pre-wrap wrap-anywhere">{r.error}</span>
      </div>
    );
  }
  const text = visibleText(r.marker_excerpt ?? r.body ?? "").slice(0, 600) || "(empty body)";
  return (
    <div className="min-w-0 border-t border-dashed border-border pt-3.5">
      <span className={cn("block font-bold", color)}>← HTTP {r.status}</span>
      <span className="block break-all whitespace-pre-wrap wrap-anywhere">
        {splitMarker(text, marker).map((part, i) =>
          part.hit ? (
            <mark key={i} className={cn("px-0.5 font-bold", color, surface)}>
              {part.text}
            </mark>
          ) : (
            <span key={i}>{part.text}</span>
          ),
        )}
      </span>
    </div>
  );
}

/** The unified diff as light rows: file and hunk in the header, +/− counts on the right. */
function PatchCard({ fix, normal }: { fix: Fix; normal: ProbeResponse | undefined }) {
  const lines = fix.diff.split("\n");
  const file = (lines.find((l) => l.startsWith("+++ ")) ?? "").replace(/^\+\+\+ (b\/)?/, "");
  const hunk = lines.find((l) => l.startsWith("@@")) ?? "";
  const adds = lines.filter((l) => l.startsWith("+") && !l.startsWith("+++")).length;
  const dels = lines.filter((l) => l.startsWith("-") && !l.startsWith("---")).length;
  const body = lines.filter(
    (l) => !/^(diff |index |\+\+\+|---|@@)/.test(l),
  );

  return (
    <section aria-label="The patch" className="bg-card shadow-card">
      {fix.explanation && (
        <p className="border-b border-border px-5 py-4 text-sm leading-relaxed">{fix.explanation}</p>
      )}
      <div className="flex flex-wrap justify-between gap-x-4 gap-y-1 border-b border-border px-5 py-2.5 font-mono text-xs text-muted-foreground">
        <span className="break-all">
          {file}
          {hunk && <> {hunk}</>}
        </span>
        <span className="shrink-0">
          <span className="text-fixed">+{adds}</span> <span className="text-exploit">−{dels}</span>
        </span>
      </div>
      <div className="overflow-x-auto py-2.5 font-mono text-[12.5px] leading-[1.9]">
        {body.map((line, i) => (
          <span
            key={i}
            className={cn(
              "block whitespace-pre px-5",
              line.startsWith("+") && "bg-yes-surface",
              line.startsWith("-") && "bg-no-surface",
            )}
          >
            {line || " "}
          </span>
        ))}
      </div>
      {normal && (
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-t border-border px-5 py-3.5 text-sm">
          <span className="text-xs font-semibold uppercase tracking-[0.1em] text-fixed">Normal use still works</span>
          <span className="break-all font-mono text-[13px] text-muted-foreground">
            HTTP {normal.status} · {visibleText(normal.marker_excerpt ?? normal.body ?? "").slice(0, 90)}
          </span>
        </div>
      )}
    </section>
  );
}

/** The before-and-after: one request, fired at the original app and again at the patched one. */
export function ProofBench({
  finding,
  proof,
  fix,
  patching,
  patchFailed,
  bare = false,
}: {
  finding: FindingCard | undefined;
  proof: Proof;
  fix: Fix | null;
  patching: boolean;
  patchFailed: string | null;
  /** The run page already carries the title, location and tags at the top. */
  bare?: boolean;
}) {
  const steps = proof.plan.steps;
  const hitIndex = (proof.markerSteps[0] ?? steps.length) - 1;
  const attack = steps[hitIndex];
  const setup = steps.slice(0, hitIndex);
  const before = proof.responses[hitIndex];
  const after = fix?.exploitAfter[hitIndex];
  const normal = fix ? (fix.checkAfter.find((r) => r.marker_excerpt) ?? fix.checkAfter.at(-1)) : undefined;
  const title = finding?.tags?.title ?? finding?.vuln_type ?? "Flaw";
  // where the marker proof found the marker: raw body, Location header, or the sandbox canary (blind SSRF)
  const evidence = proof.proof === "marker" ? markerEvidence(proof.plan.marker, before, proof.binding) : null;

  return (
    <section aria-labelledby="proof-title" className="flex flex-col gap-6">
      {bare ? (
        // the run page carries the visible title; keep a heading so the section keeps its name
        <h2 id="proof-title" className="sr-only">
          {title} on {finding?.route}
        </h2>
      ) : (
      <header className="flex flex-col gap-2">
        <SectionLabel>Proof</SectionLabel>
        <h2 id="proof-title" className="font-heading text-[34px] leading-[1.15] font-extrabold tracking-[-0.02em]">
          {title} on <span className="break-all font-mono text-[0.82em] font-semibold">{finding?.route}</span>
        </h2>
        <span className="font-mono text-[13px] text-muted-foreground">
          {finding?.where}
          {finding?.via && <> via {finding.via}</>}
        </span>
        {finding?.tags && <TagLinks tags={finding.tags} className="mt-1" />}
      </header>
      )}

      <div className="grid overflow-hidden bg-card shadow-popover shadow-panel md:grid-cols-2">
        <div className="flex min-w-0 flex-col">
          <div className="flex items-center justify-between gap-3 border-b border-border bg-no-surface px-5 py-3.5">
            <span className="text-xs font-semibold uppercase tracking-[0.1em]">Before the patch</span>
            <Badge variant="no">Attack works</Badge>
          </div>
          <div className="flex min-w-0 flex-col gap-3.5 p-5 font-mono text-[13px] leading-[1.75]">
            {setup.length > 0 && (
              <span className="break-all whitespace-pre-wrap wrap-anywhere font-sans text-[13px] text-muted-foreground">
                After {setup.length === 1 ? "one setup request" : `${setup.length} setup requests`} (
                {setup.map((s) => `${s.method} ${s.path}`).join(", ")})
              </span>
            )}
            <Request step={attack} />
            {before && <Response r={before} marker={proof.plan.marker} tone="exploit" />}
            <p className="font-sans text-sm leading-normal text-muted-foreground">
              {proof.proof === "marker" ? (
                evidence === "canary" ? (
                  <>
                    The sandbox canary received the request carrying{" "}
                    <code className="break-all font-mono text-foreground">{proof.plan.marker}</code>, which is not in the
                    request. It only arrives if the payload ran.
                  </>
                ) : evidence === "location" ? (
                  <>
                    The response&apos;s Location header carries{" "}
                    <code className="break-all font-mono text-foreground">{proof.plan.marker}</code>, which is not in the
                    request. It only appears if the payload ran.
                  </>
                ) : (
                  <>
                    The response contains <code className="break-all font-mono text-foreground">{proof.plan.marker}</code>, which
                    is not in the request. It only appears if the payload ran.
                  </>
                )
              ) : (
                <>No marker appeared; a model judged the evidence: {proof.judge}</>
              )}
            </p>
          </div>
        </div>

        <div className="flex min-w-0 flex-col border-t border-border md:border-t-0 md:border-l">
          <div
            className={cn(
              "flex items-center justify-between gap-3 border-b border-border px-5 py-3.5",
              fix ? "bg-yes-surface" : "bg-muted",
            )}
          >
            <span className="text-xs font-semibold uppercase tracking-[0.1em]">After the patch</span>
            {fix ? (
              <Badge>Same attack fails</Badge>
            ) : (
              patching && <span className="font-mono text-[11px] text-primary">re-firing…</span>
            )}
          </div>
          {fix && after ? (
            <div className="flex min-w-0 flex-col gap-3.5 p-5 font-mono text-[13px] leading-[1.75]">
              <Request step={attack} />
              <Response r={after} marker={proof.plan.marker} tone="fixed" />
              <p className="font-sans text-sm leading-normal text-muted-foreground">
                Same request, byte for byte. <code className="break-all font-mono text-foreground">{proof.plan.marker}</code> is
                gone.
              </p>
            </div>
          ) : (
            <div className="flex flex-1 flex-col gap-3.5 p-5">
              <p className="text-base font-semibold">
                {patching ? "Patching, then firing the same attack again" : "After the patch"}
              </p>
              <p className="text-sm leading-relaxed text-muted-foreground">
                {patchFailed ?? (patching ? "Writing a minimal fix and rebuilding the app in a fresh sandbox." : "No patch was run.")}
              </p>
              {patching && !patchFailed && (
                <div aria-hidden className="flex flex-col gap-2.5 pt-1.5 motion-safe:animate-[shimmer_1.6s_ease-in-out_infinite]">
                  <div className="h-3 w-[70%] bg-muted" />
                  <div className="h-3 w-[90%] bg-muted" />
                  <div className="h-3 w-2/5 bg-muted" />
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {fix && <PatchCard fix={fix} normal={normal} />}
    </section>
  );
}
