import type { FindingCard, ProbeResponse } from "@/lib/api";
import { requestText, splitMarker, visibleText } from "@/lib/format";
import type { Fix, Proof } from "@/lib/useRun";
import { cn } from "@/lib/utils";
import { Reveal } from "./motion/reveal";
import { SectionLabel } from "./section-label";
import { TagLinks } from "./tag-links";

function Pane({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <pre
      className={cn(
        "overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-transparent dark:border-border bg-code px-3.5 py-3 font-mono text-[12.5px] leading-relaxed text-[#f1f2f4]",
        className,
      )}
    >
      {children}
    </pre>
  );
}

function Response({ r, marker, tone }: { r: ProbeResponse; marker: string; tone: "exploit" | "fixed" }) {
  if (r.error) return <Pane>request failed: {r.error}</Pane>;
  const text = visibleText(r.marker_excerpt ?? r.body ?? "").slice(0, 600) || "(empty body)";
  return (
    <Pane>
      <span className="text-[#9aa3b5]">HTTP {r.status}</span>
      {"\n"}
      {splitMarker(text, marker).map((part, i) =>
        part.hit ? (
          <mark
            key={i}
            className={cn(
              "rounded-none px-0.5 font-medium text-background",
              tone === "exploit" ? "mark-sweep bg-transparent" : "bg-fixed",
            )}
          >
            {part.text}
          </mark>
        ) : (
          <span key={i}>{part.text}</span>
        ),
      )}
    </Pane>
  );
}

function Diff({ diff }: { diff: string }) {
  return (
    <pre className="overflow-x-auto border-t border-border bg-transparent py-3 font-mono text-[12.5px] leading-relaxed">
      {diff.split("\n").map((line, i) => (
        <div
          key={i}
          className={cn(
            "px-1",
            line.startsWith("+") && !line.startsWith("+++") && "bg-fixed-soft text-fixed",
            line.startsWith("-") && !line.startsWith("---") && "bg-exploit-soft text-exploit",
            (line.startsWith("@@") || line.startsWith("+++") || line.startsWith("---")) && "text-muted-foreground",
          )}
        >
          {line || " "}
        </div>
      ))}
    </pre>
  );
}

/** The before-and-after: one request, fired at the original app and again at the patched one. */
export function ProofBench({
  finding,
  proof,
  fix,
  patching,
  patchFailed,
}: {
  finding: FindingCard | undefined;
  proof: Proof;
  fix: Fix | null;
  patching: boolean;
  patchFailed: string | null;
}) {
  const steps = proof.plan.steps;
  const hitIndex = (proof.markerSteps[0] ?? steps.length) - 1;
  const attack = steps[hitIndex];
  const setup = steps.slice(0, hitIndex);
  const before = proof.responses[hitIndex];
  const after = fix?.exploitAfter[hitIndex];
  const normal = fix && (fix.checkAfter.find((r) => r.marker_excerpt) ?? fix.checkAfter.at(-1));
  const title = finding?.tags?.title ?? finding?.vuln_type ?? "Flaw";

  return (
    <section aria-labelledby="proof-title" className="border-y border-border py-6">
      <header>
        <SectionLabel>Proof</SectionLabel>
        <h2 id="proof-title" className="mt-2 font-heading text-2xl font-semibold tracking-[-0.03em]">
          {title} on <code className="font-mono text-[0.86em] font-medium">{finding?.route}</code>
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">
          <code className="font-mono">{finding?.where}</code>
          {finding?.via && <> through {finding.via}</>}
        </p>
        {finding?.tags && <TagLinks tags={finding.tags} className="mt-2.5" />}
      </header>

      <div className="mt-5 grid md:grid-cols-2 md:divide-x md:divide-border">
        <Reveal delay={60} className="py-4 md:pr-5">
          <p className="flex items-center gap-2 text-[13px] font-medium text-exploit">
            <span aria-hidden>✕</span>
            Before the patch: the attack works
          </p>
          {setup.length > 0 && (
            <p className="mt-3 text-xs text-muted-foreground">
              After {setup.length === 1 ? "one setup request" : `${setup.length} setup requests`} (
              {setup.map((s) => `${s.method} ${s.path}`).join(", ")}):
            </p>
          )}
          <div className="mt-2 space-y-2">
            <Pane>{requestText(attack)}</Pane>
            {before && <Response r={before} marker={proof.plan.marker} tone="exploit" />}
          </div>
          <p className="mt-3 text-sm text-muted-foreground">
            {proof.proof === "marker" ? (
              <>
                The response contains <code className="font-mono text-foreground">{proof.plan.marker}</code>, which
                is not in the request. It only appears if the payload ran.
              </>
            ) : (
              <>No marker appeared; a model judged the evidence: {proof.judge}</>
            )}
          </p>
        </Reveal>

        <Reveal delay={140} className={cn("border-t border-border py-4 md:border-t-0 md:pl-5", !fix && "text-muted-foreground")}>
          <p className={cn("flex items-center gap-2 text-[13px] font-medium", fix && "text-fixed")}>
            <span aria-hidden>{fix ? "✓" : "·"}</span>
            {fix ? "After the patch: the same attack fails" : patching ? "Patching, then firing the same attack again" : "After the patch"}
          </p>
          {fix && after ? (
            <>
              <div className="mt-2 space-y-2">
                <Pane>{requestText(attack)}</Pane>
                <Response r={after} marker={proof.plan.marker} tone="fixed" />
              </div>
              <p className="mt-3 text-sm text-muted-foreground">
                Same request, byte for byte. <code className="font-mono text-foreground">{proof.plan.marker}</code> is
                gone.
              </p>
            </>
          ) : (
            <p className="mt-3 text-sm">
              {patchFailed ?? (patching ? "Writing a minimal fix and rebuilding the app in a fresh sandbox." : "No patch was run.")}
            </p>
          )}
        </Reveal>
      </div>

      {fix && (
        <div className="space-y-3 border-t border-border pt-4">
          {fix.explanation && <p className="text-sm">{fix.explanation}</p>}
          <Diff diff={fix.diff} />
          {normal && (
            <p className="text-sm text-muted-foreground">
              Normal use still works after the fix: HTTP {normal.status},{" "}
              <span className="text-foreground">&ldquo;{visibleText(normal.marker_excerpt ?? normal.body ?? "").slice(0, 90)}&rdquo;</span>
            </p>
          )}
        </div>
      )}
    </section>
  );
}
