"use client";

import { useCallback, useEffect, useState, useSyncExternalStore, Fragment } from "react";
import { ClosingCta } from "@/components/closing";
import { Cost } from "@/components/cost";
import { HeroLoop } from "@/components/hero-loop";
import { Coverage } from "@/components/coverage";
import { ExampleProof } from "@/components/example-proof";
import { Findings } from "@/components/findings";
import { Gallery } from "@/components/gallery";
import { Mark } from "@/components/logo";
import { CyclingWord } from "@/components/motion/cycling-word";
import { Reveal } from "@/components/motion/reveal";
import { PathFunnel } from "@/components/path-funnel";
import { GuardCard } from "@/components/guard-card";
import { ProofBench } from "@/components/proof-bench";
import { ProposedProof, Report, ReportDownloads } from "@/components/report";
import { RunForm } from "@/components/run-form";
import { SiteFooter } from "@/components/site-footer";
import { SectionLabel } from "@/components/section-label";
import { StackBadge, StackIcon, SUPPORTED, frameworkName } from "@/components/stack-badge";
import { StepRail } from "@/components/step-rail";
import { ThemeToggle } from "@/components/theme-toggle";
import { TracePanel } from "@/components/trace-panel";
import { TrustNote } from "@/components/trust";
import { getHealth, getReport, normalizeRepoUrl, startRun, type Health, type Mode, type RunReportText } from "@/lib/api";
import { shortSource } from "@/lib/format";
import { useRun } from "@/lib/useRun";
import { cn } from "@/lib/utils";
import { HugeiconsIcon } from "@hugeicons/react";
import { GithubIcon } from "@hugeicons/core-free-icons";
import { Button } from "@/components/ui/button";

const DEMO_URL = "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-nest";

// The open run lives in the URL (?run=<id>), so a refresh or a shared link replays it.
const NAVIGATE = "proofpatch:navigate";
function subscribeUrl(onChange: () => void) {
  window.addEventListener("popstate", onChange);
  window.addEventListener(NAVIGATE, onChange);
  return () => {
    window.removeEventListener("popstate", onChange);
    window.removeEventListener(NAVIGATE, onChange);
  };
}
const readRunParam = () => new URLSearchParams(window.location.search).get("run");
const noRunOnServer = () => null;

export function Home() {
  const runId = useSyncExternalStore(subscribeUrl, readRunParam, noRunOnServer);
  const [health, setHealth] = useState<Health | null>(null);
  const [workerDown, setWorkerDown] = useState(false);
  const [cliReport, setCliReport] = useState<RunReportText | null>(null);
  const run = useRun(runId);

  const open = useCallback((id: string | null) => {
    setCliReport(null);
    window.history.pushState(null, "", id ? `?run=${id}` : window.location.pathname);
    window.dispatchEvent(new Event(NAVIGATE));
    window.scrollTo({ top: 0 });
  }, []);

  const refreshHealth = useCallback(() => {
    getHealth()
      .then((h) => {
        setHealth(h);
        setWorkerDown(false);
      })
      .catch(() => setWorkerDown(true));
  }, []);
  useEffect(refreshHealth, [refreshHealth]);

  // a finished run frees the worker; the gallery refetches when it remounts on the home view
  useEffect(() => {
    if (run.finished) refreshHealth();
  }, [run.finished, refreshHealth]);

  // runs started from the command line have no event record; show their report instead
  useEffect(() => {
    if (runId && run.connection === "lost" && !run.source) {
      getReport(runId)
        .then((r) => setCliReport(r.markdown ? r : null))
        .catch(() => setCliReport(null));
    }
  }, [runId, run.connection, run.source]);

  const live = !!runId && !run.finished && run.connection !== "lost";
  // the map step found routes, but no risky call reachable from user input: nothing for the sandbox to prove
  // the stack check found nothing proofpatch maps, and no routes were mapped either
  const unsupported = !!run.stack && !run.stack.supported && run.steps.map.status === "skipped";
  const noCandidates = run.finished && run.candidates === 0 && !run.error && !unsupported;
  // dependency findings are one per (package, advisory): count distinct packages for the heading
  const depCount = new Set(
    run.suiteFindings.map((f) => {
      const s = f.subject as { package?: string; version?: string };
      return `${s.package}@${s.version}`;
    }),
  ).size;
  const scan = run.scanSummary as {
    lockfiles?: string[];
    packages?: number;
    unchecked?: number;
    unchecked_reason?: string;
    error?: string;
    snapshot_generated_at?: string;
    skipped?: Record<string, string>;
    skipped_entries?: Record<string, string[]>;
    truncated?: boolean;
  } | null;
  const scanText = (() => {
    if (run.scanNote) return run.scanNote;
    if (!scan) return null;
    if (scan.error) return `${scan.error}; results incomplete`;
    const n = scan.packages ?? 0;
    const parts = [
      `${n} package${n === 1 ? "" : "s"} from ${(scan.lockfiles ?? []).join(", ")}`,
      `${scan.unchecked ?? 0} without advisory data (not checked)` +
        (scan.unchecked && scan.unchecked_reason ? ` (${scan.unchecked_reason})` : ""),
    ];
    const skipped = Object.entries(scan.skipped ?? {});
    for (const [lf, why] of skipped) parts.push(`skipped ${lf}: ${why}`);
    const entrySkips = Object.values(scan.skipped_entries ?? {}).reduce((sum, v) => sum + v.length, 0);
    if (entrySkips) parts.push(`${entrySkips} entr${entrySkips === 1 ? "y" : "ies"} skipped (non-registry or unparseable, not checked)`);
    if (scan.truncated) parts.push("package cap reached, later packages not scanned");
    if (scan.snapshot_generated_at) parts.push(`snapshot ${String(scan.snapshot_generated_at).slice(0, 10)}`);
    return parts.join("; ");
  })();
  const proven = run.proof ? run.findings.find((f) => f.id === run.proof!.findingId) : undefined;
  // the demo runs in the sandbox when this worker can prove it, the same rule RunForm uses; otherwise it reasons
  const demoPrepared = (health?.full_sources ?? []).some((s) => normalizeRepoUrl(s.url) === normalizeRepoUrl(DEMO_URL));
  const demoMode: Mode =
    health?.sandbox && (health.public ? demoPrepared || !!health.remote_sandbox : true) ? "full" : "reason";
  const [demoError, setDemoError] = useState<string | null>(null);
  const patching = run.steps.patch.status === "start";
  const patchFailed =
    run.steps.patch.status === "done" && !run.fixed
      ? "The fix did not hold: either the same attack still worked or normal use broke. See the trace."
      : run.steps.patch.status === "skipped"
        ? `No patch: ${run.steps.patch.note ?? "skipped"}.`
        : null;

  // Status dot: hollow while connecting, exploit red when offline or not provable, ink when ready.
  const statusTone =
    health === null && !workerDown
      ? "border border-muted-foreground"
      : workerDown || (health && !health.sandbox)
        ? "bg-exploit"
        : "bg-foreground";

  // overflow-clip, not overflow-hidden: hidden makes a scroll container and breaks the sticky trace panel
  const status: { short: string; full: string } = workerDown
    ? { short: "Worker offline", full: "Worker offline: start it with uv run uvicorn proofpatch.server:app" }
    : !health
      ? { short: "", full: "" }
      : health.public
        ? health.remote_sandbox
          ? { short: "Public · any repo, sandboxed", full: "Public version: any public repo runs in a throwaway sandbox" }
          : health.sandbox
            ? { short: "Public · examples sandboxed", full: "Public version: the examples run in the sandbox" }
            : { short: "Public · reasoning only", full: "Public version: finds and reasons, never runs code" }
        : health.sandbox
          ? { short: "Sandbox ready", full: "Sandbox ready" }
          : { short: "Docker off · find only", full: "Docker is off: runs can find but not prove" };

  return (
    <div className="relative overflow-clip">
      {!runId && <div aria-hidden className="grid-bg pointer-events-none absolute inset-x-0 top-0 h-[760px]" />}
      <div className="relative mx-auto max-w-[1200px] px-4 pb-6 sm:px-6 lg:px-8">
        <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-4 border-b border-border py-6">
          <button
            type="button"
            onClick={() => open(null)}
            className="inline-flex items-center gap-2.5 font-heading text-xl font-semibold tracking-[-0.02em] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            <Mark className="size-5" />
            proofpatch
          </button>
          {!runId && (
            <nav className="hidden gap-6 text-xs font-semibold uppercase tracking-[0.1em] text-muted-foreground lg:flex xl:gap-8">
              <a href="#cost" className="transition-colors hover:text-foreground">Cost</a>
              <a href="#run" className="transition-colors hover:text-foreground">Run a proof</a>
              <a href="#saved" className="transition-colors hover:text-foreground">Saved runs</a>
              <a href="#coverage" className="transition-colors hover:text-foreground">What it scans</a>
            </nav>
          )}
          <div className="flex items-center gap-3">
            <ThemeToggle />
            {/* Short label in the header so it never pushes the nav onto a second row; the full
                sentence is the tooltip and what screen readers hear. */}
            <p
              className="flex items-center gap-2 text-right font-mono text-[11.5px] whitespace-nowrap text-muted-foreground"
              aria-live="polite"
              title={status.full || undefined}
            >
              <span aria-hidden className={cn("inline-block size-1.5 shrink-0", statusTone)} />
              {/* phones get the part before the dot ("Public", "Docker off"); wider screens the whole label */}
              <span aria-hidden className="sm:hidden">{status.short.split(" · ")[0]}</span>
              <span aria-hidden className="hidden sm:inline">{status.short}</span>
              <span className="sr-only">{status.full}</span>
            </p>
          </div>
        </header>

        {!runId ? (
          <>
            <section className="flex flex-col items-center gap-7 pt-20 pb-24 text-center sm:pt-24 sm:pb-36">
              <p className="font-mono text-xs uppercase tracking-[0.1em] text-primary">
                No exploit, no finding. No failed re-attack, no fix.
              </p>
              <h1 className="font-heading text-[clamp(2.25rem,8vw,7rem)] leading-[0.92] font-black tracking-[-0.045em] text-balance">
                Same attack.
                <br />
                Different <CyclingWord className="text-fixed" />
              </h1>
              {/* the problem, in one line, before the demo shows the answer */}
              <p className="max-w-[54ch] text-lg leading-relaxed text-muted-foreground">
                A scanner hands you a list of maybes. proofpatch proves which findings are real, writes the fix, and
                shows the same attack failing.
              </p>
            </section>

            {/* the product itself, replayed from a real run, in place of a paragraph about it */}
            <div className="-mt-10 sm:-mt-20">
              <HeroLoop />
            </div>

            {/* both play their own entrance when scrolled into view, so no Reveal around them */}
            <PathFunnel />
            {/* the split verdict sits under the funnel (it is from the Express demo run, not NodeGoat) */}
            <div className="mt-10">
              <ExampleProof />
            </div>

            {/* the story peaks on the proof, then the price: cost, then the way in */}
            <Reveal delay={60}>
              <Cost />
            </Reveal>

            <Reveal delay={90}>
              <div id="run" className="mx-auto mt-24 max-w-[820px] scroll-mt-8">
                <RunForm health={workerDown ? null : health} busy={!!health?.busy} offline={workerDown} onStarted={open} />
                <TrustNote health={health} offline={workerDown} />
              </div>
            </Reveal>

            <Reveal delay={120}>
              <Gallery onOpen={open} />
            </Reveal>

            {/* coverage is supporting detail after the call to action */}
            <Reveal delay={150}>
              <Coverage />
            </Reveal>

            {/* the closing call to action: the heading and the way in, on a hand-plotted plate */}
            <Reveal delay={180}>
              <ClosingCta />
            </Reveal>
          </>
        ) : (
          <div className="grid gap-8 pt-10 lg:grid-cols-[minmax(0,1fr)_320px]">
            <main className="min-w-0 space-y-8">
              <header className="space-y-5 border-b border-border pb-8">
                <div className="flex flex-wrap items-end justify-between gap-4">
                  <div className="flex min-w-0 flex-col gap-3.5">
                    <p className="flex items-center gap-1.5 font-mono text-xs uppercase tracking-[0.1em] text-primary">
                      {run.source?.startsWith("https://github.com/") && (
                        <HugeiconsIcon icon={GithubIcon} size={15} aria-hidden />
                      )}
                      {unsupported
                        ? "Stopped early"
                        : run.mode === "reason"
                          ? "Reasoning only, nothing run"
                          : "Full run in the sandbox"}
                    </p>
                    <h1 className="font-heading text-[clamp(2.5rem,5vw,4.5rem)] leading-[0.95] font-black tracking-[-0.04em] break-words">
                      {(shortSource(run.source) || runId).split("/").map((part, i) => (
                        <Fragment key={i}>
                          {i > 0 && (
                            <>
                              /<wbr />
                            </>
                          )}
                          {part}
                        </Fragment>
                      ))}
                    </h1>
                  </div>
                  <Button variant="outline" size="sm" onClick={() => open(null)}>
                    New run
                  </Button>
                </div>

                {run.stack && run.stack.apps.length > 0 && (
                  <div className="space-y-1.5">
                    {run.stack.apps.map((a) => (
                      <StackBadge key={`${a.path}:${a.framework}`} app={a} />
                    ))}
                    {run.stackWarning && <p className="text-sm text-exploit">{run.stackWarning}</p>}
                  </div>
                )}

                <dl className="flex flex-wrap gap-x-7 gap-y-1 text-sm">
                  {run.files !== undefined && (
                    <div className="flex gap-1.5">
                      <dt className="sr-only">Files read</dt>
                      <dd>
                        <span className="font-mono font-bold tabular-nums">{run.files}</span>{" "}
                        <span className="text-muted-foreground">
                          {run.files === 1 ? "file" : "files"} read{run.truncated && ", the scan limit"}
                        </span>
                      </dd>
                    </div>
                  )}
                  {run.candidates !== undefined && (
                    <div className="flex gap-1.5">
                      <dt className="sr-only">Candidate paths</dt>
                      <dd>
                        <span className="font-mono font-bold tabular-nums">{run.candidates}</span>{" "}
                        <span className="text-muted-foreground">candidate path{run.candidates === 1 ? "" : "s"}</span>
                      </dd>
                    </div>
                  )}
                  {(run.finished || run.models.length > 0) && (
                    <div className="flex gap-1.5">
                      <dt className="sr-only">Model calls</dt>
                      <dd>
                        <span className="font-mono font-bold tabular-nums">{run.models.length}</span>{" "}
                        <span className="text-muted-foreground">model {run.models.length === 1 ? "call" : "calls"}</span>
                      </dd>
                    </div>
                  )}
                </dl>
              </header>

              <StepRail steps={run.steps} />

              {(() => {
                const detail = Object.values(run.steps).find((s) => s.status === "error" && s.detail)?.detail;
                return detail ? (
                  <details className="text-sm">
                    <summary className="cursor-pointer font-mono text-[12px] text-muted-foreground underline decoration-border underline-offset-4 hover:text-foreground">
                      Show build log
                    </summary>
                    <pre className="mt-2 max-h-[60vh] overflow-auto whitespace-pre-wrap break-words bg-code px-3.5 py-3 font-mono text-[12px] leading-relaxed text-[#f1f2f4]">
                      {detail}
                    </pre>
                  </details>
                ) : null;
              })()}

              {run.error && (
                <p role="alert" className="border-l-2 border-exploit bg-exploit-soft px-4 py-3 text-sm text-exploit">
                  The run stopped: {run.error}
                </p>
              )}
              {run.connection === "lost" && !run.source && (
                <div className="border-y border-border py-6">
                  <SectionLabel>Report</SectionLabel>
                  <p className="mt-2 text-sm text-muted-foreground">
                    This run was started from the command line, so there is no step-by-step record. Its report:
                  </p>
                  {cliReport ? (
                    <>
                      <div className="mt-3">
                        <ReportDownloads runId={runId} markdown={cliReport.markdown ?? ""} prompt={cliReport.prompt} />
                      </div>
                      <pre className="mt-3 max-h-[70vh] overflow-auto whitespace-pre-wrap break-words border border-transparent bg-code px-3.5 py-3 font-mono text-[12.5px] leading-relaxed text-[#f1f2f4] dark:border-border">{cliReport.markdown}</pre>
                    </>
                  ) : (
                    <p className="mt-2 text-sm">No report was saved for this run.</p>
                  )}
                </div>
              )}
              {run.connection === "lost" && run.source && !run.finished && (
                <p className="text-sm text-muted-foreground">Lost the connection to the worker. Reconnecting…</p>
              )}

              {run.proof && (
                <Reveal>
                  <ProofBench finding={proven} proof={run.proof} fix={run.fix} patching={patching} patchFailed={patchFailed} />
                </Reveal>
              )}
              {run.proof && run.finished && (
                <Reveal>
                  <GuardCard source={run.source} proof={run.proof.proof === "marker" ? "marker" : "judged"} />
                </Reveal>
              )}
              {run.proposed && (
                <Reveal>
                  <ProposedProof route={run.findings.find((f) => f.id === run.proposed!.findingId)?.route} plan={run.proposed.plan} />
                </Reveal>
              )}
              {unsupported && run.stack && (
                <section aria-labelledby="unsupported-title" className="bg-card px-5 py-6 shadow-card sm:px-7">
                  <h2 id="unsupported-title" className="font-heading text-xl font-semibold tracking-[-0.02em]">
                    {run.stack.apps.length
                      ? `proofpatch can't scan ${frameworkName(run.stack.apps[0])} code yet`
                      : "proofpatch found no code it can scan here"}
                  </h2>
                  <p className="mt-2 max-w-[62ch] text-[15px] leading-relaxed text-muted-foreground">
                    It reads server code for routes where user input reaches a risky call, then proves and fixes what it
                    finds. These are the frameworks it scans today:
                  </p>
                  <ul className="mt-5 grid gap-3 sm:grid-cols-2">
                    {SUPPORTED.map((a) => (
                      <li key={a.framework} className="flex items-center gap-3">
                        <StackIcon app={a} size={20} />
                        <span className="text-[15px] font-medium">{a.framework}</span>
                        <span className={cn("text-sm", a.support === "full" ? "text-fixed" : "text-muted-foreground")}>
                          {a.support === "full" ? "proven and fixed" : "found, not yet proven"}
                        </span>
                      </li>
                    ))}
                  </ul>
                  <div className="mt-6 flex flex-wrap gap-3">
                    <Button
                      onClick={() => {
                        setDemoError(null);
                        startRun({ source: DEMO_URL }, demoMode)
                          .then((r) => open(r.run_id))
                          .catch((e) => setDemoError(e instanceof Error ? e.message : "The worker did not answer."));
                      }}
                    >
                      Run the NestJS demo
                    </Button>
                    <Button variant="outline" onClick={() => open(null)}>
                      Scan another repo
                    </Button>
                  </div>
                  {demoError && (
                    <p role="alert" className="mt-3 text-sm text-exploit">
                      {demoError}
                    </p>
                  )}
                </section>
              )}
              {(run.suiteFindings.length > 0 || scanText) && (
                <section aria-labelledby="deps-title" className="bg-card px-5 py-6 shadow-card sm:px-7">
                  <SectionLabel>Dependencies</SectionLabel>
                  <h2 id="deps-title" className="mt-2 font-heading text-xl font-semibold tracking-[-0.02em]">
                    {depCount > 0
                      ? `${depCount} confirmed vulnerable ${depCount === 1 ? "dependency" : "dependencies"}`
                      : "Dependency scan"}
                  </h2>
                  {scanText && <p className="mt-1 text-sm text-muted-foreground">Dependency scan: {scanText}.</p>}
                  {depCount > 0 && (
                    <p className="mt-1 text-sm text-muted-foreground">
                      {run.suiteFindings.length} advisory match{run.suiteFindings.length === 1 ? "" : "es"} · Confirmed
                      by advisory match against OSV, not exploited.
                    </p>
                  )}
                  <ul className="mt-4 space-y-2">
                    {run.suiteFindings.map((f) => {
                      const sub = f.subject as { package?: string; version?: string; advisories?: string[]; fixed?: string[] };
                      const reach = f.reachability;
                      const where = reach?.imported
                        ? `imported at ${(reach.import_sites ?? []).join(", ")}`
                        : "not imported in scanned source";
                      return (
                        <li key={f.id} className="border-t border-border pt-2 text-sm">
                          <span className="font-mono font-medium">
                            {sub.package}@{sub.version}
                          </span>{" "}
                          <span className="text-muted-foreground">
                            {(sub.advisories ?? []).join(", ")} · severity {f.severity} · fixed in{" "}
                            {(sub.fixed ?? []).join(", ") || "none published"} · {where}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                </section>
              )}
              {noCandidates && (
                <p className="border-y border-border py-5 text-sm">
                  Nothing to prove: no risky call reachable from user input was found. That is the
                  scanner&apos;s reach, not a clean bill of health — routes were mapped, but no known
                  risky pattern carried user input
                  {run.mode === "full" ? ", so exploit, verify and patch were skipped." : "."}
                </p>
              )}
              {run.finished && run.mode === "full" && !run.proof && !run.error && !noCandidates && !unsupported && (
                (run.steps.verify.status === "error" || run.steps.exploit.status === "error") ? (
                  <p className="border-y border-border py-5 text-sm">
                    The sandbox couldn&apos;t build this repo, so no exploit was attempted. The findings below are leads.
                  </p>
                ) : (
                  <p className="border-y border-border py-5 text-sm">
                    Nothing was proven in the sandbox. The findings below are leads, not confirmed flaws.
                  </p>
                )
              )}
              {run.report && runId && (
                <Reveal delay={80}>
                  <Report runId={runId} markdown={run.report.markdown} prose={run.report.prose} proseBy={run.report.proseBy} prompt={run.report.agentPrompt} />
                </Reveal>
              )}
              <Reveal delay={120}>
                <Findings findings={run.findings} provenId={run.proof?.findingId ?? null} mode={run.mode} />
              </Reveal>
            </main>

            <aside className="lg:sticky lg:top-6 lg:self-start">
              <TracePanel calls={run.models} live={live} finished={run.finished} />
            </aside>
          </div>
        )}

        <SiteFooter />
      </div>
    </div>
  );
}
