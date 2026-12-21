"use client";

import { useCallback, useEffect, useState, useSyncExternalStore, Fragment } from "react";
import { ClosingCta } from "@/components/closing";
import { Cost } from "@/components/cost";
import { Coverage } from "@/components/coverage";
import { Findings } from "@/components/findings";
import { Gallery } from "@/components/gallery";
import { Benchmarks, Comparison, LabLive, Loop, Platform, Pricing, ProofStrip, SeamHero } from "@/components/landing";
import { Mark } from "@/components/logo";
import { Reveal } from "@/components/motion/reveal";
import { PathFunnel } from "@/components/path-funnel";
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
import { REPO_URL } from "@/lib/site";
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
      {!runId ? (
        <>
          <header className="mx-auto flex w-full max-w-[1240px] flex-wrap items-center justify-between gap-6 px-4 py-5 sm:px-8">
            <button
              type="button"
              onClick={() => open(null)}
              className="inline-flex items-center gap-2.5 font-heading text-xl font-semibold tracking-[-0.03em] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
            >
              <Mark className="size-5" />
              proofpatch
            </button>
            <nav aria-label="Primary" className="hidden flex-wrap gap-7 text-sm lg:flex">
              <a href="#how" className="transition-colors hover:text-signal">How it works</a>
              <a href="#platform" className="transition-colors hover:text-signal">Platform</a>
              <a href="#ledger" className="transition-colors hover:text-signal">Proof ledger</a>
              <a href="#bench" className="transition-colors hover:text-signal">Benchmarks</a>
              <a href="#pricing" className="transition-colors hover:text-signal">Pricing</a>
              <a href={`${REPO_URL}#readme`} target="_blank" rel="noreferrer" className="transition-colors hover:text-signal">Docs</a>
            </nav>
            <div className="flex items-center gap-3">
              <ThemeToggle />
              {/* Short label so it never pushes the nav onto a second row; the full sentence is the tooltip. */}
              <p
                className="flex items-center gap-2 text-right font-mono text-[11.5px] whitespace-nowrap text-quiet"
                aria-live="polite"
                title={status.full || undefined}
              >
                <span aria-hidden className={cn("inline-block size-1.5 shrink-0", statusTone)} />
                <span aria-hidden className="sm:hidden">{status.short.split(" · ")[0]}</span>
                <span aria-hidden className="hidden sm:inline">{status.short}</span>
                <span className="sr-only">{status.full}</span>
              </p>
              <a
                href="#run"
                className="hidden h-10 items-center gap-2 bg-ink px-5 text-xs font-semibold tracking-[0.1em] text-paper uppercase sm:inline-flex"
              >
                Run a proof <span aria-hidden className="font-mono font-normal">↗</span>
              </a>
            </div>
          </header>

          <main>
            <SeamHero health={workerDown ? null : health} busy={!!health?.busy} offline={workerDown} onStarted={open} />
            <ProofStrip />
            <LabLive />
            <Comparison />
            <div className="mx-auto w-full max-w-[1240px] px-4 sm:px-8">
              {/* PathFunnel strands stay: not in the artifact, and a downgrade to lose (docs/PARITY.md D5). */}
              <PathFunnel />
              <Reveal delay={60}>
                <Cost />
              </Reveal>
              <Loop />
              <Platform />
              <Reveal delay={60}>
                <Coverage />
              </Reveal>
            </div>
            <Benchmarks />
            <Reveal delay={90}>
              <div id="run" className="mx-auto mt-24 w-full max-w-[820px] scroll-mt-8 px-4 sm:px-8">
                <RunForm health={workerDown ? null : health} busy={!!health?.busy} offline={workerDown} onStarted={open} />
                <TrustNote health={health} offline={workerDown} />
              </div>
            </Reveal>
            <div className="mx-auto w-full max-w-[1240px] px-4 sm:px-8">
              <Reveal delay={120}>
                <Gallery onOpen={open} />
              </Reveal>
              <Pricing />
              <ClosingCta />
              <SiteFooter />
            </div>
          </main>
        </>
        ) : (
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
              <div className="flex items-center gap-3">
                <ThemeToggle />
                <p
                  className="flex items-center gap-2 text-right font-mono text-[11.5px] whitespace-nowrap text-muted-foreground"
                  aria-live="polite"
                  title={status.full || undefined}
                >
                  <span aria-hidden className={cn("inline-block size-1.5 shrink-0", statusTone)} />
                  <span aria-hidden className="sm:hidden">{status.short.split(" · ")[0]}</span>
                  <span aria-hidden className="hidden sm:inline">{status.short}</span>
                  <span className="sr-only">{status.full}</span>
                </p>
              </div>
            </header>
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
              {run.report && runId && !unsupported && (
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
            <SiteFooter />
          </div>
        )}
    </div>
  );
}
