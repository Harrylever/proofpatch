"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { Findings } from "@/components/findings";
import { Gallery } from "@/components/gallery";
import { Mark } from "@/components/logo";
import { Reveal } from "@/components/motion/reveal";
import { Typewriter } from "@/components/motion/typewriter";
import { ProofBench } from "@/components/proof-bench";
import { ProposedProof, Report, ReportDownloads } from "@/components/report";
import { RunForm } from "@/components/run-form";
import { SectionLabel } from "@/components/section-label";
import { StackBadge, StackIcon, SUPPORTED, frameworkName } from "@/components/stack-badge";
import { StepRail } from "@/components/step-rail";
import { SupportedStacks } from "@/components/supported-stacks";
import { ThemeToggle } from "@/components/theme-toggle";
import { TracePanel } from "@/components/trace-panel";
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

  return (
    <div className="mx-auto max-w-[1200px] px-4 pb-24 sm:px-6 lg:px-8">
      <header className="flex items-center justify-between gap-4 border-b border-border py-4">
        <button
          type="button"
          onClick={() => open(null)}
          className="inline-flex items-center gap-2 rounded-[2px] font-heading text-[17px] font-semibold tracking-[-0.02em] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <Mark />
          proofpatch
        </button>
        <div className="flex items-center gap-3">
          <ThemeToggle />
          <p className="flex items-center gap-2 text-right font-mono text-[11.5px] text-muted-foreground" aria-live="polite">
            <span aria-hidden className={cn("inline-block size-1.5 shrink-0", statusTone)} />
            {workerDown
              ? "Worker offline: start it with uv run uvicorn proofpatch.server:app"
              : health
                ? health.public
                  ? health.remote_sandbox
                    ? "Public version: any public repo runs in a throwaway sandbox"
                    : health.sandbox
                      ? "Public version: the examples run in the sandbox"
                      : "Public version: finds and reasons, never runs code"
                  : health.sandbox
                    ? "Sandbox ready"
                    : "Docker is off: runs can find but not prove"
                : ""}
          </p>
        </div>
      </header>

      {!runId && (
        <section className="max-w-4xl pb-10 pt-10 sm:pt-16">
          <SectionLabel index="01">Run a proof</SectionLabel>
          <h1 className="mt-4 font-heading text-balance text-[clamp(2.4rem,5.6vw,4.25rem)] font-medium leading-[1.0] tracking-[-0.045em]">
            <Typewriter text="Find a flaw, prove it, fix it, and prove the fix." />
          </h1>
          <p className="mt-5 max-w-[56ch] text-[15.5px] leading-relaxed text-muted-foreground">
            Paste a public GitHub repo. proofpatch only reports what it has exploited in a sandbox, and only calls a
            fix good when the same attack fails against the patched app.
          </p>
          <Reveal variant="draw" className="mt-10 h-px w-full bg-border" />
        </section>
      )}

      <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_320px]">
        <main className="min-w-0 space-y-8">
          {!runId ? (
            <>
              <Reveal delay={60}>
                <RunForm health={workerDown ? null : health} busy={!!health?.busy} onStarted={open} />
              </Reveal>
              <Reveal delay={120} className="space-y-8">
                <Gallery onOpen={open} />
              </Reveal>
              <Reveal delay={180}>
                <SupportedStacks />
              </Reveal>
            </>
          ) : (
            <>
              <header className="space-y-4 border-b border-border pb-5 pt-2">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="flex items-center gap-1.5 text-sm text-muted-foreground">
                      {run.source?.startsWith("https://github.com/") && (
                        <HugeiconsIcon icon={GithubIcon} size={15} aria-hidden />
                      )}
                      {unsupported
                        ? "Stopped early"
                        : run.mode === "reason"
                          ? "Reasoning only, nothing run"
                          : "Full run in the sandbox"}
                    </p>
                    <h1 className="mt-1 truncate font-mono text-[20px] font-medium tracking-[-0.02em]">
                      {shortSource(run.source) || runId}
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

                <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
                  {run.files !== undefined && (
                    <div className="flex gap-1.5">
                      <dt className="sr-only">Files read</dt>
                      <dd>
                        <span className="tabular-nums font-medium">{run.files}</span>{" "}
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
                        <span className="tabular-nums font-medium">{run.candidates}</span>{" "}
                        <span className="text-muted-foreground">candidate path{run.candidates === 1 ? "" : "s"}</span>
                      </dd>
                    </div>
                  )}
                  {(run.finished || run.models.length > 0) && (
                    <div className="flex gap-1.5">
                      <dt className="sr-only">Model calls</dt>
                      <dd>
                        <span className="tabular-nums font-medium">{run.models.length}</span>{" "}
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
                      <pre className="mt-3 max-h-[70vh] overflow-auto whitespace-pre-wrap break-words rounded-none border border-transparent dark:border-border bg-code px-3.5 py-3 font-mono text-[12.5px] leading-relaxed text-[#f1f2f4]">{cliReport.markdown}</pre>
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
                <section aria-labelledby="unsupported-title" className="border border-border bg-card px-5 py-6 sm:px-7">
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
            </>
          )}
        </main>

        <aside className="lg:sticky lg:top-6 lg:self-start">
          <TracePanel calls={run.models} live={live} finished={run.finished} />
        </aside>
      </div>
    </div>
  );
}
