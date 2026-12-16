"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { Findings } from "@/components/findings";
import { Gallery } from "@/components/gallery";
import { ProofBench } from "@/components/proof-bench";
import { ProposedProof, Report } from "@/components/report";
import { RunForm } from "@/components/run-form";
import { StepRail } from "@/components/step-rail";
import { TracePanel } from "@/components/trace-panel";
import { getHealth, getReport, type Health } from "@/lib/api";
import { shortSource } from "@/lib/format";
import { useRun } from "@/lib/useRun";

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

export default function Home() {
  const runId = useSyncExternalStore(subscribeUrl, readRunParam, noRunOnServer);
  const [health, setHealth] = useState<Health | null>(null);
  const [workerDown, setWorkerDown] = useState(false);
  const [cliReport, setCliReport] = useState<string | null>(null);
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
      getReport(runId).then(setCliReport).catch(() => setCliReport(null));
    }
  }, [runId, run.connection, run.source]);

  const live = !!runId && !run.finished && run.connection !== "lost";
  const proven = run.proof ? run.findings.find((f) => f.id === run.proof!.findingId) : undefined;
  const patching = run.steps.patch.status === "start";
  const patchFailed =
    run.steps.patch.status === "done" && !run.fixed
      ? "The fix did not hold: either the same attack still worked or normal use broke. See the trace."
      : run.steps.patch.status === "skipped"
        ? `No patch: ${run.steps.patch.note ?? "skipped"}.`
        : null;

  return (
    <div className="mx-auto max-w-[1360px] px-4 pb-24 sm:px-6 lg:px-8">
      <header className="flex items-center justify-between py-5">
        <button type="button" onClick={() => open(null)} className="text-[17px] font-semibold tracking-tight">
          proofpatch
        </button>
        <p className="text-sm text-muted-foreground" aria-live="polite">
          {workerDown
            ? "Worker offline: start it with uv run uvicorn proofpatch.server:app"
            : health
              ? health.public
                ? health.sandbox
                  ? "Public version: the examples run in the sandbox"
                  : "Public version: finds and reasons, never runs code"
                : health.sandbox
                  ? "Sandbox ready"
                  : "Docker is off: runs can find but not prove"
              : ""}
        </p>
      </header>

      {!runId && (
        <div className="max-w-3xl pb-10 pt-8 sm:pt-14">
          <h1 className="text-balance text-4xl font-semibold leading-[1.08] tracking-tight sm:text-[3.4rem]">
            Find a flaw, prove it, fix it, and prove the fix.
          </h1>
          <p className="mt-5 max-w-[62ch] text-lg leading-relaxed text-muted-foreground">
            Paste a public GitHub repo. proofpatch only reports what it has exploited in a sandbox, and only calls a
            fix good when the same attack fails against the patched app.
          </p>
        </div>
      )}

      <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_340px]">
        <main className="min-w-0 space-y-8">
          {!runId ? (
            <>
              <RunForm health={workerDown ? null : health} busy={!!health?.busy} onStarted={open} />
              <Gallery onOpen={open} />
            </>
          ) : (
            <>
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-sm text-muted-foreground">
                    {run.mode === "reason" ? "Reasoning only, nothing run" : "Full run in the sandbox"}
                    {run.files !== undefined && `, ${run.files} file${run.files === 1 ? "" : "s"}`}
                    {run.candidates !== undefined && `, ${run.candidates} candidate path${run.candidates === 1 ? "" : "s"}`}
                  </p>
                  <h1 className="truncate font-mono text-xl font-medium">{shortSource(run.source) || runId}</h1>
                </div>
                <button type="button" onClick={() => open(null)} className="text-sm underline decoration-border underline-offset-4 hover:decoration-foreground">
                  New run
                </button>
              </div>

              <StepRail steps={run.steps} />

              {run.error && (
                <p role="alert" className="rounded-lg border border-exploit/30 bg-exploit-soft px-4 py-3 text-sm text-exploit">
                  The run stopped: {run.error}
                </p>
              )}
              {run.connection === "lost" && !run.source && (
                <div className="rounded-lg border bg-card p-5">
                  <p className="text-sm text-muted-foreground">
                    This run was started from the command line, so there is no step-by-step record. Its report:
                  </p>
                  {cliReport ? (
                    <pre className="mt-3 max-h-[70vh] overflow-auto whitespace-pre-wrap font-mono text-[12.5px]">{cliReport}</pre>
                  ) : (
                    <p className="mt-2 text-sm">No report was saved for this run.</p>
                  )}
                </div>
              )}
              {run.connection === "lost" && run.source && !run.finished && (
                <p className="text-sm text-muted-foreground">Lost the connection to the worker. Reconnecting…</p>
              )}

              {run.proof && (
                <ProofBench finding={proven} proof={run.proof} fix={run.fix} patching={patching} patchFailed={patchFailed} />
              )}
              {run.proposed && (
                <ProposedProof route={run.findings.find((f) => f.id === run.proposed!.findingId)?.route} plan={run.proposed.plan} />
              )}
              {run.finished && run.mode === "full" && !run.proof && !run.error && (
                <p className="rounded-lg border bg-card px-5 py-4 text-sm">
                  Nothing was proven in the sandbox. The findings below are leads, not confirmed flaws.
                </p>
              )}
              {run.report && runId && (
                <Report runId={runId} markdown={run.report.markdown} prose={run.report.prose} proseBy={run.report.proseBy} />
              )}
              <Findings findings={run.findings} provenId={run.proof?.findingId ?? null} mode={run.mode} />
            </>
          )}
        </main>

        <aside className="lg:sticky lg:top-6 lg:self-start">
          <TracePanel calls={run.models} live={live} />
        </aside>
      </div>
    </div>
  );
}
