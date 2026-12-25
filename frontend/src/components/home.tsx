"use client";

import { useCallback, useEffect, useState, useSyncExternalStore, Fragment } from "react";
import Link from "next/link";
import { ClosingCta } from "@/components/closing";
import { Faq } from "@/components/faq";
import { Findings } from "@/components/findings";
import { Gallery } from "@/components/gallery";
import { Benchmarks, Comparison, LabLive, Platform, Pricing, ProofStrip, SeamBand, SeamHero } from "@/components/landing";
import { Mark } from "@/components/logo";
import { Reveal } from "@/components/motion/reveal";
import { PathFunnel } from "@/components/path-funnel";
import { GuardCard } from "@/components/guard-card";
import { OpenPullRequest } from "@/components/open-pull-request";
import { ProofBench } from "@/components/proof-bench";
import { ProposedProof, Report, ReportDownloads } from "@/components/report";
import { RunForm } from "@/components/run-form";
import { AlsoTried, AttackPath, ChainCard, duration, durationLabel, ModelCalls, RunReceipt, RunReplay, useCommit, useSpend } from "@/components/run-view";
import { RunTrail } from "@/components/run-trail";
import { CollapsibleSection } from "@/components/collapsible-section";
import { RunProgress } from "@/components/step-rail";
import { SiteFooter } from "@/components/site-footer";
import { SectionLabel } from "@/components/section-label";
import { StackBadge, StackIcon, SUPPORTED, frameworkName } from "@/components/stack-badge";
import { TrustNote } from "@/components/trust";
import { getHealth, getReport, normalizeRepoUrl, startRun, type Health, type Mode, type RunReportText } from "@/lib/api";
import { shortSource } from "@/lib/format";
import { useRun } from "@/lib/useRun";
import { cn } from "@/lib/utils";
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

export function Home({ headerAuth }: { headerAuth?: React.ReactNode }) {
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

  const live = !!runId && !run.finished && run.connection !== "lost" && run.connection !== "stalled";
  // not over as far as anyone knows, even with the stream down; a command-line run has no stream at all
  const unfinished = !!runId && !run.finished && (run.connection !== "lost" || !!run.source);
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
    const parts = scan.lockfiles?.length
      ? [
          `${n} package${n === 1 ? "" : "s"} from ${scan.lockfiles.join(", ")}`,
          `${scan.unchecked ?? 0} without advisory data (not checked)` +
            (scan.unchecked && scan.unchecked_reason ? ` (${scan.unchecked_reason})` : ""),
        ]
      : ["no lockfile read, so no dependencies were checked"];
    const skipped = Object.entries(scan.skipped ?? {});
    for (const [lf, why] of skipped) parts.push(`skipped ${lf}: ${why}`);
    const entrySkips = Object.values(scan.skipped_entries ?? {}).reduce((sum, v) => sum + v.length, 0);
    if (entrySkips) parts.push(`${entrySkips} entr${entrySkips === 1 ? "y" : "ies"} skipped (non-registry or unparseable, not checked)`);
    if (scan.truncated) parts.push("package cap reached, later packages not scanned");
    if (scan.snapshot_generated_at) parts.push(`snapshot ${String(scan.snapshot_generated_at).slice(0, 10)}`);
    return parts.join("; ");
  })();
  const proven = run.proof ? run.findings.find((f) => f.id === run.proof!.findingId) : undefined;
  const chainProven = !!run.chain?.confirmed;
  const chainIds = chainProven ? run.chain!.hops.map((h) => h.id) : [];
  // marker confirmations only, the same test "Also tried" calls proven; a model's judgement is not proof
  const markerProvenIds = run.attempts.flatMap((a) => (a.stage === "verify" && a.confirmed && a.proof === "marker" ? [a.finding_id] : []));
  // the demo runs in the sandbox when this worker can prove it, the same rule RunForm uses; otherwise it reasons
  const demoPrepared = (health?.full_sources ?? []).some((s) => normalizeRepoUrl(s.url) === normalizeRepoUrl(DEMO_URL));
  const demoMode: Mode =
    health?.sandbox && (health.public ? demoPrepared || !!health.remote_sandbox : true) ? "full" : "reason";
  const [demoError, setDemoError] = useState<string | null>(null);
  const [shared, setShared] = useState(false);
  const spend = useSpend(runId, run.finished);
  const commit = useCommit(runId, run.finished);
  const dur = duration(run);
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
          {/* The header sits on the dark hero: light ink, no fill. */}
          <header className="absolute inset-x-0 top-0 z-20 mx-auto flex w-full max-w-[1120px] flex-wrap items-center justify-between gap-6 px-5 py-6 text-[#fbfaf9] sm:px-8">
            <button
              type="button"
              onClick={() => open(null)}
              className="inline-flex items-center gap-2.5 font-heading text-xl font-semibold tracking-[-0.03em] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#fbfaf9]/60"
            >
              <Mark className="size-5" />
              proofpatch
            </button>
            <nav aria-label="Primary" className="hidden flex-wrap gap-8 text-[15px] text-[#fbfaf9]/75 lg:flex">
              <a href="#how" className="transition-colors hover:text-[#fbfaf9]">How it works</a>
              <a href="#platform" className="transition-colors hover:text-[#fbfaf9]">Platform</a>
              <a href="#pricing" className="transition-colors hover:text-[#fbfaf9]">Pricing</a>
              <a href="#faq" className="transition-colors hover:text-[#fbfaf9]">FAQ</a>
              <Link href="/docs" className="transition-colors hover:text-[#fbfaf9]">Docs</Link>
            </nav>
            <div className="flex items-center gap-5">
              {/* Status is ambient context, not an action: smallest and quietest, first in the row. */}
              <p
                className="hidden items-center gap-2 text-xs whitespace-nowrap text-[#fbfaf9]/50 lg:flex"
                aria-live="polite"
                title={status.full || undefined}
              >
                <span
                  aria-hidden
                  className={cn(
                    "inline-block size-1.5 shrink-0",
                    workerDown || (health && !health.sandbox) ? "bg-fail" : health ? "bg-pass" : "border border-[#fbfaf9]/50",
                  )}
                />
                <span className="sr-only">{status.full}</span>
                <span aria-hidden>{status.short.split(" · ")[0]}</span>
              </p>
              {headerAuth}
            </div>
          </header>

          <main>
            <SeamHero health={workerDown ? null : health} busy={!!health?.busy} offline={workerDown} onStarted={open} />
            <SeamBand />
            <ProofStrip />
            <LabLive />
            <Comparison />
            <div className="mx-auto w-full max-w-[1120px] px-5 sm:px-8">
              {/* PathFunnel strands stay: not in the artifact, and a downgrade to lose (docs/PARITY.md D5). */}
              <PathFunnel />
            </div>
            <Platform receipts={!workerDown && !!health?.receipts} />
            <Benchmarks />
            <Reveal delay={90}>
              <div id="run" className="mx-auto w-full max-w-[1120px] scroll-mt-8 px-5 py-20 sm:px-8 sm:py-28">
                <RunForm health={workerDown ? null : health} busy={!!health?.busy} offline={workerDown} onStarted={open} />
                <TrustNote health={health} offline={workerDown} />
              </div>
            </Reveal>
            <div className="mx-auto w-full max-w-[1120px] px-5 pb-12 sm:px-8">
              <Reveal delay={120}>
                <Gallery onOpen={open} />
              </Reveal>
            </div>
            <Pricing receipts={!workerDown && !!health?.receipts} />
            <Faq />
            <div className="mx-auto w-full max-w-[1120px] px-5 sm:px-8">
              <ClosingCta />
            </div>
          </main>
          <SiteFooter />
        </>
        ) : (
          <>
            <header className="border-b border-hairline bg-card">
              <div className="mx-auto flex max-w-[1320px] flex-wrap items-center justify-between gap-4 px-5 py-4 sm:px-8">
                <div className="flex min-w-0 flex-wrap items-center gap-3 text-sm">
                  <button
                    type="button"
                    onClick={() => open(null)}
                    aria-label="proofpatch home"
                    className="inline-flex items-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                  >
                    <Mark className="size-5" />
                  </button>
                  <span className="text-quiet">Run</span>
                  <span className="font-mono text-[13px] break-all">{shortSource(run.source) || runId}</span>
                </div>
                <div className="flex items-center gap-4">
                  <p className="hidden items-center gap-2 text-sm text-quiet sm:flex" title={status.full || undefined}>
                    <span aria-hidden className={cn("inline-block size-1.5 shrink-0", statusTone)} />
                    {status.short.split(" · ")[0]}
                  </p>
                  <Button variant="outline" size="sm" onClick={() => open(null)}>
                    New run
                  </Button>
                </div>
              </div>
            </header>

            <div className="mx-auto max-w-[1320px] px-5 pt-10 pb-20 sm:px-8">
              <div className="flex flex-wrap items-end justify-between gap-8">
                <div className="min-w-0">
                  <p
                    className={cn(
                      "flex items-center gap-2.5 text-[15px] font-medium",
                      live ? "text-foreground" : (proven || chainProven) && run.fixed ? "text-pass-ink" : "text-quiet",
                    )}
                  >
                    {live && run.caughtUp && (
                      <span aria-hidden className="inline-block size-2 shrink-0 bg-signal motion-safe:animate-[pulse-dot_1.2s_ease-in-out_infinite]" />
                    )}
                    {!run.finished
                      ? run.connection === "stalled"
                        ? "No updates from the worker"
                        : !live
                          ? run.source ? "Connection lost" : "Started from the command line"
                          : !run.caughtUp
                            ? "Loading the run"
                            : run.mode === "reason"
                              ? "Run in progress, reasoning only"
                              : "Run in progress"
                      : unsupported
                        ? "Stopped early"
                        : run.mode === "reason"
                          ? "Reasoning only, nothing run"
                          : chainProven
                            ? run.fixed
                              ? "Attack chain proven and fixed"
                              : "Attack chain proven, not patched"
                            : proven
                              ? run.fixed
                                ? "Proven and fixed"
                                : "Proven, not patched"
                              : "Nothing proven yet"}
                  </p>
                  <h1 className="mt-3.5 font-heading text-[clamp(2.25rem,5vw,4.5rem)] leading-[0.98] font-semibold tracking-[-0.045em] break-words">
                    {proven ? (
                      <>
                        {proven.tags?.title ?? proven.vuln_type} on{" "}
                        <span className="font-mono text-[0.72em] tracking-[-0.02em] break-all">{proven.route}</span>
                      </>
                    ) : chainProven && run.chain ? (
                      run.chain.title
                    ) : (
                      shortSource(run.source) || runId
                    )}
                  </h1>
                  <p className="mt-4 flex flex-wrap items-center gap-x-2 font-mono text-[13px] text-quiet [&>[aria-hidden]:first-child]:hidden">
                    {proven?.tags && <span>{proven.tags.cwe.id}</span>}
                    {commit && (
                      <>
                        <span aria-hidden>·</span>
                        <span title={commit}>commit {commit.slice(0, 7)}</span>
                      </>
                    )}
                    {proven?.where && (
                      <>
                        <span aria-hidden>·</span>
                        <span>{proven.where}</span>
                      </>
                    )}
                    {dur !== null && (
                      <>
                        <span aria-hidden>·</span>
                        <span>{durationLabel(dur)} end to end</span>
                      </>
                    )}
                    {run.files !== undefined && (
                      <>
                        <span aria-hidden>·</span>
                        <span>
                          {run.files} {run.files === 1 ? "file" : "files"} read{run.truncated && ", the scan limit"}
                        </span>
                      </>
                    )}
                    {run.candidates !== undefined && (
                      <>
                        <span aria-hidden>·</span>
                        <span>
                          {run.candidates} candidate path{run.candidates === 1 ? "" : "s"}
                        </span>
                      </>
                    )}
                  </p>
                  {run.stack && run.stack.apps.length > 0 && (
                    <div className="mt-4 space-y-1.5">
                      {run.stack.apps.map((a) => (
                        <StackBadge key={`${a.path}:${a.framework}`} app={a} />
                      ))}
                      {run.stackWarning && <p className="text-sm text-exploit">{run.stackWarning}</p>}
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap gap-3">
                  <Button
                    variant="outline"
                    size="lg"
                    onClick={() => {
                      navigator.clipboard?.writeText(window.location.href).then(
                        () => {
                          setShared(true);
                          window.setTimeout(() => setShared(false), 1800);
                        },
                        () => {},
                      );
                    }}
                  >
                    {shared ? "Link copied" : live ? "Share live run" : "Share replay"}
                  </Button>
                  <Button size="lg" onClick={() => open(null)}>
                    New run
                  </Button>
                </div>
              </div>

              <div className="mt-10 flex flex-wrap items-start gap-8">
                <main className="flex min-w-0 flex-[999_1_640px] flex-col gap-6">
                  {/* the replay is for a run that is over; one in progress shows what it is doing now */}
                  {run.finished || run.connection === "lost" ? (
                    <RunReplay key={runId ?? "none"} run={run} />
                  ) : (
                    (run.caughtUp || run.connection === "stalled") && (
                      <RunProgress run={run} stalled={run.connection === "stalled"} />
                    )
                  )}
                  {(run.finished || run.caughtUp) && <RunTrail entries={run.trail} startedAt={run.startedAt} live={!run.finished} />}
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
                <ProofBench finding={proven} proof={run.proof} fix={run.fix} patching={patching} patchFailed={patchFailed} bare />
              )}
              {run.proof && <AttackPath finding={proven} />}
              {run.chain && <ChainCard chain={run.chain} running={!run.finished} />}
              {run.proposed && (
                <ProposedProof route={run.findings.find((f) => f.id === run.proposed!.findingId)?.route} plan={run.proposed.plan} />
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
              {run.suiteFindings.length > 0 ? (
                <CollapsibleSection
                  title={`${depCount} vulnerable ${depCount === 1 ? "dependency" : "dependencies"}`}
                  count={`${run.suiteFindings.length} ${run.suiteFindings.length === 1 ? "advisory match" : "advisory matches"}`}
                  note="Confirmed by advisory match against OSV, not exploited."
                  summary={scanText && <p className="text-sm text-muted-foreground">Dependency scan: {scanText}.</p>}
                  defaultOpen={false}  // dozens of advisories are common
                >
                  <ul className="list-none bg-card p-0 shadow-card">
                    {run.suiteFindings.map((f) => {
                      const sub = f.subject as { package?: string; version?: string; advisories?: string[]; fixed?: string[] };
                      const reach = f.reachability;
                      const where = reach?.imported
                        ? `imported at ${(reach.import_sites ?? []).join(", ")}`
                        : "not imported in scanned source";
                      return (
                        <li key={f.id} className="border-t border-border px-5 py-4 text-sm wrap-anywhere first:border-t-0">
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
                </CollapsibleSection>
              ) : scanText ? (
                <section aria-labelledby="deps-title" className="bg-card px-5 py-6 shadow-card sm:px-7">
                  <SectionLabel>Dependencies</SectionLabel>
                  <h2 id="deps-title" className="mt-2 font-heading text-xl font-semibold tracking-[-0.02em]">Dependency scan</h2>
                  <p className="mt-1 text-sm text-muted-foreground">Dependency scan: {scanText}.</p>
                </section>
              ) : null}
              {noCandidates && (
                <p className="border-y border-border py-5 text-sm">
                  Nothing to prove: no risky call reachable from user input was found. That is the
                  scanner&apos;s reach, not a clean bill of health — routes were mapped, but no known
                  risky pattern carried user input
                  {run.mode === "full" ? ", so exploit, verify and patch were skipped." : "."}
                </p>
              )}
              {run.finished && run.mode === "full" && !run.proof && !chainProven && !run.error && !noCandidates && !unsupported && (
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
                <Findings findings={run.findings} provenId={run.proof?.findingId ?? null} mode={run.mode} chainIds={chainIds} alsoProvenIds={markerProvenIds} />
              </Reveal>
            </main>

                <aside className="flex min-w-0 flex-[1_1_340px] flex-col gap-6">
                  {!(chainProven && !run.proof) && (
                    <RunReceipt run={run} finding={proven} sourceLabel={shortSource(run.source) || runId || ""} spend={spend} runId={runId} unfinished={unfinished} signing={!!health?.receipts} />
                  )}
                  {runId && run.finished && !run.error && run.proof?.proof === "marker" && run.fixed === true && !!run.fix?.diff.trim() && (
                    <OpenPullRequest
                      key={runId}
                      runId={runId}
                      source={run.source ?? ""}
                      defaultTitle={proven
                        ? `fix(security): ${proven.vuln_type} on ${proven.route}`.slice(0, 72)
                        : "fix(security): apply the proven patch"}
                      configured={health ? !!health.pull_requests : undefined}
                      healthFailed={workerDown}
                      onRetryHealth={refreshHealth}
                    />
                  )}
                  {run.proof && run.finished && (
                    <GuardCard source={run.source} proof={run.proof.proof === "marker" ? "marker" : "judged"} />
                  )}
                  <ModelCalls calls={run.models} live={live} finished={run.finished} />
                  {run.finished && <AlsoTried findings={run.findings} attempts={run.attempts} primaryId={run.proof?.findingId ?? null} />}
                </aside>
              </div>
            </div>
            <SiteFooter />
          </>
        )}
    </div>
  );
}
