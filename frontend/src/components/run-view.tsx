"use client";

import { type ReactNode, Fragment, useEffect, useMemo, useRef, useState } from "react";
import { type Attempt, type FindingCard, type ModelCall, listRuns, type ProbeResponse, receiptUrl, type RunSummary } from "@/lib/api";
import { CALL_LABEL, STEP_LABEL, visibleText } from "@/lib/format";
import { type ChainState, STEPS, type RunState } from "@/lib/useRun";
import { cn } from "@/lib/utils";
import { buttonVariants } from "@/components/ui/button";
import { fetchRunSummary } from "@/lib/run-meta";
import { shortSkipNote } from "@/components/step-rail";

/*
  The run page from the redesign artifact (Proof.dc.html): a replay scrubber, an attack path,
  a proof receipt, model calls with timings and "also tried on this run". Everything is built
  from what the worker actually sends — step timestamps come from the event stream, spend from
  the run list. The signed receipt is offered only when the worker has a signing key.
*/

const clock = (s: number) => {
  const v = Math.max(0, Math.round(s));
  return `${String(Math.floor(v / 60)).padStart(2, "0")}:${String(v % 60).padStart(2, "0")}`;
};

export function duration(run: RunState): number | null {
  if (run.startedAt == null || run.endedAt == null) return null;
  return Math.max(0, run.endedAt - run.startedAt);
}

export function durationLabel(s: number): string {
  if (s < 60) return `${Math.round(s)}s`;
  return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}

/* ── Replay scrubber ──────────────────────────────────────── */

const REPLAY_STEPS: { step: (typeof STEPS)[number]; label: string; tone?: "fail" | "pass" }[] = [
  { step: "ingest", label: "Clone" },
  { step: "map", label: "Map" },
  { step: "triage", label: "Rank" },
  { step: "exploit", label: "Exploit" },
  { step: "verify", label: "Proven", tone: "fail" },
  { step: "patch", label: "Re-fired", tone: "pass" },
  { step: "report", label: "Report" },
];

export function RunReplay({ run }: { run: RunState }) {
  const t0 = run.startedAt;
  const total = useMemo(() => {
    if (t0 == null) return 0;
    const end = run.endedAt ?? Math.max(t0, ...Object.values(run.stepTimes).map((x) => x.done ?? x.start ?? t0));
    return Math.max(0.1, end - t0);
  }, [run.endedAt, run.stepTimes, t0]);

  const [playing, setPlaying] = useState(false);
  // null = the finished run (the default view); a number = the scrub position the user is at
  const [pos, setPos] = useState<number | null>(null);
  const [reduced, setReduced] = useState(false);
  const timer = useRef<number | null>(null);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const apply = () => setReduced(mq.matches);
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, []);

  useEffect(() => {
    if (!playing) return;
    // replay the real duration, compressed to about 18 seconds at most
    const speed = Math.max(1, total / 18);
    timer.current = window.setInterval(() => {
      setPos((p) => {
        const next = (p ?? 0) + speed * 0.1;
        if (next >= total) {
          setPlaying(false);
          return total;
        }
        return next;
      });
    }, 100);
    return () => {
      if (timer.current) window.clearInterval(timer.current);
    };
  }, [playing, total]);

  if (t0 == null) return null;
  const at = (step: (typeof STEPS)[number], which: "start" | "done") => {
    const v = run.stepTimes[step]?.[which];
    return v == null ? null : Math.max(0, v - t0);
  };
  // the finished run until the user plays; then the scrub position, kept when they pause
  const shown = pos === null ? total : Math.min(pos, total);
  // markers only where the run has the matching evidence: a confirmed proof and a held patch
  const provenAt = run.proof || run.chain?.confirmed ? at("verify", "done") : null;
  const refiredAt = run.fixed || run.chain?.fixed ? at("patch", "done") : null;
  const pct = Math.min(100, (shown / total) * 100);
  const shownSkipNotes = new Set<string>();  // the same skip reason is not repeated down the row

  return (
    <section aria-label="Replay" className="bg-lab px-6 py-6 text-[#fbfaf9] sm:px-7">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <button
            type="button"
            aria-label={playing ? "Pause replay" : "Play replay"}
            disabled={reduced}
            onClick={() => {
              if (playing) {
                setPlaying(false);
                return;
              }
              // first play starts at zero, a pause resumes, a finished replay starts over
              setPos((p) => (p === null || p >= total ? 0 : p));
              setPlaying(true);
            }}
            className="grid size-10 place-items-center border border-white/40 text-[#fbfaf9] transition-colors hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/60"
          >
            <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
              {playing ? <path d="M3 2h3.5v12H3zM9.5 2H13v12H9.5z" fill="currentColor" /> : <path d="M4 2l10 6-10 6z" fill="currentColor" />}
            </svg>
          </button>
          <span className="text-[15px] font-medium">Replay</span>
        </div>
        <span className="font-mono text-xs text-lab-quiet tabular-nums">
          {clock(shown)} / {clock(total)}
        </span>
      </div>

      <div className="relative mt-7 h-1 bg-white/12">
        <div className="absolute inset-y-0 left-0 bg-[#fbfaf9]" style={{ width: `${pct}%` }} />
        {provenAt != null && (
          <div aria-hidden className="absolute top-[-6px] h-4 w-0.5 bg-fail" style={{ left: `${(provenAt / total) * 100}%` }} />
        )}
        {refiredAt != null && (
          <div aria-hidden className="absolute top-[-6px] h-4 w-0.5 bg-pass" style={{ left: `${(refiredAt / total) * 100}%` }} />
        )}
      </div>

      <ol className="mt-4 grid list-none grid-cols-4 gap-2 p-0 text-xs leading-4 text-lab-quiet sm:grid-cols-7">
        {REPLAY_STEPS.map(({ step, label, tone }) => {
          const start = at(step, "start");
          const done = at(step, "done");
          const reached = start != null && shown >= start;
          const skipped = run.steps[step].status === "skipped";
          const skipNote = skipped ? run.steps[step].note : undefined;
          const active = playing && reached && (done == null || shown < done) && run.steps[step].status === "start";
          return (
            <li
              key={step}
              className={cn(
                "transition-colors",
                reached && tone === "fail" && "text-fail",
                reached && tone === "pass" && "text-pass",
                active && "text-[#fbfaf9]",
                skipped && "opacity-50",
              )}
              title={STEP_LABEL[step]}
            >
              <span className="block font-mono text-[11px] tabular-nums">{start == null ? "--:--" : clock(start)}</span>
              {label}
              {/* keep the worker's reason for a skipped step (e.g. Server Actions have no URL to fire at) */}
              {skipNote && (() => {
                if (shownSkipNotes.has(skipNote)) return null;
                shownSkipNotes.add(skipNote);
                return <span className="mt-0.5 block text-[11px] leading-3">Skipped: {shortSkipNote(skipNote)}</span>;
              })()}
            </li>
          );
        })}
      </ol>
    </section>
  );
}

/* ── Attack path ──────────────────────────────────────────── */

export function AttackPath({ finding }: { finding: FindingCard | undefined }) {
  if (!finding) return null;
  return (
    <section aria-label="Attack path" className="bg-card p-6 shadow-card sm:px-7">
      <div className="mb-5 flex flex-wrap items-baseline justify-between gap-3">
        <h2 className="m-0 text-xl font-semibold tracking-[-0.02em]">Attack path</h2>
        <span className="font-mono text-xs text-quiet">{finding.where}</span>
      </div>
      <div className="flex flex-wrap items-stretch font-mono text-[13px]">
        <div className="min-w-0 flex-[1_1_180px] px-4 py-3.5 shadow-[inset_0_0_0_1px_var(--ring)]">
          <div className="mb-1.5 font-sans text-[13px] font-medium text-quiet">Request input</div>
          <div className="break-all">{finding.route}</div>
        </div>
        <div aria-hidden className="grid w-10 place-items-center text-quiet">
          →
        </div>
        <div className="min-w-0 flex-[1_1_180px] px-4 py-3.5 shadow-[inset_0_0_0_1px_var(--ring)]">
          <div className="mb-1.5 font-sans text-[13px] font-medium text-quiet">Passed to</div>
          <div className="break-all">{finding.call}</div>
        </div>
        <div aria-hidden className="grid w-10 place-items-center text-quiet">
          →
        </div>
        <div className="min-w-0 flex-[1_1_180px] bg-fail-soft px-4 py-3.5">
          <div className="mb-1.5 font-sans text-[13px] font-medium text-fail-ink">Sink</div>
          <div className="break-all">
            {finding.where}
            {finding.via ? ` · ${finding.via}` : ""}
          </div>
        </div>
      </div>
    </section>
  );
}

/* ── Attack chain (open redirect + SSRF, proven end to end) ── */

export function ChainCard({ chain, running = false }: { chain: ChainState; running?: boolean }) {
  const last = chain.hops.length - 1;
  return (
    <section aria-label="Attack chain" className="bg-card p-6 shadow-card sm:px-7">
      <div className="mb-5 flex flex-wrap items-baseline justify-between gap-3">
        <h2 className="m-0 text-xl font-semibold tracking-[-0.02em]">Attack chain</h2>
        <span className={cn("text-sm", chain.confirmed ? "text-fail-ink" : "text-quiet")}>
          {chain.confirmed ? "Proven end to end" : running ? "Trying the chain…" : "Not proven"}
        </span>
      </div>
      <div className="flex flex-wrap items-stretch font-mono text-[13px]">
        {chain.hops.map((h, i) => (
          <Fragment key={h.id}>
            {i > 0 && (
              <div aria-hidden className="grid w-10 place-items-center text-quiet">
                →
              </div>
            )}
            <div
              className={cn(
                "min-w-0 flex-[1_1_180px] px-4 py-3.5",
                i === last ? "bg-fail-soft" : "shadow-[inset_0_0_0_1px_var(--ring)]",
              )}
            >
              <div className={cn("mb-1.5 font-sans text-[13px] font-medium", i === last ? "text-fail-ink" : "text-quiet")}>
                {h.label}
              </div>
              <div className="break-all">{h.route}</div>
              <div className="mt-1 break-all font-sans text-xs text-quiet">{h.where}</div>
            </div>
          </Fragment>
        ))}
      </div>
      <p className="mt-4 mb-0 text-sm text-quiet">
        {chain.confirmed
          ? "The canary service logged the request and a response showed the chain's end effect: the server itself followed the redirect to the canary."
          : running
            ? "Attempting the chain in the sandbox."
            : "The chain was attempted and not proven."}
        {chain.fixed === true && " One link was fixed and the same chain no longer reaches the canary."}
        {chain.fixed === false && " The fix did not hold: the chain still reaches the canary or normal use broke."}
      </p>
      {chain.diff && chain.fixed === true && (
        <pre className="mt-4 max-h-72 overflow-auto border border-hairline bg-background p-4 font-mono text-xs leading-relaxed">
          {chain.diff}
        </pre>
      )}
    </section>
  );
}

/* ── Spend (from the run list's routing log sum) ──────────── */

export function useSpend(runId: string | null, finished = false): RunSummary["spend"] | null {
  // keyed by run id so one run's spend is never shown beside another run's target
  const [stored, setStored] = useState<{ runId: string | null; spend: RunSummary["spend"] | null }>({
    runId: null,
    spend: null,
  });
  useEffect(() => {
    if (!runId) return;
    let alive = true;
    // a live run only enters the list (with its spend) when it finishes, so refetch then
    listRuns()
      .then((runs) => {
        if (alive) setStored({ runId, spend: runs.find((r) => r.run_id === runId)?.spend ?? null });
      })
      .catch(() => {
        if (alive) setStored({ runId, spend: null });
      });
    return () => {
      alive = false;
    };
  }, [runId, finished]);
  return runId != null && stored.runId === runId ? stored.spend : null;
}

/* ── Scanned commit ───────────────────────────────────────── */

export function useCommit(runId: string | null, finished = false): string | null {
  const [stored, setStored] = useState<{ runId: string | null; commit: string | null }>({ runId: null, commit: null });
  useEffect(() => {
    if (!runId) return;
    let alive = true;
    // asked by id: the run list omits visitors' runs on the public worker. A run has no summary
    // until it finishes, so refetch then.
    fetchRunSummary(runId, 10_000).then((s) => {
      if (alive) setStored({ runId, commit: s?.commit ?? null });
    });
    return () => {
      alive = false;
    };
  }, [runId, finished]);
  return runId != null && stored.runId === runId ? stored.commit : null;
}

/* ── Proof receipt ────────────────────────────────────────── */

/** Where a confirmed marker proof found the marker: the response body, its Location header, or —
 *  for blind SSRF, where the response carries no marker — the sandbox canary's request log. */
export type MarkerEvidence = "body" | "location" | "canary";

export function markerEvidence(
  marker: string,
  r: ProbeResponse | undefined,
  binding?: string | null,
): MarkerEvidence | null {
  if (!marker || !r) return null;
  const m = marker.toLowerCase();
  // raw text, not visibleText: an XSS marker is an HTML tag that visibleText strips
  const inBody = String(r.marker_excerpt ?? r.body ?? "").toLowerCase().includes(m);
  const inLocation = String(r.location ?? "").toLowerCase().includes(m);
  // the worker records which oracle confirmed the proof; follow it rather than guessing
  if (binding === "redirect_location") return "location";
  if (binding === "unescaped_html") return "body";
  // reflected SSRF carries the marker in the body; blind SSRF is the canary's log
  if (binding === "canary") return inBody ? "body" : "canary";
  // older replays without the binding: read the response the way the worker's marker check does
  if (inBody) return "body";
  if (inLocation) return "location";
  return "canary";
}

export function RunReceipt({
  run,
  finding,
  sourceLabel,
  spend,
  runId,
  unfinished,
  signing,
}: {
  run: RunState;
  finding: FindingCard | undefined;
  sourceLabel: string;
  spend: RunSummary["spend"] | null;
  runId: string | null;
  /** No final result yet: a missing value is pending, not absent. */
  unfinished: boolean;
  /** The worker can sign receipts (health.receipts). */
  signing: boolean;
}) {
  const proof = run.proof;
  const steps = proof?.plan.steps ?? [];
  const hitIndex = proof ? (proof.markerSteps[0] ?? steps.length) - 1 : -1;
  const before = proof?.responses[hitIndex];
  const after = run.fix?.exploitAfter[hitIndex];
  const diffLines = run.fix?.diff.split("\n") ?? [];
  const file = (diffLines.find((l) => l.startsWith("+++ ")) ?? "").replace(/^\+\+\+ (b\/)?/, "");
  const adds = diffLines.filter((l) => l.startsWith("+") && !l.startsWith("+++")).length;
  const dels = diffLines.filter((l) => l.startsWith("-") && !l.startsWith("---")).length;
  const marker = proof?.plan.marker ?? "";
  // only claim a leak when the marker is actually in the response: an open-redirect marker is in
  // the Location header, a blind SSRF proof is confirmed by the sandbox canary, and a judged proof
  // by the model
  const evidence = proof?.proof === "marker" ? markerEvidence(marker, before, proof.binding) : null;
  const none = unfinished ? "pending" : "—";
  const beforeLabel = (() => {
    if (before?.status == null) return none;
    if (proof?.proof === "marker") {
      if (evidence === "body") return `HTTP ${before.status} · ${marker} leaked`;
      if (evidence === "location") return `HTTP ${before.status} · ${marker} in Location`;
      if (evidence === "canary") return `HTTP ${before.status} · marker seen by canary`;
    }
    if (proof?.proof === "judged") return `HTTP ${before.status} · model-judged`;
    return `HTTP ${before.status}`;
  })();

  // the worker signs successfully finished runs with a deterministic proof, never a model's judgement
  const download =
    signing && runId && run.finished && !run.error && proof?.proof === "marker" ? receiptUrl(runId) : null;

  const rows: [string, ReactNode, string?][] = [
    ["Target", sourceLabel],
    ["Flaw", finding ? `${finding.tags?.cwe.id ?? finding.kind} · ${finding.route}` : none],
    ["Before", beforeLabel, before ? "text-fail-ink" : undefined],
    // the worker re-fires the same attack and checks the oracle no longer hits; it does not compare bytes
    ["After", after?.status != null ? `HTTP ${after.status} · attack blocked` : unfinished ? "pending" : "not patched", after ? "text-pass-ink" : undefined],
    ["Patch", run.fix ? `${file || "source"} +${adds} −${dels}` : none],
    ["Spend", spend ? `US$${spend.cost_usd.toFixed(4)} · ${spend.calls} calls` : `${run.models.length} model calls`],
  ];

  return (
    <section aria-label="Proof receipt" className="bg-card shadow-panel">
      <div className="flex items-center justify-between gap-3 border-b border-dashed border-ring px-5 py-4">
        <h2 className="m-0 text-[15px] font-medium font-semibold">Proof receipt</h2>
        {download && <span className="text-xs text-pass-ink">Signed</span>}
      </div>
      <dl className="m-0 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 px-5 py-4 font-mono text-xs leading-5">
        {rows.map(([k, v, tone]) => (
          <div key={k} className="contents">
            <dt className="text-quiet">{k}</dt>
            <dd className={cn("m-0 min-w-0 text-right break-words wrap-anywhere", tone)}>{v}</dd>
          </div>
        ))}
      </dl>
      {download && (
        <div className="border-t border-dashed border-ring px-5 py-4">
          <a href={download} download className={cn(buttonVariants({ variant: "outline" }), "w-full")}>
            Download signed receipt
          </a>
          <p className="mt-3 mb-0 text-xs leading-relaxed text-quiet">
            The requests, responses{run.fix ? ", patch" : ""} and model calls. Anyone can{" "}
            <a href="/docs#receipts" className="text-signal underline-offset-4 hover:underline">
              check the signature offline
            </a>
            .
          </p>
        </div>
      )}
    </section>
  );
}

/* ── Guard this exploit (proposed) ────────────────────────── */

/* ── Model calls ──────────────────────────────────────────── */

export function ModelCalls({ calls, live, finished = false }: { calls: ModelCall[]; live: boolean; finished?: boolean }) {
  return (
    <section aria-label="Model calls" className="bg-card shadow-card">
      <div className="flex items-center justify-between gap-3 border-b border-hairline px-5 py-4">
        <h2 className="m-0 flex items-center gap-2 text-[15px] font-semibold">
          {live && <span aria-hidden className="inline-block size-1.5 bg-signal motion-safe:animate-[pulse-dot_1.2s_ease-in-out_infinite]" />}
          Model calls
        </h2>
        <span className="font-mono text-[11px] text-quiet">Fireworks Nexus</span>
      </div>
      {calls.length === 0 ? (
        <p className="px-5 py-6 text-center text-sm text-quiet">
          {finished ? "No model calls: the run stopped before ranking the risks." : "Model calls appear here as the run goes."}
        </p>
      ) : (
        <ul className="m-0 list-none p-0 text-sm" aria-live="polite">
          {calls.map((c) => (
            <li key={c.id} className={cn("flex items-baseline justify-between gap-3 border-b border-hairline px-5 py-3 last:border-b-0", c.error && "bg-fail-soft")}>
              <span className="min-w-0">
                <span className="block">{CALL_LABEL[c.step] ?? c.step}</span>
                <span className={cn("block truncate font-mono text-[11px]", c.error ? "text-fail-ink" : "text-signal")}>
                  {c.error ? `${c.error}${c.attempt === 1 ? ", retrying" : ""}` : c.model}
                  {c.finish_reason === "length" && <span className="text-quiet"> (ran out of room)</span>}
                </span>
              </span>
              <span className="shrink-0 font-mono text-xs whitespace-nowrap text-quiet tabular-nums">
                {c.latency_s !== undefined ? `${c.latency_s.toFixed(1)}s` : ""}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/* ── Also tried on this run ───────────────────────────────── */

export function AlsoTried({
  findings,
  attempts,
  primaryId,
}: {
  findings: FindingCard[];
  attempts: Attempt[];
  /** The finding shown in the proof bench; every other attempted finding stays in this list. */
  primaryId: string | null;
}) {
  // membership and outcome come from the recorded attempts, not from what was merely ranked
  const attempted = new Set<string>();
  const verified = new Set<string>();  // the probe got an HTTP response and was judged
  const failedProbe = new Set<string>();  // verification ran but the sandbox probe returned only errors
  const proven = new Set<string>();  // confirmed by a marker in the response
  const judged = new Set<string>();  // confirmed by the model's judgement only, not deterministic proof
  for (const a of attempts) {
    // a plan the proof rule rejected (problem set) never reached the sandbox: planned, not tried
    if (a.stage === "exploit" && a.plan && !a.problem) attempted.add(a.finding_id);
    else if (a.stage === "verify") {
      attempted.add(a.finding_id);
      if (a.confirmed && a.proof === "marker") proven.add(a.finding_id);
      else if (a.confirmed && a.proof === "judged") judged.add(a.finding_id);
      // a verify event can follow a probe that returned only errors: that is not a tested route
      else if (a.responses.some((r) => r.status != null)) verified.add(a.finding_id);
      else failedProbe.add(a.finding_id);
    }
  }
  const rest = findings.filter((f) => f.id !== primaryId && attempted.has(f.id));
  if (rest.length === 0) return null;
  return (
    <section aria-label="Also tried on this run" className="bg-chip p-5">
      <h2 className="m-0 text-[15px] font-semibold">Also tried on this run</h2>
      <ul className="m-0 mt-3 list-none p-0 font-mono text-[13px] leading-[2]">
        {rest.slice(0, 8).map((f) => {
          // an accepted plan with no verify event stopped before a result was recorded (e.g. a timeout)
          const state = proven.has(f.id)
            ? "proven"
            : judged.has(f.id)
              ? "model-judged"
              : verified.has(f.id)
                ? "not proven"
                : failedProbe.has(f.id)
                  ? "probe failed"
                  : "no result recorded";
          return (
            <li key={f.id} className="flex justify-between gap-4">
              <span className="truncate">{f.route}</span>
              <span className={cn("shrink-0", state === "proven" ? "text-pass-ink" : "text-quiet")}>
                {state} · {f.score}/10
              </span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** One short line for the run header: HTTP status of the first proven response. */
export function firstStatus(run: RunState): number | null {
  const p = run.proof;
  if (!p) return null;
  const i = (p.markerSteps[0] ?? p.plan.steps.length) - 1;
  return p.responses[i]?.status ?? null;
}

/** Text of a response for the receipt's tooltip-free summary. */
export function responseExcerpt(run: RunState): string {
  const p = run.proof;
  if (!p) return "";
  const i = (p.markerSteps[0] ?? p.plan.steps.length) - 1;
  return visibleText(p.responses[i]?.marker_excerpt ?? p.responses[i]?.body ?? "").slice(0, 80);
}
