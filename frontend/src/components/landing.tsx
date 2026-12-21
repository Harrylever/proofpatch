"use client";

import { useEffect, useState } from "react";
import { Loading03Icon } from "@hugeicons/core-free-icons";
import { HugeiconsIcon } from "@hugeicons/react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { type Health, type Mode, normalizeRepoUrl, startRun } from "@/lib/api";
import { cn } from "@/lib/utils";

/*
  Landing sections from the "proofpatch redesign" artifact (Main.dc.html, "The Seam").
  Copy and figures are real: the seam, console and ledger replay saved runs from gallery/.
  Anything the artifact marks New is proposed and not live yet — the Platform cards say so.
*/

const CONTAINER = "mx-auto w-full max-w-[1240px] px-4 sm:px-8";
const EYEBROW = "text-[13px] font-medium text-quiet";
const H2 = "font-heading text-[clamp(2rem,4.5vw,3.5rem)] leading-none font-black tracking-[-0.04em]";

/* ── Hero ─────────────────────────────────────────────────── */

export function SeamHero({
  health,
  busy,
  offline = false,
  onStarted,
}: {
  health: Health | null;
  busy: boolean;
  offline?: boolean;
  onStarted: (runId: string) => void;
}) {
  return (
    <section id="top" className={cn(CONTAINER, "pt-14 pb-10 sm:pt-[72px]")}>
      <div className="mb-7 flex flex-wrap items-center gap-2.5">
        <span className="inline-flex h-7 items-center gap-2 px-3 text-[13px] shadow-[inset_0_0_0_1px_var(--ring)]">
          <span aria-hidden className="size-1.5 bg-[#00a35c]" />
          <span>
            <span className="text-signal font-semibold">New</span> · PR Guard re-fires every past exploit on every
            pull request
          </span>
        </span>
        <a href="#platform" className="text-[13px] text-signal hover:underline">
          See what’s new →
        </a>
      </div>
      <h1 className="max-w-[1100px] font-heading text-[clamp(3rem,10vw,8.5rem)] leading-[0.88] font-black tracking-[-0.05em]">
        Same attack.
        <br />
        Different <span className="text-pass-ink">ending.</span>
      </h1>
      <div className="mt-9 flex flex-wrap items-end justify-between gap-10">
        <p className="m-0 max-w-[520px] text-lg leading-[1.55] text-quiet sm:text-xl">
          Scanners hand you a list of maybes. proofpatch exploits each finding in a sandbox, writes the fix, and fires
          the same attack again to prove it holds. Every result is saved and replayable.
        </p>
        <HeroRunForm health={health} busy={busy} offline={offline} onStarted={onStarted} />
      </div>

      <SeamFigure />
      <p className="mt-3 text-[13px] text-quiet">
        A real run on the Express demo app: SQL injection on POST /login, 4 model calls, US$0.0075.
      </p>
    </section>
  );
}

function HeroRunForm({
  health,
  busy,
  offline,
  onStarted,
}: {
  health: Health | null;
  busy: boolean;
  offline: boolean;
  onStarted: (runId: string) => void;
}) {
  const [url, setUrl] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const prepared = (health?.full_sources ?? []).some((s) => normalizeRepoUrl(s.url) === normalizeRepoUrl(url));
  const provable = health?.public ? prepared || !!health.remote_sandbox : true;
  const mode: Mode = health?.sandbox && provable ? "full" : "reason";

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!url.trim()) return setError("Paste the URL of a public GitHub repo.");
    if (!health) return setError(offline ? "The worker is offline right now." : "Connecting to the worker…");
    setSending(true);
    try {
      const r = await startRun({ source: url.trim() }, mode);
      onStarted(r.run_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The worker did not answer.");
    } finally {
      setSending(false);
    }
  }

  return (
    <form onSubmit={submit} className="w-full max-w-[520px] flex-[1_1_440px]">
      <div className="flex bg-card shadow-[inset_0_0_0_1px_var(--ink)]">
        <label htmlFor="hero-repo" className="sr-only">
          Public GitHub repo URL
        </label>
        <Input
          id="hero-repo"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="github.com/owner/repo"
          autoComplete="off"
          spellCheck={false}
          className="h-14 flex-1 rounded-none border-0 bg-transparent px-4 font-mono text-sm shadow-none focus-visible:ring-0"
        />
        <Button
          type="submit"
          disabled={sending || busy || health === null}
          className="h-14 shrink-0 rounded-none px-5 text-xs font-semibold tracking-[0.1em] uppercase"
        >
          {(sending || busy) && <HugeiconsIcon icon={Loading03Icon} size={16} className="motion-safe:animate-spin" />}
          {busy ? "Run in progress" : "Find, prove, fix"}
          <span aria-hidden className="ml-1 font-mono font-normal">
            ↗
          </span>
        </Button>
      </div>
      {error && (
        <p role="alert" className="mt-2 text-sm text-fail-ink">
          {error}
        </p>
      )}
      {offline && !error && (
        <p className="mt-2 text-sm text-quiet">The worker is offline right now, so a run can’t start.</p>
      )}
    </form>
  );
}

function SeamFigure() {
  return (
    <figure
      aria-label="The same request before and after the patch, split along the seam"
      className="relative mt-14 shadow-panel sm:h-[440px]"
    >
      {/* The two halves: a diagonal seam on wider screens, stacked tinted blocks on phones. */}
      <div aria-hidden className="absolute inset-0 hidden bg-fail-soft sm:block" style={{ clipPath: "polygon(0 0, 61.6% 0, 37.6% 100%, 0 100%)" }} />
      <div aria-hidden className="absolute inset-0 hidden bg-pass-soft sm:block" style={{ clipPath: "polygon(62.4% 0, 100% 0, 100% 100%, 38.4% 100%)" }} />

      <div className="relative grid gap-0 sm:absolute sm:inset-0 sm:block">
        <div className="bg-fail-soft p-6 font-mono text-sm leading-[1.8] sm:absolute sm:top-8 sm:left-[4%] sm:w-[38%] sm:bg-transparent sm:p-0">
          <div className="mb-4 font-sans text-xs font-semibold tracking-[0.1em] uppercase">
            Before the patch <span className="ml-2.5 text-[10px] text-fail-ink">Attack works</span>
          </div>
          <div className="text-quiet">POST /login</div>
          <div>{`{"username":"' OR 1=1 --"}`}</div>
          <div className="mt-3 font-bold text-fail-ink">← HTTP 200</div>
          <div>
            {'{"users":[{"username":"'}
            <mark className="bg-[#ffd2cd] font-bold text-fail-ink">admin</mark>
            {'"}]}'}
          </div>
        </div>
        <div className="bg-pass-soft p-6 font-mono text-sm leading-[1.8] sm:absolute sm:right-[4%] sm:bottom-8 sm:w-[38%] sm:bg-transparent sm:p-0 sm:text-right">
          <div className="mb-4 font-sans text-xs font-semibold tracking-[0.1em] uppercase">
            <span className="mr-2.5 text-[10px] text-pass-ink">Same attack fails</span> After the patch
          </div>
          <div className="text-quiet">POST /login</div>
          <div>{`{"username":"' OR 1=1 --"}`}</div>
          <div className="mt-3 font-bold text-pass-ink">← HTTP 401</div>
          <div>{'{"error":"invalid credentials"}'}</div>
        </div>
      </div>

      <div className="relative mx-auto my-4 w-fit bg-card px-4 py-3 text-center font-mono text-xs leading-relaxed shadow-card sm:absolute sm:top-1/2 sm:left-1/2 sm:m-0 sm:-translate-x-1/2 sm:-translate-y-1/2 sm:whitespace-nowrap">
        server.js <span className="text-pass-ink">+2</span> <span className="text-fail-ink">−2</span> · re-fired, byte
        for byte
      </div>
    </figure>
  );
}

/* ── Proof strip ──────────────────────────────────────────── */

const STATS: { value: string; label: string; ours?: boolean }[] = [
  { value: "<1¢", label: "model spend per run on a small app" },
  { value: "2 / 2", label: "mapped OWASP NodeGoat flaws proven" },
  { value: "7", label: "frameworks exploited and patched" },
  { value: "0", label: "findings without a working exploit, by design", ours: true },
];

export function ProofStrip() {
  return (
    <section aria-label="By the numbers" className={cn(CONTAINER, "pt-14 sm:pt-[72px]")}>
      <div className="grid grid-cols-2 border-t border-ink lg:grid-cols-4">
        {STATS.map((s, i) => (
          <div
            key={s.label}
            className={cn(
              "pt-6 pr-6",
              i > 0 && "lg:border-l lg:border-hairline lg:pl-6",
              i === 2 && "max-lg:border-l max-lg:border-hairline max-lg:pl-6",
            )}
          >
            <div
              className={cn(
                "font-heading text-[44px] leading-none font-extrabold tracking-[-0.03em]",
                s.ours && "text-pass-ink",
              )}
            >
              {s.value}
            </div>
            <p className="mt-2.5 mb-6 text-sm text-quiet">{s.label}</p>
          </div>
        ))}
      </div>
    </section>
  );
}

/* ── Live, from the sandbox ───────────────────────────────── */

const CONSOLE_STEPS = ["Get code", "Map", "Rank", "Exploit", "Prove", "Patch, re-fire", "Receipt"];

/** One real run (gallery/20261215-153057-4432, vuln-express demo), paced for the eye. */
function SandboxConsole() {
  const [phase, setPhase] = useState(0);
  const [reduced, setReduced] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const apply = () => setReduced(mq.matches);
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, []);

  useEffect(() => {
    if (reduced) return;
    const id = window.setInterval(() => setPhase((p) => (p >= 9 ? 0 : p + 1)), 650);
    return () => window.clearInterval(id);
  }, [reduced]);

  const p = reduced ? 7 : phase;

  return (
    <div className="min-w-0 flex-[999_1_560px] bg-lab-card shadow-[0_0_0_1px_rgba(255,255,255,0.12)]">
      <div className="flex items-center justify-between gap-3 border-b border-white/12 px-5 py-3.5 font-mono text-xs text-lab-quiet">
        <span className="truncate">Harrylever/proofpatch/targets/vuln-express</span>
        <span className="inline-flex shrink-0 items-center gap-2 font-sans text-[10px] font-semibold tracking-[0.1em] text-pass uppercase">
          <span aria-hidden className="size-1.5 bg-pass" />
          Proven and fixed
        </span>
      </div>
      <div className="px-5 py-6">
        <ol className="grid list-none grid-cols-4 gap-2 p-0 text-xs leading-4 text-lab-quiet sm:grid-cols-7">
          {CONSOLE_STEPS.map((label, i) => {
            const done = p > i;
            const tone = i === 4 ? "border-fail" : i === 5 ? "border-pass" : "border-[#fbfaf9]";
            return (
              <li
                key={label}
                className={cn(
                  "border-t-4 pt-2.5 transition-colors",
                  done ? cn(tone, i >= 4 && "text-[#fbfaf9]") : "border-white/15",
                )}
              >
                <span className="block font-mono text-[11px]">{String(i + 1).padStart(2, "0")}</span>
                {label}
              </li>
            );
          })}
        </ol>
        <div className="mt-7 min-h-[140px] font-mono text-[13px] leading-[1.9]">
          <p className={cn("text-lab-quiet", p < 1 && "opacity-0")}>
            → map&nbsp;&nbsp; POST /login · db.prepare(sql).all()&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;{" "}
            <span className="text-signal-dark">glm-5p3-flash · 1.76s</span>
          </p>
          <p className={cn("text-lab-quiet", p < 2 && "opacity-0")}>→ rank&nbsp; SQL injection, 9/10</p>
          <p className={cn(p < 4 && "opacity-0")}>
            → fire&nbsp;&nbsp; {'{"username":"\' OR 1=1 --"}'}&nbsp;&nbsp;{" "}
            <span className="font-bold text-fail">HTTP 200 · admin in body</span>
          </p>
          <p className={cn("text-lab-quiet", p < 5 && "opacity-0")}>
            → patch server.js: string SQL → parameterised&nbsp;&nbsp;{" "}
            <span className="text-signal-dark">glm-5p3 · 2.89s</span>
          </p>
          <p className={cn(p < 6 && "opacity-0")}>
            → re-fire same bytes&nbsp;&nbsp; <span className="font-bold text-pass">HTTP 401 · admin gone</span>
          </p>
        </div>
      </div>
      <div className="flex justify-between gap-3 border-t border-white/12 px-5 py-3.5 font-mono text-xs text-lab-quiet">
        <span>4 model calls · routed by Fireworks Nexus</span>
        <span className="text-pass">US$0.0075</span>
      </div>
    </div>
  );
}

/** Saved runs from gallery/: every framework run proven and fixed. */
const LEDGER: { repo: string; flaw: string; status: "Fixed" | "Clean"; bad?: boolean }[] = [
  { repo: "OWASP/NodeGoat", flaw: "CWE-94 · eval", status: "Fixed" },
  { repo: "demo/django-app", flaw: "CWE-89 · search", status: "Fixed" },
  { repo: "demo/laravel-app", flaw: "CWE-78 · ping", status: "Fixed" },
  { repo: "demo/nextjs-app", flaw: "CWE-78 · ping", status: "Fixed" },
  { repo: "demo/nestjs-app", flaw: "CWE-89 · login", status: "Fixed" },
];

function LedgerStrip() {
  return (
    <div className="min-w-0 flex-[1_1_380px]">
      <div className="mb-2 flex items-baseline justify-between gap-3">
        <span className="text-xs font-semibold tracking-[0.1em] uppercase">Proof ledger</span>
        <span className="font-mono text-[11px] text-lab-quiet">public repos · opt-in</span>
      </div>
      <ul className="list-none p-0 font-mono text-[13px]">
        {LEDGER.map((row) => (
          <li
            key={row.repo}
            className="grid grid-cols-[18px_minmax(0,1fr)_auto] items-center gap-3 border-t border-white/12 py-3.5"
          >
            <svg viewBox="0 0 32 32" width="14" height="14" aria-hidden="true" className="text-pass">
              <path d="M0 0H30L0 30Z" fill="#ff6464" />
              <path d="M32 2V32H2Z" fill="#40c786" />
            </svg>
            <span className="truncate">
              {row.repo} <span className="text-lab-quiet">{row.flaw}</span>
            </span>
            <span
              className={cn(
                "font-sans text-[10px] font-semibold tracking-[0.1em] uppercase",
                row.status === "Fixed" ? "text-pass" : "text-lab-quiet",
              )}
            >
              {row.status}
            </span>
          </li>
        ))}
      </ul>
      <a href="#saved" className="mt-4 inline-block text-sm text-signal-dark hover:underline">
        Open the full ledger →
      </a>
    </div>
  );
}

export function LabLive() {
  return (
    <section id="ledger" className="mt-24 scroll-mt-8 bg-lab text-[#fbfaf9]">
      <div className={cn(CONTAINER, "py-16 sm:py-24")}>
        <p className={cn(EYEBROW, "mb-3.5 text-lab-quiet")}>Live, from the sandbox</p>
        <h2 className={cn(H2, "max-w-[760px]")}>Watch a flaw get proven, patched and re-fired.</h2>
        <div className="mt-12 flex flex-wrap gap-6">
          <SandboxConsole />
          <LedgerStrip />
        </div>
      </div>
    </section>
  );
}

/* ── Comparison ───────────────────────────────────────────── */

const CMP: [string, string, string, string][] = [
  ["Evidence", "A list of maybes", "A report with screenshots", "A working exploit, run in a sandbox"],
  ["The fix", "Generic advice", "Recommendations", "A minimal patch, with the diff shown"],
  ["Proof it holds", "Run it again yourself", "Next engagement", "The same attack, re-fired byte for byte"],
  ["Time to answer", "Minutes", "Weeks", "Minutes"],
  ["Typical cost", "From $30 per developer per month", "$4,000 per assessment", "Under $0.01 per run in model spend"],
];

export function Comparison() {
  return (
    <section id="how" className={cn(CONTAINER, "scroll-mt-8 pt-24")}>
      <p className={cn(EYEBROW, "mb-3.5")}>Why proof</p>
      <h2 className={cn(H2, "mb-12 max-w-[820px]")}>Scanners flag. Pentests investigate. proofpatch proves.</h2>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] border-separate border-spacing-0 text-[15px]">
          <thead>
            <tr>
              <th scope="col" className="w-[22%] border-b border-ink px-5 py-4.5 text-left text-xs font-semibold tracking-[0.1em] text-quiet uppercase" />
              {["Code scanner", "Pentest"].map((h) => (
                <th key={h} scope="col" className="w-[26%] border-b border-ink px-5 py-4.5 text-left text-xs font-semibold tracking-[0.1em] uppercase">
                  {h}
                </th>
              ))}
              <th scope="col" className="w-[26%] border-b border-ink bg-pass-soft px-5 py-4.5 text-left text-xs font-semibold tracking-[0.1em] uppercase">
                proofpatch
              </th>
            </tr>
          </thead>
          <tbody>
            {CMP.map(([row, a, b, ours], i) => (
              <tr key={row} className={i === CMP.length - 1 ? "[&>*]:border-b-0" : "[&>*]:border-b [&>*]:border-hairline"}>
                <th scope="row" className="px-5 py-4.5 text-left font-medium">
                  {row}
                </th>
                <td className="px-5 py-4.5 text-quiet">{a}</td>
                <td className="px-5 py-4.5 text-quiet">{b}</td>
                <td className={cn("bg-pass-soft px-5 py-4.5 font-medium", i === CMP.length - 1 && "text-pass-ink")}>
                  {ours}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-4 text-[13px] text-quiet">Typical list prices. Units differ by product.</p>
    </section>
  );
}

/* ── The loop ─────────────────────────────────────────────── */

const LOOP: { title: string; body: string; tone?: "fail" | "pass"; isNew?: boolean }[] = [
  { title: "Find", body: "Map every route to every risky call: SQL, eval, shell, fetch, redirects." },
  { title: "Prove", body: "Write an exploit and fire it in a throwaway sandbox. No proof, no finding.", tone: "fail" },
  { title: "Patch", body: "Write the smallest fix that closes the path, in your code’s own style." },
  { title: "Re-fire", body: "Send the same request again. It must fail, or the patch is thrown out.", tone: "pass" },
  { title: "Guard", body: "Every proven exploit becomes a regression test, re-fired on every pull request.", isNew: true },
];

export function Loop() {
  return (
    <section className={cn(CONTAINER, "pt-24")}>
      <p className={cn(EYEBROW, "mb-3.5")}>The loop</p>
      <h2 className={cn(H2, "mb-12 max-w-[820px]")}>Five steps. Nothing reported until step two passes.</h2>
      <ol className="grid list-none grid-cols-1 bg-card p-0 shadow-card sm:grid-cols-2 lg:grid-cols-5">
        {LOOP.map((s, i) => (
          <li
            key={s.title}
            className={cn(
              "border-hairline p-6 sm:p-7",
              i < LOOP.length - 1 && "border-b sm:border-r",
              s.tone === "fail" && "bg-fail-soft",
              s.tone === "pass" && "bg-pass-soft",
            )}
          >
            <span
              className={cn(
                "flex justify-between font-mono text-xs",
                s.tone === "fail" ? "text-fail-ink" : s.tone === "pass" ? "text-pass-ink" : "text-quiet",
              )}
            >
              {String(i + 1).padStart(2, "0")}
              {s.isNew && <span className="font-sans text-[10px] font-semibold tracking-[0.1em] text-signal uppercase">New</span>}
            </span>
            <h3 className="mt-7 mb-2 text-[22px] font-extrabold tracking-[-0.02em]">{s.title}</h3>
            <p className="m-0 text-sm leading-[1.6] text-quiet">{s.body}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}

/* ── Platform ─────────────────────────────────────────────── */

const PLATFORM: { title: string; body: string; snippet: string; live?: boolean }[] = [
  {
    title: "PR Guard",
    body: "A GitHub app that re-fires every exploit ever proven on your repo against each pull request, and blocks the merge if one comes back.",
    snippet: "✓ proofpatch/re-fire — 11 exploits, 0 returned",
  },
  {
    title: "Proof receipts",
    body: "Each fix ships as a signed bundle: request, both responses, the diff and the model calls. Hand it to an auditor as SOC 2 or ISO evidence.",
    snippet: "receipt.json · exploit.har · patch.diff",
  },
  {
    title: "Live targets",
    body: "Point it at a staging URL as well as the repo. Record a login once and proofpatch attacks the signed-in app, then maps what it finds back to the line of code.",
    snippet: "staging.acme.dev · session recorded · 41 routes",
  },
  {
    title: "Attack chains",
    body: "Two medium flaws can make one critical. proofpatch tries them together, an open redirect into an SSRF, say, and proves the chain end to end.",
    snippet: "CWE-601 → CWE-918 · internal metadata read",
  },
  {
    title: "Agent mode",
    body: "An MCP server and a CLI, so a coding agent can ask “prove this route is safe” before it opens its own pull request.",
    snippet: "$ npx proofpatch prove POST /login",
  },
  {
    title: "Seven frameworks",
    body: "Express, NestJS, FastAPI, Flask, Next.js, Django and Laravel: detected from the repo, no setup. Fastify and Koa are next.",
    snippet: "SQLi · RCE · command injection · SSRF · open redirect",
    live: true,
  },
];

export function Platform() {
  return (
    <section id="platform" className={cn(CONTAINER, "scroll-mt-8 pt-24")}>
      <div className="mb-12 flex flex-wrap items-end justify-between gap-8">
        <div>
          <p className={cn(EYEBROW, "mb-3.5")}>The platform</p>
          <h2 className={cn(H2, "max-w-[760px]")}>From one proof to a codebase that stays proven.</h2>
        </div>
        <p className="m-0 max-w-[340px] text-[15px] leading-[1.6] text-quiet">
          Marked <span className="font-semibold text-signal">New</span>: proposed features, not live yet.
        </p>
      </div>
      <div className="grid grid-cols-1 gap-6 md:grid-cols-2 lg:grid-cols-3">
        {PLATFORM.map((c) => (
          <article key={c.title} className="flex flex-col gap-3.5 bg-card p-7 shadow-card">
            <span
              className={cn(
                "text-[10px] font-semibold tracking-[0.1em] uppercase",
                c.live ? "text-quiet" : "text-signal",
              )}
            >
              {c.live ? "Live today" : "New"}
            </span>
            <h3 className="m-0 text-[22px] font-extrabold tracking-[-0.02em]">{c.title}</h3>
            <p className="m-0 text-[15px] leading-[1.6] text-quiet">{c.body}</p>
            <div className="mt-auto bg-chip px-3.5 py-3 font-mono text-xs leading-[1.8]">{c.snippet}</div>
          </article>
        ))}
      </div>
    </section>
  );
}

/* ── Benchmarks ───────────────────────────────────────────── */

export function Benchmarks() {
  return (
    <section id="bench" className={cn(CONTAINER, "mt-24 scroll-mt-8")}>
      <div className="flex flex-wrap gap-14 bg-lab p-8 text-[#fbfaf9] sm:p-14">
        <div className="flex-[1_1_320px]">
          <p className={cn(EYEBROW, "mb-3.5 text-lab-quiet")}>Benchmarks, in public</p>
          <h2 className={cn(H2, "text-[clamp(2rem,4vw,3rem)]")}>Scored on apps built to be broken.</h2>
          <p className="mt-5 text-[15px] leading-[1.6] text-lab-quiet">
            Every benchmark run is saved and replayable, failures included. Not proven means the sandbox produced no
            proof.
          </p>
        </div>
        <div className="min-w-0 flex-[2_1_520px] overflow-x-auto">
          <table className="w-full min-w-[520px] border-separate border-spacing-0 font-mono text-[13px]">
            <thead>
              <tr>
                {[
                  ["Benchmark", "w-[34%]"],
                  ["Mapped", "w-[18%]"],
                  ["Proven", "w-[16%]"],
                  ["Fixed", "w-[16%]"],
                  ["Run", "w-[16%]"],
                ].map(([h, w]) => (
                  <th key={h} scope="col" className={cn("border-b border-white/12 px-4 py-3.5 text-left font-normal text-lab-quiet", w)}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              <tr className="[&>*]:border-b [&>*]:border-white/12 [&>*]:px-4 [&>*]:py-3.5">
                <th scope="row" className="text-left font-normal">
                  OWASP NodeGoat
                </th>
                <td>2 flaws</td>
                <td className="text-fail">2 + 2</td>
                <td className="text-pass">1</td>
                <td className="text-lab-quiet">18 Dec</td>
              </tr>
              {["OWASP Juice Shop", "DVWA"].map((name) => (
                <tr key={name} className="[&>*]:border-b [&>*]:border-white/12 [&>*]:px-4 [&>*]:py-3.5">
                  <th scope="row" className="text-left font-normal">
                    {name}
                  </th>
                  <td>[—]</td>
                  <td>[—]</td>
                  <td>[—]</td>
                  <td className="text-lab-quiet">next</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

/* ── Pricing ──────────────────────────────────────────────── */

const TIERS: { name: string; price: string; note: string; features: string[]; dark?: boolean }[] = [
  {
    name: "Open",
    price: "Free",
    note: "Public repos, on the public ledger",
    features: ["Unlimited proofs on public code", "Seven frameworks", "Shareable replays"],
  },
  {
    name: "Team",
    price: "$10",
    note: "Private repos, per proven fix",
    features: ["PR Guard on every pull request", "Proof receipts", "Live targets with recorded logins"],
    dark: true,
  },
  {
    name: "Enterprise",
    price: "Talk to us",
    note: "Your sandbox, your models",
    features: ["Self-hosted sandbox runner", "Bring your own model keys", "SSO and audit export"],
  },
];

export function Pricing() {
  return (
    <section id="pricing" className={cn(CONTAINER, "scroll-mt-8 pt-24")}>
      <p className={cn(EYEBROW, "mb-3.5")}>Pricing</p>
      <h2 className={cn(H2, "mb-12")}>Pay for proofs, not seats.</h2>
      <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
        {TIERS.map((t) => (
          <div key={t.name} className={cn("p-8", t.dark ? "bg-ink text-paper" : "bg-card shadow-card")}>
            <h3 className="m-0 text-xl font-semibold">{t.name}</h3>
            <div className="mt-5 mb-1.5 text-5xl font-black tracking-[-0.04em]">{t.price}</div>
            <p className={cn("mb-6 text-sm", t.dark ? "text-lab-quiet" : "text-quiet")}>{t.note}</p>
            <ul className="m-0 list-disc pl-4.5 text-sm leading-[2]">
              {t.features.map((f) => (
                <li key={f}>{f}</li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <p className="mt-4 text-[13px] text-quiet">
        PR Guard, proof receipts and live targets are proposed features, not live yet.
      </p>
    </section>
  );
}
