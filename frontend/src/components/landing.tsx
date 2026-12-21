"use client";

import { useEffect, useState } from "react";
import { Loading03Icon } from "@hugeicons/core-free-icons";
import { HugeiconsIcon } from "@hugeicons/react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Reveal } from "@/components/motion/reveal";
import { type Health, type Mode, normalizeRepoUrl, startRun } from "@/lib/api";
import { cn } from "@/lib/utils";

/*
  Landing sections from the "proofpatch redesign" artifact (Main.dc.html, "The Seam"),
  set with one rhythm: every section gets the same generous vertical padding, one header
  pattern, and short copy. Figures are real saved runs from gallery/.
  Anything the artifact marks New is proposed and not live yet — the Platform cards say so.
*/

const CONTAINER = "mx-auto w-full max-w-[1240px] px-5 sm:px-8";
/** One vertical rhythm for every light section: lots of air above and below. */
const SECTION = cn(CONTAINER, "py-20 sm:py-28");
const EYEBROW = "text-[13px] font-medium text-quiet";
const H2 = "font-heading text-[clamp(2rem,4.5vw,3.5rem)] leading-[1.02] font-black tracking-[-0.04em]";
const HEAD = "mb-12 sm:mb-16";

function SectionHead({ index, eyebrow, title, lede }: { index: string; eyebrow: string; title: string; lede?: string }) {
  return (
    <Reveal className={HEAD}>
      <div className="mb-8 flex items-baseline justify-between gap-6 border-t border-hairline pt-5 sm:mb-10">
        <p className={EYEBROW}>{eyebrow}</p>
        <span className="font-mono text-xs text-quiet">{index}</span>
      </div>
      <div className="flex flex-wrap items-end justify-between gap-x-12 gap-y-6">
        <h2 className={cn(H2, "max-w-[820px]")}>{title}</h2>
        {lede && <p className="m-0 max-w-[380px] text-[15px] leading-[1.7] text-quiet">{lede}</p>}
      </div>
    </Reveal>
  );
}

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
    <section id="top" className="relative overflow-hidden bg-lab text-[#fbfaf9]">
      {/* Backdrop: the split mark at full scale, red half bleeding from the right, green from the left. */}
      <div aria-hidden className="pointer-events-none absolute inset-0">
        <div className="absolute -top-1/3 right-[-10%] size-[900px] opacity-60 [background:radial-gradient(closest-side,rgba(255,100,100,0.3),transparent_70%)]" />
        <div className="absolute -bottom-1/3 left-[-10%] size-[900px] opacity-60 [background:radial-gradient(closest-side,rgba(64,199,134,0.24),transparent_70%)]" />
        <svg
          viewBox="0 0 32 32"
          className="absolute top-1/2 right-[-6%] hidden h-[720px] w-[720px] -translate-y-1/2 lg:block"
        >
          <path d="M0 0H30L0 30Z" fill="#ff6464" opacity="0.9" />
          <path d="M32 2V32H2Z" fill="#40c786" opacity="0.9" />
        </svg>
      </div>

      <div className={cn(CONTAINER, "relative pt-16 pb-16 sm:pt-24 sm:pb-24")}>
        <Reveal className="mb-8 flex flex-wrap items-center gap-2.5">
          <span className="inline-flex h-7 items-center gap-2 px-3 text-[13px] shadow-[inset_0_0_0_1px_rgba(255,255,255,0.28)]">
            <span aria-hidden className="size-1.5 bg-pass" />
            <span>
              <span className="font-semibold text-signal-dark">New</span> · PR Guard re-fires every past exploit on
              every pull request
            </span>
          </span>
          <a href="#platform" className="text-[13px] text-signal-dark hover:underline">
            See what’s new →
          </a>
        </Reveal>
        <Reveal delay={70}>
          <h1 className="max-w-[1100px] font-heading text-[clamp(3rem,10vw,8.5rem)] leading-[0.88] font-black tracking-[-0.05em]">
            Same attack.
            <br />
            Different <span className="text-pass">ending.</span>
          </h1>
        </Reveal>
        <Reveal delay={140} className="mt-12 flex flex-wrap items-end justify-between gap-x-16 gap-y-10">
          <p className="m-0 max-w-[460px] text-lg leading-[1.6] text-lab-quiet sm:text-xl">
            Scanners hand you a list of maybes. proofpatch exploits each finding in a sandbox, writes the fix, and fires
            the same attack again.
          </p>
          <HeroRunForm health={health} busy={busy} offline={offline} onStarted={onStarted} />
        </Reveal>

        <Reveal delay={200}>
          <SeamFigure />
        </Reveal>
        <Reveal as="p" delay={260} className="mt-4 text-[13px] text-lab-quiet">
          A real run on the Express demo app: SQL injection on POST /login, 4 model calls, US$0.0075.
        </Reveal>
      </div>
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
      <div className="flex bg-[#fbfaf9] text-ink">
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
          className="h-14 flex-1 rounded-none border-0 bg-transparent px-4 font-mono text-sm text-ink placeholder:text-quiet shadow-none focus-visible:ring-0"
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
        <p role="alert" className="mt-2 text-sm text-fail">
          {error}
        </p>
      )}
      {offline && !error && (
        <p className="mt-2 text-sm text-lab-quiet">The worker is offline right now, so a run can’t start.</p>
      )}
    </form>
  );
}

function SeamFigure() {
  return (
    <figure
      aria-label="The same request before and after the patch, split along the seam"
      className="relative mt-16 overflow-hidden shadow-[0_0_0_1px_rgba(255,255,255,0.14)] sm:mt-20 sm:h-[440px]"
    >
      {/* The two halves: a diagonal seam on wider screens, stacked tinted blocks on phones. */}
      <div aria-hidden className="absolute inset-0 hidden bg-[#2a1512] sm:block" style={{ clipPath: "polygon(0 0, 61.6% 0, 37.6% 100%, 0 100%)" }} />
      <div aria-hidden className="absolute inset-0 hidden bg-[#0e261b] sm:block" style={{ clipPath: "polygon(62.4% 0, 100% 0, 100% 100%, 38.4% 100%)" }} />
      <div
        aria-hidden
        className="seam-sweep absolute inset-0 hidden sm:block"
        style={{
          clipPath: "polygon(61.6% 0, 62.4% 0, 38.4% 100%, 37.6% 100%)",
          background: "linear-gradient(to bottom, #ff6464, #40c786)",
        }}
      />

      <div className="relative grid gap-0 sm:absolute sm:inset-0 sm:block">
        <div className="bg-[#2a1512] p-7 font-mono text-sm leading-[1.9] sm:absolute sm:top-10 sm:left-[5%] sm:w-[36%] sm:bg-transparent sm:p-0">
          <div className="mb-5 font-sans text-xs font-semibold tracking-[0.1em] uppercase">
            Before the patch <span className="ml-2.5 text-[10px] text-fail">Attack works</span>
          </div>
          <div className="text-lab-quiet">POST /login</div>
          <div className="text-[#fbfaf9]">{`{"username":"' OR 1=1 --"}`}</div>
          <div className="mt-3 font-bold text-fail">← HTTP 200</div>
          <div className="text-[#fbfaf9]">
            {'{"users":[{"username":"'}
            <mark className="bg-[#5a1f1c] font-bold text-fail">admin</mark>
            {'"}]}'}
          </div>
        </div>
        <div className="bg-[#0e261b] p-7 font-mono text-sm leading-[1.9] sm:absolute sm:right-[5%] sm:bottom-10 sm:w-[36%] sm:bg-transparent sm:p-0 sm:text-right">
          <div className="mb-5 font-sans text-xs font-semibold tracking-[0.1em] uppercase">
            <span className="mr-2.5 text-[10px] text-pass">Same attack fails</span> After the patch
          </div>
          <div className="text-lab-quiet">POST /login</div>
          <div className="text-[#fbfaf9]">{`{"username":"' OR 1=1 --"}`}</div>
          <div className="mt-3 font-bold text-pass">← HTTP 401</div>
          <div className="text-[#fbfaf9]">{'{"error":"invalid credentials"}'}</div>
        </div>
      </div>

      <div className="relative mx-auto my-5 w-fit bg-lab-card px-4 py-3 text-center font-mono text-xs leading-relaxed text-[#fbfaf9] shadow-[0_0_0_1px_rgba(255,255,255,0.16)] sm:absolute sm:top-1/2 sm:left-1/2 sm:m-0 sm:-translate-x-1/2 sm:-translate-y-1/2 sm:whitespace-nowrap">
        server.js <span className="text-pass">+2</span> <span className="text-fail">−2</span> · re-fired, byte for byte
      </div>
    </figure>
  );
}

/* ── Proof strip ──────────────────────────────────────────── */

const STATS: { value: string; label: string; ours?: boolean }[] = [
  { value: "<1¢", label: "model spend per run" },
  { value: "2 / 2", label: "NodeGoat flaws proven" },
  { value: "7", label: "frameworks patched" },
  { value: "0", label: "findings without an exploit", ours: true },
];

export function ProofStrip() {
  return (
    <section aria-label="By the numbers" className={cn(CONTAINER, "pb-8 sm:pb-12")}>
      <div className="grid grid-cols-2 border-t border-ink lg:grid-cols-4">
        {STATS.map((s, i) => (
          <Reveal
            key={s.label}
            delay={i * 70}
            className={cn(
              "py-8 pr-6",
              i > 0 && "lg:border-l lg:border-hairline lg:pl-8",
              i === 2 && "max-lg:border-l max-lg:border-hairline max-lg:pl-6",
            )}
          >
            <div
              className={cn(
                "font-heading text-[clamp(2.5rem,4.5vw,4rem)] leading-none font-extrabold tracking-[-0.03em]",
                s.ours && "text-pass-ink",
              )}
            >
              {s.value}
            </div>
            <p className="mt-4 max-w-[22ch] text-sm leading-snug text-quiet">{s.label}</p>
          </Reveal>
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
    <div className="w-full min-w-0 bg-lab-card shadow-[0_0_0_1px_rgba(255,255,255,0.12)]">
      <div className="flex items-center justify-between gap-3 border-b border-white/12 px-5 py-4 font-mono text-xs text-lab-quiet">
        <span className="truncate">Harrylever/proofpatch/targets/vuln-express</span>
        <span className="inline-flex shrink-0 items-center gap-2 font-sans text-[10px] font-semibold tracking-[0.1em] text-pass uppercase">
          <span aria-hidden className="size-1.5 bg-pass" />
          Proven and fixed
        </span>
      </div>
      <div className="px-5 py-7">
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
        <div className="mt-8 min-h-[140px] font-mono text-[13px] leading-[2]">
          <p className={cn("text-lab-quiet", p < 1 && "opacity-0")}>
            → map&nbsp;&nbsp; POST /login · db.prepare(sql).all()&nbsp;&nbsp;&nbsp;&nbsp;{" "}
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
      <div className="flex justify-between gap-3 border-t border-white/12 px-5 py-4 font-mono text-xs text-lab-quiet">
        <span>4 model calls · routed by Fireworks Nexus</span>
        <span className="text-pass">US$0.0075</span>
      </div>
    </div>
  );
}

/** Saved runs from gallery/: every framework run proven and fixed. */
const LEDGER: { repo: string; flaw: string }[] = [
  { repo: "OWASP/NodeGoat", flaw: "CWE-94 · eval" },
  { repo: "demo/django-app", flaw: "CWE-89 · search" },
  { repo: "demo/laravel-app", flaw: "CWE-78 · ping" },
  { repo: "demo/nextjs-app", flaw: "CWE-78 · ping" },
  { repo: "demo/nestjs-app", flaw: "CWE-89 · login" },
];

function LedgerStrip() {
  return (
    <div className="w-full min-w-0">
      <div className="mb-3 flex items-baseline justify-between gap-3">
        <span className="text-xs font-semibold tracking-[0.1em] uppercase">Proof ledger</span>
        <span className="font-mono text-[11px] text-lab-quiet">public repos · opt-in</span>
      </div>
      <ul className="list-none p-0 font-mono text-[13px]">
        {LEDGER.map((row) => (
          <li
            key={row.repo}
            className="grid grid-cols-[18px_minmax(0,1fr)_auto] items-center gap-3 border-t border-white/12 py-4"
          >
            <svg viewBox="0 0 32 32" width="14" height="14" aria-hidden="true">
              <path d="M0 0H30L0 30Z" fill="#ff6464" />
              <path d="M32 2V32H2Z" fill="#40c786" />
            </svg>
            <span className="truncate">
              {row.repo} <span className="text-lab-quiet">{row.flaw}</span>
            </span>
            <span className="font-sans text-[10px] font-semibold tracking-[0.1em] text-pass uppercase">Fixed</span>
          </li>
        ))}
      </ul>
      <a href="#saved" className="mt-6 inline-block text-sm text-signal-dark hover:underline">
        Open the full ledger →
      </a>
    </div>
  );
}

export function LabLive() {
  return (
    <section id="ledger" className="mt-12 scroll-mt-8 bg-lab text-[#fbfaf9] sm:mt-20">
      <div className={cn(CONTAINER, "py-20 sm:py-32")}>
        <Reveal>
          <p className={cn(EYEBROW, "mb-4 text-lab-quiet")}>Live, from the sandbox</p>
          <h2 className={cn(H2, "max-w-[760px]")}>Watch a flaw get proven, patched and re-fired.</h2>
        </Reveal>
        <div className="mt-14 flex flex-wrap gap-10 sm:mt-20 sm:gap-14">
          <Reveal delay={100} className="flex min-w-0 flex-[999_1_560px]">
            <SandboxConsole />
          </Reveal>
          <Reveal delay={200} className="min-w-0 flex-[1_1_380px]">
            <LedgerStrip />
          </Reveal>
        </div>
      </div>
    </section>
  );
}

/* ── Comparison ───────────────────────────────────────────── */

const CMP: [string, string, string, string][] = [
  ["Evidence", "A list of maybes", "A report with screenshots", "A working exploit, run in a sandbox"],
  ["The fix", "Generic advice", "Recommendations", "A minimal patch, with the diff shown"],
  ["Proof it holds", "Run it again yourself", "Next engagement", "The same attack, re-fired"],
  ["Time to answer", "Minutes", "Weeks", "Minutes"],
  ["Typical cost", "From $30 / dev / month", "$4,000 per assessment", "Under $0.01 per run"],
];

export function Comparison() {
  return (
    <section id="how" className={cn(SECTION, "scroll-mt-8")}>
      <SectionHead index="01" eyebrow="Why proof" title="Scanners flag. Pentests investigate. proofpatch proves." />
      <Reveal delay={80} className="overflow-x-auto">
        <table className="w-full min-w-[760px] border-separate border-spacing-0 text-[15px]">
          <thead>
            <tr>
              <th scope="col" className="w-[22%] border-b border-ink px-6 py-5 text-left text-xs font-semibold tracking-[0.1em] text-quiet uppercase" />
              {["Code scanner", "Pentest"].map((h) => (
                <th key={h} scope="col" className="w-[26%] border-b border-ink px-6 py-5 text-left text-xs font-semibold tracking-[0.1em] uppercase">
                  {h}
                </th>
              ))}
              <th scope="col" className="w-[26%] border-b border-ink bg-pass-soft px-6 py-5 text-left text-xs font-semibold tracking-[0.1em] uppercase">
                proofpatch
              </th>
            </tr>
          </thead>
          <tbody>
            {CMP.map(([row, a, b, ours], i) => (
              <tr key={row} className={i === CMP.length - 1 ? "[&>*]:border-b-0" : "[&>*]:border-b [&>*]:border-hairline"}>
                <th scope="row" className="px-6 py-5 text-left font-medium">
                  {row}
                </th>
                <td className="px-6 py-5 text-quiet">{a}</td>
                <td className="px-6 py-5 text-quiet">{b}</td>
                <td className={cn("bg-pass-soft px-6 py-5 font-medium", i === CMP.length - 1 && "text-pass-ink")}>
                  {ours}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Reveal>
      <Reveal as="p" delay={160} className="mt-5 text-[13px] text-quiet">Typical list prices. Units differ by product.</Reveal>
    </section>
  );
}

/* ── Platform ─────────────────────────────────────────────── */

const PLATFORM: { title: string; body: string; snippet: string; live?: boolean }[] = [
  {
    title: "PR Guard",
    body: "Re-fires every proven exploit on each pull request, and blocks the merge if one comes back.",
    snippet: "✓ proofpatch/re-fire — 11 exploits, 0 returned",
  },
  {
    title: "Proof receipts",
    body: "Each fix as a signed bundle: request, both responses, the diff and the model calls.",
    snippet: "receipt.json · exploit.har · patch.diff",
  },
  {
    title: "Live targets",
    body: "Record a login once and attack the signed-in staging app, mapped back to the line of code.",
    snippet: "staging.acme.dev · session recorded · 41 routes",
  },
  {
    title: "Attack chains",
    body: "Two medium flaws can make one critical. proofpatch proves the chain end to end.",
    snippet: "CWE-601 → CWE-918 · internal metadata read",
  },
  {
    title: "Agent mode",
    body: "An MCP server and CLI, so a coding agent can prove a route before it opens a pull request.",
    snippet: "$ npx proofpatch prove POST /login",
  },
  {
    title: "Seven frameworks",
    body: "Express, NestJS, FastAPI, Flask, Next.js, Django and Laravel. Fastify and Koa are next.",
    snippet: "SQLi · RCE · command injection · SSRF · open redirect",
    live: true,
  },
];

export function Platform() {
  return (
    <section id="platform" className={cn(SECTION, "scroll-mt-8 pt-0 sm:pt-0")}>
      <SectionHead
        index="02"
        eyebrow="The platform"
        title="From one proof to a codebase that stays proven."
        lede="Marked New: proposed features, not live yet."
      />
      <div className="grid grid-cols-1 border-t border-hairline md:grid-cols-2">
        {PLATFORM.map((c, i) => (
          <Reveal key={c.title} delay={(i % 2) * 80} className="border-b border-hairline md:odd:border-r">
            <article className="group flex h-full flex-col gap-4 p-8 transition-colors hover:bg-card">
              <div className="flex items-center justify-between gap-4">
                <span className="font-mono text-xs text-quiet">{String(i + 1).padStart(2, "0")}</span>
                <span className={cn("text-[10px] font-semibold tracking-[0.1em] uppercase", c.live ? "text-quiet" : "text-signal")}>
                  {c.live ? "Live today" : "New"}
                </span>
              </div>
              <h3 className="m-0 text-[28px] font-extrabold tracking-[-0.03em]">{c.title}</h3>
              <p className="m-0 max-w-[46ch] text-[15px] leading-[1.7] text-quiet">{c.body}</p>
              <div className="mt-auto pt-4 font-mono text-xs leading-[1.8] text-quiet">{c.snippet}</div>
            </article>
          </Reveal>
        ))}
      </div>
    </section>
  );
}

/* ── Benchmarks ───────────────────────────────────────────── */

export function Benchmarks() {
  return (
    <section id="bench" className={cn(CONTAINER, "scroll-mt-8 py-8 sm:py-12")}>
      <Reveal className="flex flex-wrap gap-14 bg-lab p-8 text-[#fbfaf9] sm:p-16 lg:gap-20">
        <div className="flex-[1_1_320px]">
          <p className={cn(EYEBROW, "mb-4 text-lab-quiet")}>Benchmarks, in public</p>
          <h2 className={cn(H2, "text-[clamp(2rem,4vw,3rem)]")}>Scored on apps built to be broken.</h2>
          <p className="mt-6 max-w-[380px] text-[15px] leading-[1.7] text-lab-quiet">
            Every run is saved and replayable, failures included.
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
                  <th key={h} scope="col" className={cn("border-b border-white/12 px-4 py-4 text-left font-normal text-lab-quiet", w)}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              <tr className="[&>*]:border-b [&>*]:border-white/12 [&>*]:px-4 [&>*]:py-4">
                <th scope="row" className="text-left font-normal">
                  OWASP NodeGoat
                </th>
                <td>2 flaws</td>
                <td className="text-fail">2 + 2</td>
                <td className="text-pass">1</td>
                <td className="text-lab-quiet">18 Dec</td>
              </tr>
              {["OWASP Juice Shop", "DVWA"].map((name) => (
                <tr key={name} className="[&>*]:px-4 [&>*]:py-4">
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
      </Reveal>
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
    <section id="pricing" className={cn(SECTION, "scroll-mt-8")}>
      <SectionHead index="03" eyebrow="Pricing" title="Pay for proofs, not seats." />
      <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
        {TIERS.map((t, i) => (
          <Reveal key={t.name} delay={i * 90} className="flex">
          <div className={cn("flex-1 p-9", t.dark ? "bg-ink text-paper" : "border border-hairline")}>
            <h3 className="m-0 text-xl font-semibold">{t.name}</h3>
            <div className="mt-8 mb-2 text-6xl font-black tracking-[-0.04em]">{t.price}</div>
            <p className={cn("mb-8 text-sm", t.dark ? "text-lab-quiet" : "text-quiet")}>{t.note}</p>
            <ul className="m-0 list-disc pl-4.5 text-sm leading-[2.1]">
              {t.features.map((f) => (
                <li key={f}>{f}</li>
              ))}
            </ul>
          </div>
          </Reveal>
        ))}
      </div>
      <Reveal as="p" delay={200} className="mt-6 text-[13px] text-quiet">
        PR Guard, proof receipts and live targets are proposed features, not live yet.
      </Reveal>
    </section>
  );
}
