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
  Landing, second art direction. The subject is a split state: the same request before and
  after the patch. The page opens on that seam — a dark stage with one crack of light,
  quiet centered type, and one way in — and everything after it stays calm: cream, generous
  space, sentence-case labels, no ornament that is not information.
  Figures are real saved runs from gallery/. Proposed features are marked "Not live yet".
*/

const CONTAINER = "mx-auto w-full max-w-[1120px] px-5 sm:px-8";
const SECTION = cn(CONTAINER, "py-24 sm:py-36");
const LABEL = "text-[15px] font-medium text-quiet";
const H2 = "font-heading text-[clamp(2.25rem,5vw,4rem)] leading-[1.02] font-semibold tracking-[-0.045em]";

function SectionHead({ label, title, lede }: { label: string; title: string; lede?: string }) {
  return (
    <Reveal className="mb-14 sm:mb-20">
      <p className={cn(LABEL, "mb-5")}>{label}</p>
      <div className="flex flex-wrap items-end justify-between gap-x-16 gap-y-6">
        <h2 className={cn(H2, "max-w-[760px]")}>{title}</h2>
        {lede && <p className="m-0 max-w-[360px] text-[17px] leading-[1.7] text-quiet">{lede}</p>}
      </div>
    </Reveal>
  );
}

/* ── Hero: the seam stage ─────────────────────────────────── */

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
    <section id="top" className="relative isolate flex min-h-[82vh] items-center overflow-hidden bg-lab text-[#fbfaf9]">
      {/* Atmosphere: two lights either side of a single crack, and a low fog. */}
      <div aria-hidden className="pointer-events-none absolute inset-0">
        <div className="absolute inset-y-0 left-0 w-1/2 [background:radial-gradient(60%_70%_at_20%_70%,rgba(255,100,100,0.22),transparent_70%)]" />
        <div className="absolute inset-y-0 right-0 w-1/2 [background:radial-gradient(60%_70%_at_80%_70%,rgba(64,199,134,0.18),transparent_70%)]" />
        <div className="absolute inset-x-0 bottom-0 h-1/2 bg-[linear-gradient(to_top,rgba(18,14,12,0.9),transparent)]" />
        <div className="hero-crack absolute inset-y-0 left-1/2 w-px -translate-x-1/2 bg-[linear-gradient(to_bottom,transparent,rgba(251,250,249,0.7)_12%,rgba(251,250,249,0.08)_24%,rgba(251,250,249,0.08)_80%,rgba(251,250,249,0.7)_92%,transparent)]" />
        <div className="seam-crack absolute bottom-0 left-1/2 h-1/3 w-[220px] -translate-x-1/2 [background:radial-gradient(50%_60%_at_50%_100%,rgba(251,250,249,0.14),transparent)]" style={{ animationDelay: "1.6s" }} />
      </div>

      <div className={cn(CONTAINER, "relative py-28 text-center sm:py-36")}>
        <p className="hero-rise mx-auto mb-8 max-w-[64ch] text-[15px] leading-relaxed text-balance text-lab-quiet" style={rise(80)}>
          New: PR Guard re-fires every past exploit on every pull request.{" "}
          <a href="/docs#guard" className="whitespace-nowrap text-signal-dark underline-offset-4 hover:underline">
            How PR Guard works
          </a>
        </p>
        <h1
          className="hero-rise mx-auto max-w-[15ch] font-heading text-[clamp(3rem,9vw,7.5rem)] leading-[0.92] font-semibold tracking-[-0.05em] text-balance"
          style={rise(220)}
        >
          Same attack. Different ending.
        </h1>
        <p className="hero-rise mx-auto mt-8 max-w-[46ch] text-lg leading-[1.7] text-pretty text-lab-quiet sm:text-xl" style={rise(380)}>
          Scanners hand you a list of maybes. proofpatch exploits each finding in a sandbox, writes the fix, and fires
          the same attack again.
        </p>
        <div className="hero-rise mx-auto mt-12 flex max-w-[620px] justify-center" style={rise(540)}>
          <HeroRunForm health={health} busy={busy} offline={offline} onStarted={onStarted} />
        </div>
        <p className="hero-rise mt-5 text-sm text-lab-quiet" style={rise(700)}>
          {health && !health.sandbox
            ? "A public GitHub repo or a demo app. This worker reads the code and reasons about it; it never runs it."
            : "A public GitHub repo or a demo app. When it runs in a sandbox, the sandbox is destroyed afterwards."}
        </p>
      </div>
    </section>
  );
}

/** Staggered entrance delay for the hero's one load sequence (see .hero-rise in globals.css). */
const rise = (ms: number) => ({ "--d": `${ms}ms` }) as React.CSSProperties;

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
    <form onSubmit={submit} className="w-full">
      <div className="flex flex-col gap-2.5 sm:flex-row sm:gap-0">
        <label htmlFor="hero-repo" className="sr-only">
          Public GitHub repo URL
        </label>
        <Input
          id="hero-repo"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://github.com/owner/repo"
          autoComplete="off"
          spellCheck={false}
          className="h-14 flex-1 rounded-none border-0 bg-[#fbfaf9] px-5 font-mono text-sm text-ink shadow-none placeholder:text-quiet focus-visible:ring-2 focus-visible:ring-signal-dark"
        />
        <Button
          type="submit"
          disabled={sending || busy || health === null}
          className="h-14 shrink-0 rounded-none bg-signal px-7 text-[15px] font-medium text-primary-foreground hover:bg-[#0f36b0]"
        >
          {(sending || busy) && <HugeiconsIcon icon={Loading03Icon} size={16} className="motion-safe:animate-spin" />}
          {busy ? "Run in progress" : health && mode === "reason" ? "Find and reason" : "Find, prove, fix"}
        </Button>
      </div>
      {error && (
        <p role="alert" className="mt-2.5 text-sm text-fail">
          {error}
        </p>
      )}
      {offline && !error && (
        <p className="mt-2.5 text-sm text-lab-quiet">The worker is offline right now, so a run can’t start.</p>
      )}
      {health && !offline && !error && mode === "reason" && (
        <p className="mt-2.5 text-sm text-lab-quiet">
          {health.public
            ? health.sandbox
              ? "Only the example repos run in the sandbox here. Any other repo is read and reasoned about, never run."
              : "This public version never runs code: it finds and reasons, but proves nothing."
            : "Docker isn’t running, so this run can find and reason but not prove."}
        </p>
      )}
    </form>
  );
}

/* ── The seam: one request, two endings ───────────────────── */

export function SeamBand() {
  return (
    <section aria-label="One request, two endings" className={cn(CONTAINER, "pt-24 pb-16 sm:pt-36 sm:pb-24")}>
      <div className="grid grid-cols-1 items-start gap-14 md:grid-cols-[1fr_auto_1fr] md:gap-0">
        <div className="seam-before md:pr-14 md:text-right">
          <p className="mb-7 text-[15px] font-medium text-quiet">Before the patch</p>
          <div className="font-mono text-[15px] leading-[2] text-ink">
            <div className="text-quiet">POST /login</div>
            <div>{`{"username":"' OR 1=1 --"}`}</div>
            <div className="mt-5 text-2xl font-medium tracking-[-0.02em] text-fail-ink">HTTP 200</div>
            <div>
              {'{"users":[{"username":"'}
              <mark className="seam-mark font-bold">admin</mark>
              {'"}]}'}
            </div>
          </div>
        </div>

        <div
          aria-hidden
          className="seam-line hidden h-full w-px justify-self-center bg-[linear-gradient(to_bottom,transparent,#e8e4e3_20%,#e8e4e3_80%,transparent)] md:block md:min-h-[240px]"
        />

        <div className="seam-after md:pl-14">
          <p className="mb-7 text-[15px] font-medium text-quiet">After the patch, same bytes</p>
          <div className="font-mono text-[15px] leading-[2] text-ink">
            <div className="text-quiet">POST /login</div>
            <div>{`{"username":"' OR 1=1 --"}`}</div>
            <div className="mt-5 text-2xl font-medium tracking-[-0.02em] text-pass-ink">HTTP 401</div>
            <div>{'{"error":"invalid credentials"}'}</div>
          </div>
        </div>
      </div>
      <p className="mt-16 text-center text-[15px] text-quiet">
        A real run on the Express demo app: server.js +2 −2, 4 model calls, US$0.0075.
      </p>
    </section>
  );
}

/* ── Proof strip ──────────────────────────────────────────── */

const STATS: { value: string; label: string; ours?: boolean }[] = [
  { value: "<1¢", label: "model spend per run on a small app" },
  { value: "2 / 2", label: "mapped OWASP NodeGoat flaws proven" },
  { value: "13", label: "frameworks exploited and patched" },
  { value: "0", label: "findings without a working exploit", ours: true },
];

export function ProofStrip() {
  return (
    <section aria-label="By the numbers" className={cn(CONTAINER, "pb-6")}>
      <div className="grid grid-cols-2 gap-x-8 gap-y-12 border-t border-hairline pt-12 lg:grid-cols-4">
        {STATS.map((s) => (
          <div key={s.label}>
            <div
              className={cn(
                "font-heading text-[clamp(2.75rem,5vw,4.5rem)] leading-none font-semibold tracking-[-0.04em]",
                s.ours ? "text-pass-ink" : "text-ink",
              )}
            >
              {s.value}
            </div>
            <p className="mt-4 max-w-[20ch] text-[15px] leading-snug text-quiet">{s.label}</p>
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
    <div className="w-full min-w-0 bg-lab-card shadow-[0_0_0_1px_rgba(255,255,255,0.12)]">
      <div className="flex items-center justify-between gap-3 border-b border-white/12 px-5 py-4 font-mono text-xs text-lab-quiet">
        <span className="truncate">Harrylever/proofpatch/targets/vuln-express</span>
        <span className="inline-flex shrink-0 items-center gap-2 text-[13px] text-pass">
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
                  "border-t-2 pt-2.5 transition-colors",
                  done ? cn(tone, i >= 4 && "text-[#fbfaf9]") : "border-white/15",
                )}
              >
                {label}
              </li>
            );
          })}
        </ol>
        <div className="mt-8 min-h-[140px] font-mono text-[13px] leading-[2.1]">
          <p className={cn("text-lab-quiet", p < 1 && "opacity-0")}>
            → map&nbsp;&nbsp; POST /login · db.prepare(sql).all()&nbsp;&nbsp;&nbsp;&nbsp;{" "}
            <span className="text-signal-dark">glm-5p3-flash · 1.76s</span>
          </p>
          <p className={cn("text-lab-quiet", p < 2 && "opacity-0")}>→ rank&nbsp; SQL injection, 9/10</p>
          <p className={cn(p < 4 && "opacity-0")}>
            → fire&nbsp;&nbsp; {'{"username":"\' OR 1=1 --"}'}&nbsp;&nbsp;{" "}
            <span className="font-medium text-fail">HTTP 200 · admin in body</span>
          </p>
          <p className={cn("text-lab-quiet", p < 5 && "opacity-0")}>
            → patch server.js: string SQL → parameterised&nbsp;&nbsp;{" "}
            <span className="text-signal-dark">glm-5p3 · 2.89s</span>
          </p>
          <p className={cn(p < 6 && "opacity-0")}>
            → re-fire same bytes&nbsp;&nbsp; <span className="font-medium text-pass">HTTP 401 · admin gone</span>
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

const LEDGER: { repo: string; flaw: string }[] = [
  { repo: "OWASP/NodeGoat", flaw: "eval" },
  { repo: "demo/go-gin-app", flaw: "login" },
  { repo: "demo/fastify-app", flaw: "login" },
  { repo: "demo/nuxt-app", flaw: "ping" },
  { repo: "demo/django-app", flaw: "search" },
];

function LedgerStrip() {
  return (
    <div className="w-full min-w-0">
      <div className="mb-3 flex items-baseline justify-between gap-3">
        <span className="text-[15px] font-medium">Proof ledger</span>
        <span className="text-xs text-lab-quiet">public repos, opt-in</span>
      </div>
      <ul className="list-none p-0 font-mono text-[13px]">
        {LEDGER.map((row) => (
          <li key={row.repo} className="flex items-center justify-between gap-4 border-t border-white/12 py-4">
            <span className="truncate">
              {row.repo} <span className="text-lab-quiet">· {row.flaw}</span>
            </span>
            <span className="text-[13px] text-pass">Fixed</span>
          </li>
        ))}
      </ul>
      <a href="#saved" className="mt-6 inline-block text-[15px] text-signal-dark underline-offset-4 hover:underline">
        Open the full ledger
      </a>
    </div>
  );
}

export function LabLive() {
  return (
    <section id="ledger" className="mt-20 scroll-mt-8 bg-lab text-[#fbfaf9] sm:mt-28">
      <div className={cn(CONTAINER, "py-24 sm:py-36")}>
        <Reveal>
          <p className={cn(LABEL, "mb-5 text-lab-quiet")}>Live, from the sandbox</p>
          <h2 className={cn(H2, "max-w-[720px]")}>Watch a flaw get proven, patched and re-fired.</h2>
        </Reveal>
        <div className="mt-16 flex flex-wrap gap-12 sm:mt-20 lg:gap-16">
          <Reveal delay={100} className="flex min-w-0 flex-[999_1_560px]">
            <SandboxConsole />
          </Reveal>
          <Reveal delay={200} className="min-w-0 flex-[1_1_340px]">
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
  ["Typical cost", "From $30 per developer a month", "$4,000 per assessment", "Under $0.01 per run"],
];

export function Comparison() {
  return (
    <section id="how" className={cn(SECTION, "scroll-mt-8")}>
      <SectionHead label="Why proof" title="Scanners flag. Pentests investigate. proofpatch proves." />
      <Reveal delay={80} className="overflow-x-auto">
        <table className="w-full min-w-[760px] border-separate border-spacing-0 text-[17px]">
          <thead>
            <tr>
              <th scope="col" className="w-[22%] border-b border-ink px-6 py-5 text-left text-[15px] font-medium text-quiet" />
              {["Code scanner", "Pentest"].map((h) => (
                <th key={h} scope="col" className="w-[26%] border-b border-ink px-6 py-5 text-left text-[15px] font-medium">
                  {h}
                </th>
              ))}
              <th scope="col" className="w-[26%] border-b border-ink bg-pass-soft px-6 py-5 text-left text-[15px] font-medium">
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
                <td className={cn("bg-pass-soft px-6 py-5", i === CMP.length - 1 && "text-pass-ink")}>{ours}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Reveal>
      <p className="mt-6 text-sm text-quiet">Typical list prices. Units differ by product.</p>
    </section>
  );
}

/* ── Platform ─────────────────────────────────────────────── */

const RECEIPTS = "Proof receipts";

const PLATFORM: { title: string; body: string; snippet: string; live?: boolean }[] = [
  {
    title: "PR Guard",
    body: "Re-fires every proven exploit on each pull request, and fails the check if one comes back — mark it required to block the merge.",
    snippet: "proofpatch / re-fire — 11 exploits, 0 returned",
    live: true,
  },
  {
    title: RECEIPTS,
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
    snippet: "CWE-601 → CWE-918 · internal service reached",
    live: true,
  },
  {
    title: "Agent mode",
    body: "An MCP server and CLI, so a coding agent can prove a repo before it opens a pull request.",
    snippet: "npx proofpatch prove <repo>",
    live: true,
  },
  {
    title: "Thirteen frameworks",
    body: "Express, Fastify, Hono, NestJS, Next.js, Remix, SvelteKit, Nuxt, Go (net/http, Gin, Echo, Fiber, Chi, gorilla/mux), FastAPI, Flask, Django and Laravel. Koa is next.",
    snippet: "SQLi · RCE · command injection · SSRF · open redirect",
    live: true,
  },
];

/** `receipts`: the worker can sign receipts, so the card only says "Live today" when that is true. */
export function Platform({ receipts }: { receipts: boolean }) {
  const cards = PLATFORM.map((c) => (c.title === RECEIPTS ? { ...c, live: receipts } : c));
  return (
    <section id="platform" className={cn(SECTION, "scroll-mt-8")}>
      <SectionHead
        label="The platform"
        title="From one proof to a codebase that stays proven."
        lede="Items marked “not live yet” are proposed features, not shipped."
      />
      <div className="grid grid-cols-1 gap-x-16 gap-y-14 md:grid-cols-2">
        {cards.map((c) => (
          <article key={c.title} className="border-t border-hairline pt-7">
              <div className="flex items-baseline justify-between gap-4">
                <h3 className="m-0 text-[26px] font-semibold tracking-[-0.03em]">{c.title}</h3>
                <span className={cn("text-sm", c.live ? "text-pass-ink" : "text-quiet")}>
                  {c.live ? "Live today" : "Not live yet"}
                </span>
              </div>
              <p className="mt-3 mb-5 max-w-[44ch] text-[17px] leading-[1.7] text-quiet">{c.body}</p>
              <div className="font-mono text-[13px] leading-[1.8] text-quiet">{c.snippet}</div>
          </article>
        ))}
      </div>
    </section>
  );
}

/* ── Benchmarks ───────────────────────────────────────────── */

export function Benchmarks() {
  return (
    <section id="bench" className={cn(CONTAINER, "scroll-mt-8 py-10 sm:py-16")}>
      <Reveal className="flex flex-wrap gap-14 bg-lab p-8 text-[#fbfaf9] sm:p-16 lg:gap-20">
        <div className="flex-[1_1_300px]">
          <p className={cn(LABEL, "mb-5 text-lab-quiet")}>Benchmarks, in public</p>
          <h2 className={cn(H2, "text-[clamp(2rem,4vw,3rem)] leading-[1.05]")}>Scored on apps built to be broken.</h2>
          <p className="mt-6 max-w-[360px] text-[17px] leading-[1.7] text-lab-quiet">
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
                  <td className="text-lab-quiet">—</td>
                  <td className="text-lab-quiet">—</td>
                  <td className="text-lab-quiet">—</td>
                  <td className="whitespace-nowrap text-lab-quiet">Next</td>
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

const TIERS: { name: string; price: string; note: string; features: string[]; dark?: boolean; smallPrice?: boolean }[] = [
  {
    name: "Open",
    price: "Free",
    note: "Public repos, on the public ledger",
    features: ["Unlimited proofs on public code", "Thirteen frameworks", "Shareable replays"],
  },
  {
    name: "Team",
    price: "Coming soon",
    smallPrice: true,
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

export function Pricing({ receipts }: { receipts: boolean }) {
  return (
    <section id="pricing" className={cn(SECTION, "scroll-mt-8 pb-16 sm:pb-20")}>
      <SectionHead label="Pricing" title="Pay for proofs, not seats." lede="Built for small teams that ship fast." />
      <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
        {TIERS.map((t) => (
          <div key={t.name} className={cn("flex flex-col p-9", t.dark ? "bg-ink text-paper" : "border border-hairline")}>
              <h3 className="m-0 text-xl font-medium">{t.name}</h3>
              <div className="mt-8 mb-2 flex min-h-[clamp(2.5rem,4vw,3.75rem)] items-end leading-none font-semibold tracking-[-0.045em] whitespace-nowrap">
                <span className={t.smallPrice ? "text-[clamp(1.5rem,2.4vw,2rem)]" : "text-[clamp(2.5rem,4vw,3.75rem)]"}>{t.price}</span>
              </div>
              <p className={cn("mb-9 text-[15px]", t.dark ? "text-lab-quiet" : "text-quiet")}>{t.note}</p>
              <ul className="m-0 list-disc pl-4.5 text-[15px] leading-[2.1]">
                {t.features.map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
          </div>
        ))}
      </div>
      <p className="mt-6 text-sm text-quiet">
        {receipts
          ? "Live targets are a proposed feature, not live yet."
          : "Proof receipts and live targets are proposed features, not live yet."}
      </p>
    </section>
  );
}
