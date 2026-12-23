"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { buttonVariants } from "@/components/ui/button";
import { Mark } from "@/components/logo";
import { REPO_URL } from "@/lib/site";
import { cn } from "@/lib/utils";

/*
  Docs: the same Seam language as the landing — cream paper, hairlines, Geist and IBM Plex Mono,
  signal blue only for links and the one action. A sticky table of contents on the left, one
  reading column on the right, and copy buttons on every command. Facts mirror README.md and
  docs/DEPLOY.md; keep them in step when the worker or the pipeline changes.
*/

const TOC: { group: string; items: { id: string; label: string }[] }[] = [
  {
    group: "Get started",
    items: [
      { id: "overview", label: "Overview" },
      { id: "quick-start", label: "Quick start" },
      { id: "how-a-run-works", label: "How a run works" },
    ],
  },
  {
    group: "Reference",
    items: [
      { id: "frameworks", label: "Supported frameworks" },
      { id: "cli", label: "Command line" },
      { id: "api", label: "Worker API" },
      { id: "receipts", label: "Proof receipts" },
      { id: "guard", label: "PR Guard" },
      { id: "pull-requests", label: "Open a pull request" },
      { id: "agent", label: "Agent mode" },
    ],
  },
  {
    group: "Operations",
    items: [
      { id: "sandbox", label: "Sandbox rules" },
      { id: "limits", label: "Limits and coverage" },
      { id: "troubleshooting", label: "Troubleshooting" },
      { id: "removing", label: "Removing proofpatch" },
    ],
  },
];

const ALL_IDS = TOC.flatMap((g) => g.items.map((i) => i.id));

function useActiveSection(): string {
  const [active, setActive] = useState(ALL_IDS[0]);
  useEffect(() => {
    const sections = ALL_IDS.map((id) => document.getElementById(id)).filter((el): el is HTMLElement => !!el);
    if (!sections.length || typeof IntersectionObserver === "undefined") return;
    // A thin band just under the sticky header: only the section currently under it is active.
    const io = new IntersectionObserver(
      (entries) => {
        const visible = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]?.target.id) setActive(visible[0].target.id);
      },
      { rootMargin: "-96px 0px -82% 0px", threshold: 0 },
    );
    sections.forEach((s) => io.observe(s));
    return () => io.disconnect();
  }, []);
  return active;
}

/* ── Small pieces ─────────────────────────────────────────── */

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(
          () => {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1600);
          },
          () => {},
        );
      }}
      aria-label={copied ? "Copied" : "Copy code"}
      className="shrink-0 border border-white/15 px-2.5 py-1 font-mono text-[11px] text-lab-quiet transition-colors hover:border-white/40 hover:text-[#fbfaf9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#5989ff]/60"
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

function CodeBlock({ code, label }: { code: string; label?: string }) {
  return (
    <div className="my-6 bg-code text-[#f1f2f4]">
      <div className="flex items-center justify-between gap-3 border-b border-white/10 px-4 py-2.5">
        <span className="font-mono text-[12px] text-lab-quiet">{label ?? "shell"}</span>
        <CopyButton text={code} />
      </div>
      <pre className="overflow-x-auto px-4 py-3.5 font-mono text-[13px] leading-[1.8]">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function C({ children }: { children: React.ReactNode }) {
  return <code className="bg-chip px-1.5 py-0.5 font-mono text-[13.5px] text-ink">{children}</code>;
}

function P({ children, className }: { children: React.ReactNode; className?: string }) {
  return <p className={cn("mt-4 max-w-[68ch] text-[16px] leading-[1.75] text-quiet", className)}>{children}</p>;
}

function Note({ children }: { children: React.ReactNode }) {
  return (
    <div className="my-6 border-l-2 border-signal bg-card px-5 py-4 text-[15px] leading-[1.7] text-ink">
      <span className="font-medium">Note. </span>
      {children}
    </div>
  );
}

function Table({ head, rows }: { head: string[]; rows: React.ReactNode[][] }) {
  return (
    <div className="my-6 overflow-x-auto">
      <table className="w-full min-w-[520px] border-separate border-spacing-0 text-left text-[15px]">
        <thead>
          <tr>
            {head.map((h) => (
              <th key={h} scope="col" className="border-b border-ink pr-5 pb-3 text-[14px] font-medium text-ink">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i} className="align-top">
              {row.map((cell, j) => (
                <td
                  key={j}
                  className={cn(
                    "border-b border-hairline py-3.5 pr-5 leading-[1.6]",
                    j === 0 ? "font-medium text-ink" : "text-quiet",
                  )}
                >
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <section id={id} className="scroll-mt-24 border-t border-hairline pt-12 pb-4 first:border-t-0 first:pt-0">
      <h2 className="font-heading text-[clamp(1.6rem,3vw,2rem)] leading-[1.15] font-semibold tracking-[-0.035em] text-ink">
        {title}
      </h2>
      {children}
    </section>
  );
}

function H3({ children }: { children: React.ReactNode }) {
  return <h3 className="mt-10 mb-2 text-[19px] font-semibold tracking-[-0.02em] text-ink">{children}</h3>;
}

function TocList({ active, onPick }: { active: string; onPick?: () => void }) {
  return (
    <div className="flex flex-col gap-6">
      {TOC.map((g) => (
        <div key={g.group}>
          <p className="mb-2 text-[13px] font-medium text-quiet">{g.group}</p>
          <ul className="m-0 list-none border-l border-hairline p-0">
            {g.items.map((it) => (
              <li key={it.id}>
                <a
                  href={`#${it.id}`}
                  onClick={onPick}
                  aria-current={active === it.id ? "location" : undefined}
                  className={cn(
                    "-ml-px block border-l py-1.5 pl-3.5 text-[15px] transition-colors",
                    active === it.id
                      ? "border-signal font-medium text-ink"
                      : "border-transparent text-quiet hover:text-ink",
                  )}
                >
                  {it.label}
                </a>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

/* ── Page ─────────────────────────────────────────────────── */

export function Docs() {
  const active = useActiveSection();
  const mobileTocRef = useRef<HTMLDetailsElement>(null);

  return (
    <div className="min-h-screen bg-paper text-ink">
      <header className="sticky top-0 z-30 border-b border-hairline bg-paper/92 backdrop-blur">
        <div className="mx-auto flex w-full max-w-[1120px] items-center justify-between gap-4 px-5 py-4 sm:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <Link
              href="/"
              className="inline-flex items-center gap-2.5 font-heading text-xl font-semibold tracking-[-0.03em] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
            >
              <Mark className="size-5" />
              proofpatch
            </Link>
            <span aria-hidden className="text-hairline">/</span>
            <span className="text-[15px] text-quiet">Docs</span>
          </div>
          <div className="flex items-center gap-5">
            <a
              href={REPO_URL}
              target="_blank"
              rel="noreferrer"
              className="hidden text-[15px] text-quiet transition-colors hover:text-ink sm:inline"
            >
              GitHub <span aria-hidden>↗</span>
            </a>
            <Link
              href="/#run"
              className={cn(buttonVariants({ size: "sm" }), "rounded-none bg-signal px-5 text-[14px] font-medium text-primary-foreground hover:bg-[#0f36b0]")}
            >
              Run a proof
            </Link>
          </div>
        </div>
      </header>

      <div className="mx-auto flex w-full max-w-[1120px] gap-14 px-5 py-12 sm:px-8 lg:py-16">
        <aside className="hidden w-[220px] shrink-0 lg:block">
          <nav aria-label="On this page" className="sticky top-24">
            <TocList active={active} />
          </nav>
        </aside>

        <main className="min-w-0 flex-1 lg:max-w-[760px]">
          <div className="mb-12">
            <p className="mb-5 text-[15px] font-medium text-quiet">Documentation</p>
            <h1 className="max-w-[18ch] font-heading text-[clamp(2.25rem,5vw,3.5rem)] leading-[1.0] font-semibold tracking-[-0.045em] text-ink">
              How proofpatch works, end to end.
            </h1>
            <p className="mt-6 max-w-[60ch] text-[17px] leading-[1.7] text-quiet">
              Setup, the command line, the worker API, PR Guard, opening a pull request, and the rules the sandbox
              enforces. The
              source and the full reference live in the{" "}
              <a href={REPO_URL} target="_blank" rel="noreferrer" className="text-signal underline-offset-4 hover:underline">
                GitHub repository
              </a>
              .
            </p>
          </div>

          <details ref={mobileTocRef} className="mb-12 border border-hairline bg-card lg:hidden">
            <summary className="cursor-pointer px-4 py-3.5 text-[15px] font-medium text-ink">On this page</summary>
            <nav aria-label="On this page" className="border-t border-hairline px-4 py-5">
              <TocList active={active} onPick={() => mobileTocRef.current?.removeAttribute("open")} />
            </nav>
          </details>

          <Section id="overview" title="Overview">
            <P>
              proofpatch is a security reviewer for small teams. Point it at a public GitHub repository, or paste a
              snippet: it maps routes and risky calls, ranks the paths where user input reaches a dangerous call,
              writes an exploit, runs it against the app in a Docker sandbox, writes a minimal patch, and fires the
              same exploit again to prove the fix.
            </P>
            <P>
              The model proposes; code decides. Each reasoning step is its own call to Fireworks Nexus Auto, which
              picks the model for that step. Every verdict — proven, fixed, the CWE and ASVS tags — is set by code
              from what the sandbox observed, never by a model. A small app is audited, exploited and patched for
              under one US cent in model spend.
            </P>
            <H3>The seven steps</H3>
            <Table
              head={["Step", "What it does", "Who"]}
              rows={[
                ["Ingest", "Shallow clone, skips node_modules and build folders, caps files", "Plain code"],
                ["Map", "Tree-sitter finds routes, user input and risky calls, and checks whether request input reaches each call", "Plain code"],
                ["Scan", "Dependency CVEs from lockfiles matched to OSV advisories, with import reachability shown", "Plain code"],
                ["Triage", "Scores each input-to-risky-call path", "Fireworks Nexus Auto"],
                ["Exploit", "Writes a proof-of-concept request with a marker", "Fireworks Nexus Auto"],
                ["Verify", "Runs the target in Docker, fires the request, judges the evidence", "Plain code + small model"],
                ["Patch", "Minimal diff, rebuild, re-fire the same exploit", "Fireworks Nexus Auto"],
                ["Report", "Plain-language summary from the facts code collected", "Fireworks Nexus Auto"],
              ]}
            />
          </Section>

          <Section id="quick-start" title="Quick start">
            <P>
              Requirements: Docker (running), Node 22+, Python 3.11+, <C>uv</C>, git, and <C>bun</C> for the web page.
            </P>
            <CodeBlock
              code={`git clone ${REPO_URL}.git && cd proofpatch
make check            # verifies the toolchain
cp .env.example .env  # add your Fireworks API key (never commit it)
make setup            # python dependencies
make images           # pre-pull and pre-build Docker images
make smoke            # runs the demo target under sandbox rules
make nexus            # one prompt to model="auto", prints which model answered`}
            />
            <P>Then start the worker and the page in two terminals:</P>
            <CodeBlock
              label="worker :8000"
              code={`cd backend && uv run uvicorn proofpatch.server:app --port 8000   # binds 127.0.0.1`}
            />
            <CodeBlock
              label="page :3000"
              code={`cd frontend && bun install && bun dev                            # http://localhost:3000`}
            />
            <P>
              The page reads the worker from <C>NEXT_PUBLIC_WORKER_URL</C> (default <C>http://127.0.0.1:8000</C>).
              Sign-in needs Clerk keys in <C>frontend/.env.local</C>: <C>NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY</C> and{" "}
              <C>CLERK_SECRET_KEY</C>.
            </P>
            <Note>
              Use <C>bun</C> for the frontend and <C>uv</C> for the backend. Never commit <C>.env</C> or{" "}
              <C>frontend/.env.local</C>.
            </Note>
          </Section>

          <Section id="how-a-run-works" title="How a run works">
            <P>
              A run streams seven steps beside a routing trace naming the model Nexus Auto picked for every call. What
              follows is what the pipeline will and will not count as proof.
            </P>
            <H3>What counts as proof</H3>
            <P>
              The exploit plan names a <em>marker</em>: text that can appear in a response only if the payload ran, such
              as <C>pp1337</C> from <C>res.end(&apos;pp&apos;+(7*191))</C>, or <C>admin</C> built by SQL from{" "}
              <C>char(97,100,109,105,110)</C>. A marker that appears anywhere in the request is rejected, so an app that
              echoes input cannot fake a proof. Code-execution families (<C>eval</C>, shell) must bind the marker to a
              per-run arithmetic nonce the server computes. If no marker shows up, a small model judges the responses
              and logs; such results are labelled <C>judged</C>, never <C>marker</C>. A failed attempt is retried once
              with its evidence as feedback.
            </P>
            <H3>What counts as fixed</H3>
            <P>
              The model returns the fix as exact search-and-replace edits, applied all-or-nothing and only inside the
              repository copy; the diff shown is generated from them. It also returns a <em>normal-use check</em>: an
              ordinary request to the same route and a marker for success, such as a real login. That check must pass on
              the original app first, or it is rejected. The patched copy is rebuilt in a fresh sandbox and the saved
              exploit is fired again, along with bypass variants for its family. Fixed means both: the exploit&apos;s
              marker is gone, and the normal-use check still passes — so deleting the route does not count.
            </P>
            <P>
              The strongest outcome, <C>root_cause_verified</C>, requires the original payload and every variant to be
              blocked, normal use to pass, and related routes to still answer. A fix that only blocks the one payload is
              reported as <C>blocked_original_payload</C>, never as root-cause verified. Patching runs only for marker
              proofs; a <C>judged</C> proof has no marker to re-fire against.
            </P>
            <H3>What the report says</H3>
            <P>
              Code fills in every fact: location, CWE and OWASP ASVS 5.0 tags, the proof requests, the evidence, the
              diff, and the before/after results. One Nexus call writes only the plain-language prose; if its reply is
              unusable, prose built from the same facts is used. Tags come from a fixed lookup by flaw class, never from
              a model.
            </P>
            <Table
              head={["Flaw class", "CWE", "ASVS 5.0"]}
              rows={[
                ["SQL injection", "CWE-89", "v5.0.0-1.2.4"],
                ["NoSQL injection", "CWE-943", "v5.0.0-1.2.4"],
                ["Server-side code injection (eval)", "CWE-95", "v5.0.0-1.3.2"],
                ["OS command injection", "CWE-78", "v5.0.0-1.2.5"],
                ["Path traversal", "CWE-22", "v5.0.0-5.3.2"],
                ["Route only registered outside production", "CWE-489", "v5.0.0-13.4.2"],
              ]}
            />
            <P>
              Findings that were found but not proven are listed as leads, marked “found, not yet proven”; paths judged
              unlikely carry no tag. Dependency CVEs are confirmed by advisory match against OSV, not exploited.
            </P>
          </Section>

          <Section id="frameworks" title="Supported frameworks">
            <P>
              Every framework below is mapped, triaged, proven in the sandbox and fixed: 13 frameworks across
              JavaScript/TypeScript, Go, Python and PHP.
            </P>
            <Table
              head={["Language", "Frameworks", "How it runs in the sandbox"]}
              rows={[
                [
                  "JavaScript / TypeScript",
                  <>
                    Express, Fastify, Hono, NestJS, Next.js, Remix, SvelteKit, Nuxt
                  </>,
                  "The repo's own Dockerfile, or a generated Node image; Next.js, Remix, SvelteKit and Nuxt are built before they start",
                ],
                [
                  "Go",
                  <>
                    net/http, Gin, Echo, Fiber, Chi, gorilla/mux
                  </>,
                  <>
                    Built from <C>go.mod</C> with <C>golang:1.22-bookworm</C> (<C>CGO_ENABLED=0</C>); modules are
                    fetched once, then the build runs offline
                  </>,
                ],
                ["Python", "FastAPI, Flask, Django", "python:3.12-slim; Django runs manage.py migrate then runserver against SQLite in /tmp"],
                ["PHP", "Laravel", "php:8.3-cli with Composer; artisan migrate then artisan serve"],
              ]}
            />
            <H3>What each mapper understands</H3>
            <P>
              <span className="font-medium text-ink">JavaScript and TypeScript.</span> Route discovery by origin, not
              name (aliases, imports, exports, mounts with full URL paths, <C>.route()</C> chains, helper functions that
              receive an app or router). Fastify route objects and plugins with a <C>prefix</C>; Hono <C>on()</C>,
              sub-apps mounted with <C>app.route</C> and <C>basePath</C>; NestJS controllers, pipes, guards, DI and ORM
              provenance; Next.js App Router route handlers, Pages Router API routes and Server Actions; Remix flat
              routes (<C>loader</C> is GET, <C>action</C> is POST); SvelteKit <C>+server.ts</C> method exports; Nuxt
              server routes and Nitro helpers.
            </P>
            <P>
              <span className="font-medium text-ink">Python.</span> FastAPI, Flask and Django routes, function and
              class-based views, DRF routers, <C>Depends</C>/<C>Security</C> dependencies, and taint through
              comprehensions, f-strings, unpacking and one hop into helper functions.
            </P>
            <P>
              <span className="font-medium text-ink">Go.</span> net/http <C>HandleFunc</C> and ServeMux patterns, Gin,
              Echo, Fiber and Chi groups, gorilla/mux <C>Methods</C> and <C>Subrouter</C>; input from <C>FormValue</C>,{" "}
              <C>URL.Query().Get</C>, <C>Header.Get</C>, <C>PathValue</C>, JSON decoders, Gin/Echo/Fiber context
              accessors and <C>mux.Vars</C>; sinks in database/sql, GORM, <C>os/exec</C>, file functions, HTTP clients,{" "}
              <C>http.Redirect</C>, raw writes and <C>template.HTML</C>.
            </P>
            <P>
              <span className="font-medium text-ink">PHP.</span> Laravel routes, resource routes, groups, controller
              actions resolved through imports, request input from <C>$request-&gt;input()</C> and the other accessors,
              and sinks including <C>DB::raw</C>, <C>exec</C>, <C>eval</C>, <C>unserialize</C> and Blade.
            </P>
            <H3>Flaw families</H3>
            <P>
              SQL and NoSQL injection, server-side code injection, OS command injection, path traversal, SSRF, open
              redirect, raw-HTML XSS, server-side template injection, unsafe deserialization and prototype pollution.
              Each is reported only when the argument is dynamic, tainted or unknown; a fixed URL, a local redirect, a
              literal template with request data or <C>JSON.parse</C> is not a finding.
            </P>
            <P>
              <span className="font-medium text-ink">Attack chains.</span> When a repo has both an open redirect and an
              SSRF, proofpatch tries the chain first: one request plan uses the redirect to reach the SSRF, and the chain
              counts as proven only when the sandbox canary service logs the request and a response shows the chain&apos;s
              end effect. It then fixes one link and re-fires the same chain, which must no longer reach the canary while
              both routes still work for normal use. Only the canary may be a destination; any other host is rejected
              before the plan runs.
            </P>
            <H3>Detected, not scanned yet</H3>
            <P>
              Koa, Hapi, AdonisJS, Sails, LoopBack, Starlette, Tornado, aiohttp, Sanic, Bottle, Pyramid and plain PHP
              are recognised in a repo and reported as unsupported — proofpatch stops early instead of guessing. A
              mixed-language repo runs one app — JavaScript if it has any findings, else Python, PHP, then Go — and leaves
              the other languages&apos; findings “found, not yet proven”. Pasted code is treated as JavaScript.
            </P>
          </Section>

          <Section id="cli" title="Command line">
            <P>
              Run the whole pipeline from the backend folder. <C>--exploit</C> stops after the proof; <C>--patch</C>{" "}
              also fixes it and fires the same exploit again.
            </P>
            <CodeBlock
              code={`cd backend
uv run python -m proofpatch audit ../targets/vuln-express --patch
uv run python -m proofpatch audit ../targets/vuln-fastify --patch
uv run python -m proofpatch audit ../targets/vuln-go-gin --patch
uv run python -m proofpatch audit ../workdir/nodegoat --all --patch --events \\
  --label https://github.com/OWASP/NodeGoat`}
            />
            <Table
              head={["Flag", "Does"]}
              rows={[
                [<C key="f">--exploit</C>, "Stop after the proof; do not patch"],
                [<C key="f">--patch</C>, "Also write the fix and re-fire the same exploit in a fresh sandbox"],
                [<C key="f">--all</C>, "Try every exploitable finding, not just the top ones (used for the NodeGoat count)"],
                [<C key="f">--top N</C>, "How many findings to try in the sandbox (default 3)"],
                [<C key="f">--events</C>, "Write events.jsonl so the run can be replayed on the page"],
                [<C key="f">--mode reason</C>, "Reason only: map, triage and a proposed proof, never executed"],
                [<C key="f">-</C>, "Read pasted code from stdin (always reason mode)"],
              ]}
            />
            <P>
              Every run writes <C>runs/&lt;time&gt;/result.json</C>, <C>routing.jsonl</C> (the model per call) and{" "}
              <C>report.md</C>. <C>--exploit</C> copies the repo into the run folder, builds it into a throwaway image,
              starts it on a fresh internal network (plus Mongo when the app uses it), and removes everything afterwards.
            </P>
            <H3>Demo targets</H3>
            <P>
              <C>targets/</C> holds deliberately vulnerable apps used for the gallery and the public demo. Never deploy
              them.
            </P>
            <Table
              head={["Target", "Framework", "Flaw proven and fixed"]}
              rows={[
                ["vuln-express, vuln-nest, vuln-fastify, vuln-hono", "Express, NestJS, Fastify, Hono", "SQL injection on POST /login"],
                ["vuln-next, vuln-remix, vuln-sveltekit, vuln-nuxt", "Next.js, Remix, SvelteKit, Nuxt", "Shell injection on GET /api/ping"],
                ["vuln-go-nethttp, vuln-go-gin", "Go net/http, Gin", "SQL injection on POST /login"],
                ["vuln-fastapi, vuln-flask", "FastAPI, Flask", "SQL injection on POST /login"],
                ["vuln-django", "Django", "SQL injection on GET /api/users/search/"],
                ["vuln-laravel", "Laravel", "Shell injection on POST /api/ping"],
              ]}
            />
          </Section>

          <Section id="api" title="Worker API">
            <P>
              The web page talks to the FastAPI worker over HTTP. Start it on localhost and send a repo URL or pasted
              code:
            </P>
            <CodeBlock
              label="curl"
              code={`curl -X POST http://127.0.0.1:8000/runs \\
  -H 'content-type: application/json' \\
  -d '{"source":"https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express","mode":"full"}'`}
            />
            <Table
              head={["Endpoint", "Does"]}
              rows={[
                [<C key="e">POST /runs</C>, <><C>{`{"source": "<public GitHub URL or local folder>"}`}</C> or <C>{`{"code": "<pasted code>"}`}</C>, optional <C>{`"mode": "full" | "reason"`}</C>. Returns <C>run_id</C>.</>],
                [<C key="e">GET /runs/&#123;id&#125;/events</C>, "Server-sent events: run, step (ingest, map, triage, exploit, verify, patch, report; start, done, skipped or error), finding (one per path as it is scored), model (one per Nexus call, with the model that served it), attempt, then done or error. Replays from the start or from Last-Event-ID; finished runs replay from events.jsonl."],
                [<C key="e">GET /runs/&#123;id&#125;</C>, "The run's result and report."],
                [<C key="e">GET /runs/&#123;id&#125;/receipt</C>, "The signed receipt (zip) of a run proven by a marker; 409 for any other run, 503 when the worker has no signing key."],
                [<C key="e">GET /receipts/key</C>, "The public key receipts are signed with (PEM)."],
                [<C key="e">GET /runs</C>, "Saved runs, newest first (the gallery)."],
                [<C key="e">GET /health</C>, "Whether Docker is available, public mode, whether a run is active (its id only on your own worker), limits and whether PR Guard is configured."],
                [<C key="e">GET /guard/status?repo=owner/name</C>, "Whether the proofpatch-guard App is installed on a repo and how many exploits are guarded there."],
                [<C key="e">POST /runs/&#123;id&#125;/pull-request</C>, <><C>{`{"title": "<PR title>", "base": "<optional base branch>"}`}</C> with a signed-in collaborator&apos;s session token. Opens the run&apos;s marker-proven, fixed patch as a pull request through the GitHub App; 503 when this worker is not configured for it.</>],
                [<C key="e">POST /github/webhook</C>, "GitHub App webhooks for PR Guard (pull_request, check_run re-run, installation events). Signature checked first; 503 unless PR Guard is configured."],
              ]}
            />
            <H3>Public mode</H3>
            <P>
              <C>PUBLIC_MODE=1</C> is for the public try-it link. Only public <C>https://github.com/</C> URLs or pasted
              code are accepted, and each visitor gets <C>RUNS_PER_HOUR</C> runs (default 5).
            </P>
            <P>
              Full sandbox runs on the worker are limited to the prepared targets — the demo apps in <C>targets/</C>{" "}
              and OWASP NodeGoat — whose images are built once at a pinned commit. With <C>REMOTE_SANDBOX=1</C>, any
              other public repo is proven in a throwaway Railway sandbox created for the run and destroyed when it ends;
              without it, other repos are reason-only, like all pasted code. Sandbox runs are also capped per visitor (
              <C>FULL_RUNS_PER_HOUR</C>, default 2) and across all visitors (<C>FULL_RUNS_PER_DAY</C>, default 30). Every
              run stops after <C>RUN_TIMEOUT_S</C> (default 1200).
            </P>
          </Section>

          <Section id="receipts" title="Proof receipts">
            <P>
              A run proven by a marker has a signed receipt you can keep, attach to a pull request or hand to an auditor.
              Download it from the run page when the worker has a signing key. A proof that rests on a model&apos;s
              judgement never gets one.
            </P>
            <Table
              head={["File", "Holds"]}
              rows={[
                [<C key="r">receipt.json</C>, "The flaw, the verdict, the scanned commit, what was not tested, the model calls and the SHA-256 of the files below"],
                [<C key="r">exploit.har</C>, "The exploit's requests and responses before and after the patch, plus the normal-use check"],
                [<C key="r">patch.diff</C>, "The fix, when the same exploit failed against it"],
                [<C key="r">receipt.sig</C>, "An Ed25519 signature over receipt.json"],
              ]}
            />
            <H3>Check one</H3>
            <P>
              Get the public key once, then check any receipt offline. The check fails if a file was changed, added or
              removed, or if another key signed it.
            </P>
            <CodeBlock
              code={`curl -o proofpatch.pem <worker URL>/receipts/key
cd backend
uv run python -m proofpatch verify <receipt.zip> --key <path to proofpatch.pem>`}
            />
            <H3>What it does not prove</H3>
            <P>
              The signature shows that proofpatch issued the record and nobody changed it. It does not run the exploit
              again. Runs saved before commits were recorded, and folders with uncommitted changes, say the commit is
              not recorded. Response bodies over 2,000 characters are shortened and marked as such.
            </P>
          </Section>

          <Section id="guard" title="PR Guard">
            <P>
              Once proofpatch has proven an exploit on a repository, PR Guard re-fires it on every pull request, so the
              flaw cannot quietly come back. It never merges, approves or closes anything.
            </P>
            <H3>Set up</H3>
            <ol className="mt-4 list-decimal space-y-2 pl-5 text-[16px] leading-[1.75] text-quiet">
              <li>
                Install the{" "}
                <a
                  href="https://github.com/apps/proofpatch-guard"
                  target="_blank"
                  rel="noreferrer"
                  className="text-signal underline-offset-4 hover:underline"
                >
                  proofpatch-guard
                </a>{" "}
                GitHub App on the repository. Any account can install it; it asks for checks write, pull requests
                write, contents read and metadata read.
              </li>
              <li>
                Run the repository through the worker and let a marker proof finish. Every exploit proven there is
                guarded automatically (runs started from the command line do not enroll exploits).
              </li>
              <li>
                Mark the <C>proofpatch / re-fire</C> check as required in the repository&apos;s branch protection
                rules to block merges when a guarded exploit comes back.
              </li>
            </ol>
            <H3>What a check does</H3>
            <P>
              On every PR push, and whenever the base branch moves, the check fires each guarded exploit at the PR&apos;s
              base branch and at the tree a merge of the PR into that base would produce — not the head tree alone — in
              a throwaway Railway sandbox. It compares the two and fails only on regressions. A check makes no model
              calls; it replays the saved requests.
            </P>
            <Table
              head={["Base branch", "After merge", "Verdict", "Check"]}
              rows={[
                ["Blocked", "Exploit works", "Came back", "Failure — with a PR comment showing both responses"],
                ["Exploit works", "Blocked", "Fixed by this PR", "Success"],
                ["Exploit works", "Exploit works", "Still open on the base", "Neutral — not this PR's fault"],
                ["Blocked", "Blocked", "Still failing (good)", "Success"],
                ["Could not be built or probed, or a merge conflict", "", "Inconclusive", "Neutral, with the reason"],
              ]}
            />
            <P>
              The check&apos;s conclusion is the worst exploit verdict: any “came back” fails; otherwise any inconclusive
              or still-open verdict is neutral; otherwise it passes. A route that no longer exists on the merged tree
              counts as blocked. Re-running the check from GitHub runs it again; a push to the base branch re-checks the
              open PRs targeting it. A repo with the App installed but no guarded exploits gets a neutral “No guarded
              exploits yet” check and no sandbox. Closing a PR drops its queued checks.
            </P>
            <Note>
              Checks are capped at <C>GUARD_CHECKS_PER_HOUR</C> (default 6) per installation and{" "}
              <C>GUARD_CHECKS_PER_DAY</C> (default 40) in total. State — installs, guarded exploits and check results —
              lives in Postgres on Railway (<C>guard-db</C>, declared in <C>.railway/railway.ts</C>). Secrets stay on
              the worker; contributor code never runs where they live.
            </Note>
          </Section>

          <Section id="pull-requests" title="Open a pull request">
            <P>
              A run proven by a marker and fixed can be shipped straight from the run page: a signed-in GitHub
              collaborator with <C>write</C>, <C>maintain</C> or <C>admin</C> permission on the scanned repository
              opens the patch as a pull request. The worker verifies the session against Clerk and resolves the
              connected GitHub account itself — it never takes a username from the browser. proofpatch does not merge
              the pull request.
            </P>
            <H3>Set up</H3>
            <ol className="mt-4 list-decimal space-y-2 pl-5 text-[16px] leading-[1.75] text-quiet">
              <li>
                In the proofpatch-guard App settings, change <C>Contents</C> from read to{" "}
                <C>read and write</C> (<C>Pull requests</C> stays read and write), then approve the updated permission
                on each installation.
              </li>
              <li>
                Configure the worker&apos;s Clerk settings (<C>CLERK_ISSUER</C>, <C>CLERK_SECRET_KEY</C>) — see{" "}
                <C>docs/DEPLOY.md</C> for the steps.
              </li>
            </ol>
            <H3>What it does</H3>
            <P>
              The run page offers a title and an optional base branch. proofpatch creates a branch that changes only
              the patch&apos;s source files — the diff is applied exactly, and a patch whose context no longer matches
              the repository is refused rather than applied loosely — then opens the pull request. Asking again
              returns the existing pull request. After a failed attempt, the branch is reused only when its content
              matches the new attempt and its only parent is the current head of the requested base branch; anything
              else is refused with the reason, and you can delete the branch or use a new run. Nothing is
              force-pushed. On a worker without the setup above, the patch stays available as a diff.
            </P>
          </Section>

          <Section id="agent" title="Agent mode">
            <P>
              A coding agent can prove a repo before it opens a pull request. The CLI and MCP server are a thin client
              of the public worker — no Docker, no model keys, no checkout of this repo — and run under the same public
              limits as the web page. <C>npx proofpatch</C> fetches the binary for your platform from npm (macOS arm64
              and x64, Linux x64 and arm64, Windows x64).
            </P>
            <CodeBlock
              label="shell"
              code={`npx proofpatch prove https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express
npx proofpatch prove --code "exec(req.query.cmd)"        # a snippet: reasoning only, never executed
npx proofpatch receipt <run_id> -o receipt.zip
npx proofpatch verify receipt.zip --key proofpatch.pem   # offline: checks the signature and every file hash`}
            />
            <Table
              head={["Flag", "Does"]}
              rows={[
                [<C key="f">--mode full | reason</C>, "full runs the exploit in the sandbox; reason only maps, triages and proposes a proof (default full; a public worker switches to reason when it has no eligible sandbox for the repo; a local worker without Docker refuses a full run instead; and a sandbox build that fails reports an error — in both of those cases, retry with --mode reason)"],
                [<C key="f">--json</C>, "Print only the verdict as JSON"],
                [<C key="f">--timeout N</C>, "Seconds to wait for the run (default 1200)"],
                [<C key="f">--worker URL</C>, "Another worker (default: PROOFPATCH_WORKER, then the public worker)"],
                [<C key="f">--key PEM</C>, "For verify: a local public key instead of the one the worker publishes"],
              ]}
            />
            <P>
              Exit codes: <C>0</C> proven and fixed, <C>1</C> any other finished outcome (not proven, not fixed,
              unsupported, reasoning only or error), <C>2</C> usage, worker or network error. Every verdict carries
              the <C>run_id</C> and a <C>replay_url</C> for the run page.
            </P>
            <H3>MCP server</H3>
            <P>
              <C>npx proofpatch mcp</C> speaks MCP over stdio and exposes four tools: <C>prove</C> (submit a repo or
              snippet and wait up to <C>wait_s</C> seconds for the verdict; a run still going returns a <C>run_id</C>{" "}
              for <C>get_run</C>), <C>get_run</C>, <C>verify_receipt</C> and <C>health</C>. Register it with Claude
              Code:
            </P>
            <CodeBlock label="shell" code={`claude mcp add proofpatch -- npx -y proofpatch mcp`} />
            <P>or with any client that reads an mcpServers block:</P>
            <CodeBlock
              label="json"
              code={`{
  "mcpServers": {
    "proofpatch": {
      "command": "npx",
      "args": ["-y", "proofpatch", "mcp"]
    }
  }
}`}
            />
            <P>Then ask your agent, for example:</P>
            <CodeBlock
              label="prompt"
              code={`Push your branch, then use proofpatch to prove https://github.com/<owner>/<repo>/tree/<branch> before you open a pull request.`}
            />
            <P>
              On the public worker, <C>prove</C> takes a public GitHub URL or a pasted snippet. It cannot see private
              repos or local changes you have not pushed. A URL without <C>/tree/&lt;branch&gt;</C> proves the default
              branch, and branch names containing <C>/</C> are not supported.
            </P>
            <P>
              Without <C>--key</C>, <C>verify</C> fetches the key the worker publishes, which needs the worker
              reachable. For a fully offline check, save the key once while online:{" "}
              <C>curl -o proofpatch.pem &lt;worker URL&gt;/receipts/key</C>.
            </P>
            <P>
              CLI and MCP runs are anonymous public-worker runs: prepared targets run in full on the worker, other
              public repos run in a throwaway sandbox when the worker has one enabled and are reasoned about only
              otherwise, pasted code is never executed, and the per-visitor and daily caps apply. The CLI stores no
              keys.
            </P>
          </Section>

          <Section id="sandbox" title="Sandbox rules">
            <P>
              Every target runs on an internal Docker network with no internet access and no ports published to the
              host: requests come from a probe container on the same network. The app gets a read-only root filesystem,
              a 64 MB <C>/tmp</C>, a 256 MB memory limit with swap off, all capabilities dropped, no-new-privileges, a
              PID limit, and a 60-second probe timeout. Probes run read-only and non-root.
            </P>
            <P>
              On the worker, builds follow a deny-by-default network policy: a manifest-only dependency stage fetches packages, then
              the app stage (source copy, build step) runs with <C>--network none</C>. Prepared targets are built once
              on the server at a pinned commit, and a public run starts from that image and only copies the source in,
              original or patched. Dockerfiles that cannot be split are tried offline first and refused unless{" "}
              <C>SANDBOX_BUILD_NETWORK=allow</C> is set explicitly.
            </P>
            <P>
              Throwaway Railway sandboxes (<C>REMOTE_SANDBOX=1</C>) are the exception: when{" "}
              <C>SANDBOX_BUILD_NETWORK</C> is unset they default to <C>allow</C>, so a build that fails offline is retried
              with network access. Set <C>SANDBOX_BUILD_NETWORK=deny</C> on the worker to forbid that too.
            </P>
            <P>
              Patches may only edit source files — never a Dockerfile, <C>package.json</C>, <C>go.mod</C> or any other
              manifest. An arbitrary public repo is built and run only in a throwaway Railway sandbox destroyed when
              the run ends; pasted code is never run anywhere.
            </P>
          </Section>

          <Section id="limits" title="Limits and coverage">
            <P>
              What proofpatch does not do is as important as what it does. These limits are enforced, not aspirational.
            </P>
            <Table
              head={["Limit", "Value", "Why it matters"]}
              rows={[
                ["Files per repo", "200 (MAX_FILES)", "Larger repos are truncated; the run header says so when the cap is reached"],
                ["Paths sent to triage", "15 (MAX_TRIAGE)", "The most dangerous candidates go to Nexus first"],
                ["One run at a time", "Per worker", "A second request is rejected with HTTP 409 (with the active run_id, except on the public worker); wait for that run to finish, then retry"],
                ["Public repos only", "Today", "On a configured worker, a signed-in collaborator can open the patch as a pull request; proofpatch never merges it"],
                ["Pasted code", "Never run", "Reason-only: map, triage and a proposed proof"],
                ["Dependency scan", "Advisory match, not exploited", "Coverage line always says how many packages were checked, unchecked or skipped"],
              ]}
            />
            <H3>Dependency scan</H3>
            <P>
              Lockfiles for npm, bun, pnpm, pip, uv/poetry, Pipfile, Composer and Go modules are matched against OSV
              advisories from a bundled snapshot plus a live lookup for packages the snapshot does not cover.{" "}
              <C>OSV_OFFLINE=1</C> turns the live lookup off. A package without advisory data is reported as “not
              checked”, never as clean.
            </P>
            <H3>Known gaps</H3>
            <P>
              A mixed-language repo runs only one language&apos;s app and leaves the others&apos; findings unproven. FastAPI
              and Flask apps need a module-level <C>app</C> instance; Django needs <C>manage.py</C>; Laravel needs{" "}
              <C>artisan</C>; Go needs <C>go.mod</C>. Express middleware order and auth context are not modelled, and
              NestJS RouterModule prefixes and global guards are not mapped yet. Template-output XSS is not mapped. The
              full, versioned list is under “Limits” in the{" "}
              <a href={`${REPO_URL}#limits`} target="_blank" rel="noreferrer" className="text-signal underline-offset-4 hover:underline">
                README
              </a>
              .
            </P>
          </Section>

          <Section id="troubleshooting" title="Troubleshooting">
            <Table
              head={["What you see", "What it means", "What to do"]}
              rows={[
                [
                  "Worker offline",
                  "The page cannot reach the worker.",
                  <>Start it with <C>uv run uvicorn proofpatch.server:app --port 8000</C>, or check <C>NEXT_PUBLIC_WORKER_URL</C>.</>,
                ],
                [
                  "Reasoning only, nothing run",
                  "Pasted code, or a public worker that cannot sandbox this repo.",
                  "Run one of the demo targets, or self-host with Docker or REMOTE_SANDBOX=1.",
                ],
                [
                  "Found, not yet proven",
                  "A lead exists, but nothing was executed — a snippet is not a runnable app, the build failed, or the app could not start.",
                  "Add a Dockerfile or manifest and run from the repo root; check the build log on the run page.",
                ],
                [
                  "Nothing proven in the sandbox",
                  "The top findings were tried and none produced a marker.",
                  "Look at the leads and the trace; try another repo or open an issue with the run id.",
                ],
                [
                  "The fix did not hold",
                  "Either the exploit still worked or normal use broke after patching.",
                  "The diff is still shown; run again or apply the fix by hand.",
                ],
                [
                  "A dependency says “not checked”",
                  "No advisory data covered that package.",
                  "It is not a clean bill of health; check the package against OSV directly.",
                ],
                [
                  "PR Guard check is neutral",
                  "Inconclusive: the base or branch could not be built or probed, or the merge conflicted.",
                  "Read the reason on the check, fix the build or conflict, then re-run the check from GitHub.",
                ],
                [
                  "No PR check appears",
                  "The App is not installed on the repo, or no marker exploit has been proven there through the worker.",
                  "Install proofpatch-guard, then run the repo again on the site.",
                ],
                [
                  "Sign-in does not work",
                  "Clerk keys are missing from the frontend.",
                  <>Set <C>NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY</C> and <C>CLERK_SECRET_KEY</C> in <C>frontend/.env.local</C>.</>,
                ],
              ]}
            />
          </Section>

          <Section id="removing" title="Removing proofpatch">
            <P>
              <span className="font-medium text-ink">PR Guard.</span> Uninstall the proofpatch-guard GitHub App from the
              repository&apos;s settings. Existing check runs and comments stay on your pull requests as ordinary
              GitHub history; nothing was ever written to your code. The worker marks the install as removed and
              starts no new checks (one already running may finish), but keeps its records of guarded exploits and past
              results.
            </P>
            <P>
              <span className="font-medium text-ink">Self-hosted copy.</span> Delete the clone and the images built for
              it (<C>docker images | grep proofpatch</C>), and revoke your Fireworks API key. Runs saved under{" "}
              <C>runs/</C> are local files.
            </P>
            <P>
              <span className="font-medium text-ink">Public site.</span> The public worker lists only the saved gallery
              runs, never visitors&apos; runs. Unlisted is not deleted: the code you submit and the run&apos;s report and
              results are saved on the worker, and there is no self-serve way to delete them.
            </P>
          </Section>

          <div className="mt-16 flex flex-wrap items-center justify-between gap-4 border-t border-hairline pt-8 text-[15px]">
            <Link href="/#faq" className="text-signal underline-offset-4 hover:underline">
              Common questions
            </Link>
            <a
              href={`${REPO_URL}#readme`}
              target="_blank"
              rel="noreferrer"
              className="text-quiet transition-colors hover:text-ink"
            >
              Full reference in the README <span aria-hidden>↗</span>
            </a>
          </div>
        </main>
      </div>
    </div>
  );
}
