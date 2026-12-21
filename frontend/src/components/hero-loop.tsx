"use client";

import { useEffect, useRef, useState } from "react";
import { Badge } from "@/components/ui/badge";
import type { StepName } from "@/lib/api";
import { CALL_LABEL, STEP_LABEL } from "@/lib/format";
import { STEPS } from "@/lib/useRun";
import { cn } from "@/lib/utils";

/*
  An animated recreation of a real run page, replayed from gallery/20261215-153057-4432
  (vuln-express demo, SQL injection on POST /login). Every value shown is from that run's
  events.jsonl and routing.jsonl: the models Nexus Auto picked, their latencies, the
  exploit request, the 200 that leaked admin, the diff, the 401 after the patch, and the
  summed cost. Only the pacing is compressed.

  Time is in tenths of a second. It plays while on screen, holds the finished page,
  then starts again. Reduced motion shows the finished page and never moves.
*/

const RUN_URL = "proofpatch · Harrylever/proofpatch/targets/vuln-express";

/** [start, done] per step, in tenths of a second. */
const STEP_AT: Record<StepName, [number, number]> = {
  ingest: [0, 6],
  map: [6, 14],
  triage: [14, 24],
  exploit: [24, 36],
  verify: [36, 46],
  patch: [46, 64],
  report: [64, 72],
};

/** The four Nexus calls from routing.jsonl, shown when each was made. */
const CALLS: { step: string; model: string; latency: string; at: number }[] = [
  { step: "triage", model: "glm-5p3-flash", latency: "1.76s", at: 16 },
  { step: "exploit", model: "glm-5p3", latency: "3.76s", at: 28 },
  { step: "patch", model: "glm-5p3", latency: "2.89s", at: 50 },
  { step: "report", model: "deepseek-v4p1-flash-1017-ultrafast", latency: "2.22s", at: 66 },
];

const END = 72; // last step done
const LOOP = 120; // hold the finished page, then replay

type Scene = "start" | "map" | "triage" | "exploit" | "leak" | "patch" | "refire" | "done";

function sceneAt(t: number): Scene {
  if (t >= END) return "done";
  if (t >= 57) return "refire";
  if (t >= 46) return "patch";
  if (t >= 40) return "leak";
  if (t >= 24) return "exploit";
  if (t >= 14) return "triage";
  if (t >= 6) return "map";
  return "start";
}

function stepStatus(name: StepName, t: number): "waiting" | "running" | "done" {
  const [start, done] = STEP_AT[name];
  if (t >= done) return "done";
  if (t >= start) return "running";
  return "waiting";
}

function usePlayhead() {
  const ref = useRef<HTMLDivElement>(null);
  // the server and no-JS render the finished page
  const [t, setT] = useState(END);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (mq.matches || typeof IntersectionObserver === "undefined") return;

    let timer: ReturnType<typeof setInterval> | null = null;
    let started = false;
    const play = () => {
      if (timer) return;
      if (!started) {
        started = true;
        setT(0);
      }
      timer = setInterval(() => setT((x) => (x + 1) % LOOP), 100);
    };
    const pause = () => {
      if (timer) clearInterval(timer);
      timer = null;
    };
    const io = new IntersectionObserver(([e]) => (e.isIntersecting ? play() : pause()), { threshold: 0.35 });
    io.observe(el);
    const settle = () => {
      if (!mq.matches) return;
      pause();
      io.disconnect();
      setT(END);
    };
    mq.addEventListener("change", settle);
    return () => {
      pause();
      io.disconnect();
      mq.removeEventListener("change", settle);
    };
  }, []);

  return { ref, t };
}

export function HeroLoop() {
  const { ref, t } = usePlayhead();
  const scene = sceneAt(t);
  const calls = CALLS.filter((c) => t >= c.at);
  const finished = t >= END;

  return (
    <div ref={ref} className="bg-muted/60 p-2 shadow-card select-none sm:p-6 lg:p-10">
      <p className="sr-only">
        A replay of a real proofpatch run on the Express demo app: it maps POST /login, Fireworks Nexus Auto
        (which picks the fastest model for each step) ranks the SQL injection, writes an exploit that leaks the admin user with HTTP 200, patches the query, and the same
        request then gets HTTP 401. Four model calls, US$0.0075 in model spend.
      </p>

      <div aria-hidden className="overflow-hidden bg-background text-left shadow-popover">
        {/* window bar */}
        <div className="flex h-11 items-center gap-3 border-b border-border px-4">
          <span className="flex gap-1.5">
            <span className="size-2.5 rounded-full bg-border" />
            <span className="size-2.5 rounded-full bg-border" />
            <span className="size-2.5 rounded-full bg-border" />
          </span>
          <span className="min-w-0 truncate font-mono text-[11px] text-muted-foreground">{RUN_URL}</span>
          <span className="ml-auto shrink-0">
            {finished ? (
              <Badge variant="yes" className="motion-safe:animate-in motion-safe:zoom-in-95">
                Proven and fixed
              </Badge>
            ) : (
              <span className="flex items-center gap-1.5 font-mono text-[11px] text-route">
                <span className="inline-block size-1.5 bg-route motion-safe:animate-[pulse-dot_1.2s_ease-in-out_infinite]" />
                running
              </span>
            )}
          </span>
        </div>

        <div className="grid lg:grid-cols-[minmax(0,1fr)_300px]">
          <div className="flex min-w-0 flex-col gap-6 p-5 sm:p-7">
            {/* step rail */}
            <ol className="grid list-none grid-cols-4 gap-x-1.5 gap-y-4 p-0 sm:grid-cols-7">
              {STEPS.map((name, i) => {
                const s = stepStatus(name, t);
                return (
                  <li key={name} className="flex min-w-0 flex-col gap-2 pr-1">
                    <div
                      className={cn(
                        "relative h-1 overflow-hidden bg-muted",
                        s === "running" && "bg-primary/15",
                        s === "done" && "bg-foreground",
                      )}
                    >
                      {s === "running" && (
                        <span className="absolute inset-y-0 left-0 w-2/5 bg-primary motion-safe:animate-[step-sweep_1.8s_linear_infinite]" />
                      )}
                    </div>
                    <span className="font-mono text-[10px] text-muted-foreground">{String(i + 1).padStart(2, "0")}</span>
                    <span
                      className={cn(
                        "hidden text-xs leading-snug sm:block",
                        s === "running" ? "font-semibold" : "font-normal",
                        s === "waiting" ? "text-muted-foreground" : "text-foreground",
                      )}
                    >
                      {STEP_LABEL[name]}
                    </span>
                  </li>
                );
              })}
            </ol>

            {/* what the current step produced */}
            <div key={scene} className="min-h-[148px] font-mono text-[13px] leading-[1.8] motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-bottom-1">
              <SceneView scene={scene} />
            </div>
          </div>

          {/* model calls, and the router that picks a model for each one */}
          <div className="flex flex-col border-t border-border bg-card lg:border-t-0 lg:border-l">
            <div className="border-b border-border px-5 py-3">
              <div className="text-[11px] font-semibold uppercase tracking-[0.1em]">Model calls</div>
              <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                routed by Fireworks Nexus Auto, which picks the fastest model for each call
              </div>
            </div>
            <ol className="m-0 min-h-[236px] flex-1 list-none p-0">
              {calls.map((c) => (
                <li
                  key={c.step}
                  className="flex items-baseline justify-between gap-3 border-b border-border px-5 py-2.5 motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-right-2"
                >
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="text-[13px]">{CALL_LABEL[c.step]}</span>
                    <span className="truncate font-mono text-[11px] text-route">{c.model}</span>
                  </span>
                  <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">{c.latency}</span>
                </li>
              ))}
            </ol>
            <div className="flex items-baseline justify-between border-t border-border px-5 py-3 font-mono text-[11px] text-muted-foreground">
              <span>{calls.length} calls</span>
              <span className={cn("text-sm font-bold tabular-nums", finished ? "text-fixed" : "text-muted-foreground")}>
                {finished ? "$0.0075" : "—"}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

const REQUEST = 'POST /login  {"username":"\' OR 1=1 --","password":"x"}';

function SceneView({ scene }: { scene: Scene }) {
  switch (scene) {
    case "start":
      return <p className="text-muted-foreground">Cloning vuln-express… 1 file</p>;
    case "map":
      return (
        <p>
          <span className="text-muted-foreground">route </span>POST /login{" "}
          <span className="text-muted-foreground">→ </span>db.prepare(sql)
          <span className="block text-muted-foreground">server.js:22 · request input reaches the query</span>
        </p>
      );
    case "triage":
      return (
        <p>
          <span className="font-sans text-[11px] font-semibold uppercase tracking-[0.1em] text-exploit">Ranked first</span>
          <span className="block">SQL injection on POST /login</span>
          <span className="block text-muted-foreground">CWE-89 · 1 of 1 candidate path</span>
        </p>
      );
    case "exploit":
      return (
        <p>
          <span className="font-sans text-[11px] font-semibold uppercase tracking-[0.1em] text-muted-foreground">
            Firing at the sandbox
          </span>
          <span className="block break-all">{REQUEST}</span>
        </p>
      );
    case "leak":
      return (
        <div>
          <span className="block break-all text-muted-foreground">{REQUEST}</span>
          <span className="block font-bold text-exploit">← HTTP 200 · attack works</span>
          <span className="block break-all">
            {'{"users":[…,{"username":"'}
            <mark className="bg-exploit-soft font-bold text-exploit">admin</mark>
            {'","role":"admin"}]}'}
          </span>
        </div>
      );
    case "patch":
      return (
        <div className="overflow-x-auto">
          <span className="block whitespace-pre bg-exploit-soft px-2">{"− WHERE username = '${username}' AND password = '${password}'"}</span>
          <span className="block whitespace-pre bg-fixed-soft px-2">{"+ WHERE username = ? AND password = ?"}</span>
          <span className="block whitespace-pre bg-exploit-soft px-2">{"− db.prepare(sql).all()"}</span>
          <span className="block whitespace-pre bg-fixed-soft px-2">{"+ db.prepare(sql).all(username, password)"}</span>
        </div>
      );
    case "refire":
    case "done":
      return (
        <div>
          <span className="block break-all text-muted-foreground">{REQUEST}</span>
          <span className="block font-bold text-fixed">← HTTP 401 · same attack fails</span>
          <span className="block">{'{"error":"invalid credentials"}'}</span>
          {scene === "done" && (
            <span className="mt-1 block font-sans text-[13px] text-muted-foreground">
              Same request, byte for byte. admin is gone.
            </span>
          )}
        </div>
      );
  }
}
