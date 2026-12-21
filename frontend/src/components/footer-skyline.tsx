"use client";

import { useEffect, useMemo, useState } from "react";

/*
  Pixel skyline: a grid of blocks, buildings of different heights with window cells and a few
  antennae. Most windows are off (a faint block); at most three are lit at once. A lit window
  is either "active" (ink) or an attack being patched — it flashes red, then turns green.
  Nothing moves under prefers-reduced-motion: every window stays off.
*/

const CELL = 8;
const ROWS = 20;
const BUILDINGS: { c: number; w: number; h: number; antenna?: boolean }[] = [
  { c: 0, w: 8, h: 8 },
  { c: 9, w: 6, h: 13, antenna: true },
  { c: 16, w: 9, h: 10 },
  { c: 26, w: 5, h: 16, antenna: true },
  { c: 32, w: 10, h: 7 },
  { c: 43, w: 6, h: 14 },
  { c: 50, w: 8, h: 11 },
  { c: 59, w: 5, h: 17, antenna: true },
  { c: 65, w: 11, h: 9 },
  { c: 77, w: 7, h: 13 },
  { c: 85, w: 9, h: 8 },
  { c: 95, w: 6, h: 15, antenna: true },
  { c: 102, w: 10, h: 10 },
  { c: 113, w: 11, h: 12 },
];

type Kind = "body" | "window" | "beacon";
const CELLS: { x: number; y: number; kind: Kind }[] = [];
const WINDOWS: number[] = [];
for (const b of BUILDINGS) {
  for (let r = 0; r < b.h; r++) {
    for (let i = 0; i < b.w; i++) {
      const edge = i === 0 || i === b.w - 1 || r === 0 || r === b.h - 1;
      const window = !edge && i % 2 === 1 && r % 2 === 1;
      if (window) WINDOWS.push(CELLS.length);
      CELLS.push({ x: (b.c + i) * CELL, y: (ROWS - 1 - r) * CELL, kind: window ? "window" : "body" });
    }
  }
  if (b.antenna) CELLS.push({ x: (b.c + Math.floor(b.w / 2)) * CELL, y: (ROWS - 1 - b.h) * CELL, kind: "beacon" });
}

/** active = a plain lit window; red -> green = an exploit caught, then fixed. */
type Tone = "active" | "red" | "green";
type Light = { cell: number; tone: Tone };

const TONE_FILL: Record<Tone, string> = {
  active: "var(--ink)",
  red: "var(--fail-ink)",
  green: "var(--pass-ink)",
};
const OFF_FILL = "color-mix(in oklab, var(--quiet) 22%, transparent)";
const BEACON_FILL = "color-mix(in oklab, var(--quiet) 45%, transparent)";

function pick(count: number, exclude: Set<number>): number[] {
  const pool = WINDOWS.filter((w) => !exclude.has(w));
  const out: number[] = [];
  while (out.length < count && pool.length > 0) {
    const i = Math.floor(Math.random() * pool.length);
    out.push(pool.splice(i, 1)[0]);
  }
  return out;
}

export function FooterSkyline() {
  const [lights, setLights] = useState<Light[]>([]);
  const byCell = useMemo(() => new Map(lights.map((l) => [l.cell, l.tone])), [lights]);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (mq.matches) return;

    const step = () => {
      setLights((prev) => {
        // red becomes green; green and plain active windows go dark again
        const next: Light[] = prev.flatMap((l) => (l.tone === "red" ? [{ cell: l.cell, tone: "green" as Tone }] : []));
        // keep 2–3 lights on at a time, never more than 3
        const want = 2 + (Math.random() < 0.5 ? 1 : 0);
        const taken = new Set(next.map((l) => l.cell));
        for (const cell of pick(want - next.length, taken)) {
          // most new lights are an attack that gets patched; the rest simply switch on
          next.push({ cell, tone: Math.random() < 0.7 ? "red" : "active" });
        }
        return next.slice(0, 3);
      });
    };

    step();
    const id = window.setInterval(step, 1400);
    return () => window.clearInterval(id);
  }, []);

  return (
    <svg
      viewBox={`0 0 1000 ${ROWS * CELL}`}
      aria-hidden
      focusable="false"
      className="mt-6 block h-auto w-full select-none text-quiet opacity-70 [mask-image:linear-gradient(to_bottom,#000_0%,#000_30%,transparent_92%)]"
    >
      {CELLS.map((cell, i) => {
        if (cell.kind === "body") {
          return <rect key={i} x={cell.x} y={cell.y} width={CELL - 0.9} height={CELL - 0.9} fill="currentColor" />;
        }
        if (cell.kind === "beacon") {
          return <rect key={i} x={cell.x} y={cell.y} width={CELL - 0.9} height={CELL - 0.9} fill={BEACON_FILL} />;
        }
        const tone = byCell.get(i);
        return (
          <rect
            key={i}
            x={cell.x}
            y={cell.y}
            width={CELL - 0.9}
            height={CELL - 0.9}
            fill={tone ? TONE_FILL[tone] : OFF_FILL}
            className="transition-[fill] duration-300"
          />
        );
      })}
    </svg>
  );
}
