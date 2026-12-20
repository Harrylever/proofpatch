"use client";

import { useEffect, useRef } from "react";

/**
 * Elastic strands for the path funnel. Each strand is a cubic from its row (x 0) to the
 * shared point on the right (x W); the ends never move, only the two control points are
 * pushed up or down by a per-strand offset driven by a spring.
 *
 *   hover  strands near the pointer lean gently towards it
 *   drag   press near a strand to grab it and pull; its neighbours follow a little
 *   let go every strand springs back and wobbles before it settles (the "squiggle")
 *
 * The loop only runs while something is moving. Reduced motion turns it off entirely,
 * and the strands stay the static curves the server rendered.
 */

export type Strand = { y: number }; // start height in viewBox units

const K = 0.14; // spring stiffness
const DAMP = 0.8; // velocity kept per frame: under 1, high enough to overshoot and wobble
const HOVER = 0.3; // share of the gap to the pointer that a hovered strand closes
const REACH = 1.4; // hover / neighbour falloff, in rows
const C2 = 0.8; // the second control point moves a bit less, so the end stays calm

export function strandPath(y: number, mid: number, w: number, o = 0) {
  return `M0 ${y} C ${w * 0.4} ${y + o}, ${w * 0.6} ${mid + o * C2}, ${w} ${mid}`;
}

/** y of a strand at parameter t, with offset o. */
function curveY(y: number, mid: number, o: number, t: number) {
  const u = 1 - t;
  return u * u * u * y + 3 * u * u * t * (y + o) + 3 * u * t * t * (mid + o * C2) + t * t * t * mid;
}

/** How far the curve moves at t per unit of offset. */
function gain(t: number) {
  const u = 1 - t;
  return 3 * u * u * t + 3 * u * t * t * C2;
}

export function useStrands({
  strands,
  mid,
  width,
  height,
  row,
}: {
  strands: Strand[];
  mid: number;
  width: number;
  height: number;
  row: number;
}) {
  const svg = useRef<SVGSVGElement>(null);
  const paths = useRef<(SVGPathElement | null)[]>([]);

  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (mq.matches) return;

    const n = strands.length;
    const off = new Float64Array(n);
    const vel = new Float64Array(n);
    let pointer: { x: number; y: number } | null = null;
    let grabbed = -1;
    let raf = 0;

    const toView = (e: PointerEvent) => {
      const r = el.getBoundingClientRect();
      return { x: ((e.clientX - r.left) / r.width) * width, y: ((e.clientY - r.top) / r.height) * height };
    };

    const target = (i: number) => {
      if (!pointer) return 0;
      const t = Math.min(0.95, Math.max(0.05, pointer.x / width));
      const g = gain(t);
      if (grabbed >= 0) {
        // the grabbed strand follows the pointer; neighbours by index follow less
        const want = (pointer.y - curveY(strands[i].y, mid, 0, t)) / g;
        const fall = Math.exp(-((i - grabbed) ** 2) / (2 * REACH * REACH));
        return clamp(want * fall, height * 0.7);
      }
      // hover: strands whose current curve passes near the pointer lean towards it
      const cy = curveY(strands[i].y, mid, off[i], t);
      const dist = (pointer.y - cy) / row;
      const fall = Math.exp(-(dist * dist) / (2 * REACH * REACH));
      return clamp(((pointer.y - curveY(strands[i].y, mid, 0, t)) / g) * HOVER * fall, row * 2);
    };

    const step = () => {
      let energy = 0;
      for (let i = 0; i < n; i++) {
        vel[i] = (vel[i] + (target(i) - off[i]) * K) * DAMP;
        off[i] += vel[i];
        energy += Math.abs(vel[i]) + (pointer ? 0 : Math.abs(off[i]) * 0.02);
        paths.current[i]?.setAttribute("d", strandPath(strands[i].y, mid, width, off[i]));
      }
      if (energy > 0.02 || pointer) raf = requestAnimationFrame(step);
      else {
        raf = 0;
        for (let i = 0; i < n; i++) {
          off[i] = 0;
          vel[i] = 0;
          paths.current[i]?.setAttribute("d", strandPath(strands[i].y, mid, width));
        }
      }
    };
    const kick = () => {
      if (!raf) raf = requestAnimationFrame(step);
    };

    const onMove = (e: PointerEvent) => {
      pointer = toView(e);
      kick();
    };
    const onLeave = () => {
      if (grabbed >= 0) return; // captured: the drag continues outside the box
      pointer = null;
      kick();
    };
    const onDown = (e: PointerEvent) => {
      const p = toView(e);
      const t = Math.min(0.95, Math.max(0.05, p.x / width));
      let best = -1;
      let bestD = row * 1.5;
      for (let i = 0; i < n; i++) {
        const d = Math.abs(p.y - curveY(strands[i].y, mid, off[i], t));
        if (d < bestD) {
          bestD = d;
          best = i;
        }
      }
      if (best < 0) return;
      grabbed = best;
      pointer = p;
      try {
        el.setPointerCapture(e.pointerId); // keeps the drag going outside the box
      } catch {
        // pointer already gone (or synthetic): the drag still works while inside the box
      }
      el.style.cursor = "grabbing";
      e.preventDefault();
      kick();
    };
    const onUp = (e: PointerEvent) => {
      if (grabbed < 0) return;
      grabbed = -1;
      el.style.cursor = "";
      if (el.hasPointerCapture(e.pointerId)) el.releasePointerCapture(e.pointerId);
      // let go: drop the pointer so everything springs home and wobbles
      pointer = null;
      kick();
    };

    // reduced motion switched on mid-play: stop the loop, drop any drag, restore the static curves
    const onMotionPref = () => {
      if (!mq.matches) return;
      cancelAnimationFrame(raf);
      raf = 0;
      pointer = null;
      grabbed = -1;
      el.style.cursor = "";
      for (let i = 0; i < n; i++) {
        off[i] = 0;
        vel[i] = 0;
        paths.current[i]?.setAttribute("d", strandPath(strands[i].y, mid, width));
      }
    };
    mq.addEventListener("change", onMotionPref);

    el.addEventListener("pointermove", onMove);
    el.addEventListener("pointerleave", onLeave);
    el.addEventListener("pointerdown", onDown);
    el.addEventListener("pointerup", onUp);
    el.addEventListener("pointercancel", onUp);
    return () => {
      cancelAnimationFrame(raf);
      mq.removeEventListener("change", onMotionPref);
      el.removeEventListener("pointermove", onMove);
      el.removeEventListener("pointerleave", onLeave);
      el.removeEventListener("pointerdown", onDown);
      el.removeEventListener("pointerup", onUp);
      el.removeEventListener("pointercancel", onUp);
    };
  }, [strands, mid, width, height, row]);

  return { svg, paths };
}

function clamp(v: number, max: number) {
  return Math.max(-max, Math.min(max, v));
}
