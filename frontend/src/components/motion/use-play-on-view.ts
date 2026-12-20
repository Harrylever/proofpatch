"use client";

import { useEffect, useRef } from "react";

/**
 * Arms a choreographed block after mount (data-armed: its elements take their start
 * state) and plays it once when it scrolls into view (data-play). The timeline itself
 * is CSS: the .pv-* classes in globals.css, timed per element with --d / --d2.
 *
 * threshold is the share of the block that must be visible. insetBottom (0–1) moves
 * the trigger line up: the block must rise above that share of the viewport's height
 * (0.35 = past the lower third). It is computed in pixels from the viewport height,
 * never as a percentage rootMargin, which browsers resolve against the root's width
 * and which would swallow the whole root on a wide, short window. waitFor holds the
 * start until another motion has finished, so two never compete.
 *
 * Server HTML, no JS and reduced motion never arm, so they show the finished state.
 */
export function usePlayOnView<T extends HTMLElement>({
  threshold = 0.3,
  insetBottom = 0,
  waitFor,
}: { threshold?: number; insetBottom?: number; waitFor?: () => Promise<void> } = {}) {
  const ref = useRef<T>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (mq.matches || typeof IntersectionObserver === "undefined") return;

    let cancelled = false;
    el.setAttribute("data-armed", "true");
    const io = new IntersectionObserver(
      (entries) => {
        // isIntersecting alone can arrive below the threshold (e.g. when the
        // observer starts with the block already partly on screen)
        // (the small epsilon absorbs float rounding at the crossing)
        if (!entries.some((e) => e.isIntersecting && e.intersectionRatio + 1e-3 >= threshold)) return;
        io.disconnect();
        Promise.resolve(waitFor?.()).then(() => {
          if (!cancelled && el.hasAttribute("data-armed")) el.setAttribute("data-play", "true");
        });
      },
      { threshold, rootMargin: `0px 0px -${Math.round(insetBottom * window.innerHeight)}px 0px` },
    );
    io.observe(el);

    // reduced motion switched on mid-play: drop straight to the finished state
    const settle = () => {
      if (!mq.matches) return;
      io.disconnect();
      el.removeAttribute("data-armed");
      el.removeAttribute("data-play");
    };
    mq.addEventListener("change", settle);
    return () => {
      cancelled = true;
      io.disconnect();
      mq.removeEventListener("change", settle);
    };
  }, [threshold, insetBottom, waitFor]);

  return ref;
}
