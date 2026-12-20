"use client";

import { useEffect, useRef } from "react";

/**
 * Arms a choreographed block after mount (data-armed: its elements take their start
 * state) and plays it once when it scrolls into view (data-play). The timeline itself
 * is CSS: the .pv-* classes in globals.css, timed per element with --d / --d2.
 *
 * rootMargin moves the trigger line (e.g. "0px 0px -35% 0px": the block must reach the
 * upper 65% of the screen). waitFor holds the start until another motion has finished,
 * so two never compete.
 *
 * Server HTML, no JS and reduced motion never arm, so they show the finished state.
 */
export function usePlayOnView<T extends HTMLElement>({
  threshold = 0.3,
  rootMargin,
  waitFor,
}: { threshold?: number; rootMargin?: string; waitFor?: () => Promise<void> } = {}) {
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
        if (!entries.some((e) => e.isIntersecting)) return;
        io.disconnect();
        Promise.resolve(waitFor?.()).then(() => {
          if (!cancelled && el.hasAttribute("data-armed")) el.setAttribute("data-play", "true");
        });
      },
      { threshold, rootMargin },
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
  }, [threshold, rootMargin, waitFor]);

  return ref;
}
