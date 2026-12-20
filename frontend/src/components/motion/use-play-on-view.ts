"use client";

import { useEffect, useRef } from "react";

/**
 * Arms a choreographed block after mount (data-armed: its elements take their start
 * state) and plays it once when it scrolls into view (data-play). The timeline itself
 * is CSS: the .pv-* classes in globals.css, timed per element with --d / --d2.
 *
 * threshold is the share of the block that must be visible, capped to a ratio a block
 * taller than the observation root can actually reach, so tall sections on short
 * viewports still play. insetBottom (0–1) moves the trigger line up: the block must
 * rise above that share of the viewport's height (0.35 = past the lower third). It is
 * computed in pixels from the viewport height and re-observed on resize until the
 * block plays, never as a percentage rootMargin, which browsers resolve against the
 * root's width and which would swallow the whole root on a wide, short window.
 * waitFor holds the start until another motion has finished, so two never compete.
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
    let io: IntersectionObserver | null = null;
    let played = false;
    el.setAttribute("data-armed", "true");

    const observe = () => {
      io?.disconnect();
      const rootHeight = window.innerHeight * (1 - insetBottom);
      // the most a block can ever be seen is the whole root over its own height
      const reachable = (rootHeight / Math.max(1, el.offsetHeight)) * 0.8;
      const t = Math.min(threshold, reachable);
      io = new IntersectionObserver(
        (entries) => {
          // isIntersecting alone can arrive below the threshold (e.g. when the
          // observer starts with the block already partly on screen)
          // (the small epsilon absorbs float rounding at the crossing)
          if (!entries.some((e) => e.isIntersecting && e.intersectionRatio + 1e-3 >= t)) return;
          played = true;
          io?.disconnect();
          Promise.resolve(waitFor?.()).then(() => {
            if (!cancelled && el.hasAttribute("data-armed")) el.setAttribute("data-play", "true");
          });
        },
        { threshold: t, rootMargin: `0px 0px -${Math.round(insetBottom * window.innerHeight)}px 0px` },
      );
      io.observe(el);
    };
    observe();

    // the pixel inset depends on the viewport height: re-observe when it changes,
    // unless the block has already started playing (a played block never replays)
    const onResize = () => {
      if (!played) observe();
    };
    window.addEventListener("resize", onResize);

    // reduced motion switched on mid-play: drop straight to the finished state
    const settle = () => {
      if (!mq.matches) return;
      played = true;
      io?.disconnect();
      el.removeAttribute("data-armed");
      el.removeAttribute("data-play");
    };
    mq.addEventListener("change", settle);
    return () => {
      cancelled = true;
      io?.disconnect();
      window.removeEventListener("resize", onResize);
      mq.removeEventListener("change", settle);
    };
  }, [threshold, insetBottom, waitFor]);

  return ref;
}
