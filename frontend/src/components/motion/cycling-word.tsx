"use client";

import { useEffect, useSyncExternalStore } from "react";
import { cn } from "@/lib/utils";

const HOLD_MS = 1500;
/** Safety net only: if the final word's animationend never fires (e.g. the browser
 *  disables animations), the wait still resolves this long after that word commits. */
const FALLBACK_MS = 2500;
/** The hero's last word. The final one is the real headline. */
const WORDS = ["result.", "verdict.", "ending."];
const LAST = WORDS.length - 1;

/*
  The cycle runs once per page load, as a tiny external store: coming back to the
  home view later shows the final word. step is -1 until the first subscriber starts
  it (that is also the server snapshot), then 0, 1, … up to the last word.
*/
let step = -1;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

// settles when the final word's last letter has landed, not on a fixed clock
let done = false;
const waiters: (() => void)[] = [];
function settle() {
  if (done) return;
  done = true;
  waiters.splice(0).forEach((w) => w());
}

/**
 * Resolves once the hero cycle has settled on its last word (at once if it never
 * started or already ended), so another motion can wait its turn.
 */
export function whenCycleDone(): Promise<void> {
  if (done || step < 0) return Promise.resolve();
  return new Promise((resolve) => waiters.push(resolve));
}

/**
 * Like whenCycleDone, but only waits while the hero word is on screen: if it is out of
 * view now, or scrolls out while waiting, this resolves at once, since nobody is watching
 * the two motions compete.
 */
export function whenCycleDoneIfVisible(): Promise<void> {
  const word = document.querySelector("[data-cycling-word]");
  if (!word || typeof IntersectionObserver === "undefined") return whenCycleDone();
  return new Promise((resolve) => {
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      io.disconnect();
      resolve();
    };
    const io = new IntersectionObserver((entries) => {
      if (!entries.some((e) => e.isIntersecting)) finish();
    });
    io.observe(word);
    whenCycleDone().then(finish);
  });
}

/** The final word's last letter finished its entrance (see CyclingWord). */
export function settleCycle() {
  settle();
}

function start() {
  const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  const timers: ReturnType<typeof setTimeout>[] = [];
  const finish = () => {
    timers.forEach(clearTimeout);
    step = LAST;
    emit();
    settle();
  };
  if (mq.matches) return finish();
  step = 0;
  for (let i = 1; i <= LAST; i++) {
    timers.push(
      setTimeout(() => {
        step = i;
        emit();
      }, i * HOLD_MS),
    );
  }
  // reduced motion switched on mid-cycle: jump to the end
  mq.addEventListener("change", () => mq.matches && finish(), { once: true });
}

function subscribe(onChange: () => void) {
  listeners.add(onChange);
  if (step < 0) start();
  return () => listeners.delete(onChange);
}
const readStep = () => step;
const notStartedOnServer = () => -1;

/**
 * Swaps through words, letter by letter, and settles on the last one.
 * The last word is what the server renders and what screen readers get. Before the
 * cycle starts it is held hidden (.cw-pending), so it never flashes ahead of the first
 * word; with JavaScript off it is simply visible, and reduced motion shows it at once.
 */
export function CyclingWord({ className }: { className?: string }) {
  const s = useSyncExternalStore(subscribe, readStep, notStartedOnServer);
  const pending = s < 0;
  const index = pending ? LAST : Math.min(s, LAST);
  const isFinal = !pending && index === LAST;
  const lastChar = WORDS[LAST].length - 1;

  // fallback starts when the final word commits, so a stalled main thread can never
  // make it fire before that word's letters have had their time to land
  useEffect(() => {
    if (!isFinal) return;
    const t = setTimeout(settleCycle, FALLBACK_MS);
    return () => clearTimeout(t);
  }, [isFinal]);

  // Only while words are cycling is the visible word decoration with an sr-only stand-in for the
  // final word. While pending it is hidden with opacity (see .cw-pending), so it stays in the
  // accessibility tree and no stand-in is needed; once the cycle settles on the final word, the
  // visible word is exposed again. Either way the visible word is the only copy in the DOM, so
  // the headline's text reads "ending." once, not twice.
  const cycling = !pending && !isFinal;

  return (
    <>
      <span
        aria-hidden={cycling || undefined}
        data-cycling-word
        className={cn("inline-block whitespace-nowrap", pending && "cw-pending", className)}
      >
        {/* the key remounts the letters, so each new word replays its entrance */}
        <span key={index}>
          {[...WORDS[index]].map((ch, i) => (
            <span
              key={i}
              className="cw-letter"
              style={{ "--d": `${i * 45}ms` } as React.CSSProperties}
              // the cycle is over when the final word's last letter has landed;
              // the pending render has no handler, so its hidden letters never count
              onAnimationEnd={isFinal && i === lastChar ? settleCycle : undefined}
            >
              {ch}
            </span>
          ))}
        </span>
      </span>
      {cycling && <span className="sr-only">{WORDS[LAST]}</span>}
    </>
  );
}
