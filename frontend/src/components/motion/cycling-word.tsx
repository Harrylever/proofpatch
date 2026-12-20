"use client";

import { useSyncExternalStore } from "react";
import { cn } from "@/lib/utils";

const HOLD_MS = 2600;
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

// the final word's letters take ~0.8s to land; others wait until it has settled
const SETTLE_MS = 900;
let done = false;
const waiters: (() => void)[] = [];
function markDone(delay: number) {
  setTimeout(() => {
    done = true;
    waiters.splice(0).forEach((w) => w());
  }, delay);
}

/**
 * Resolves once the hero cycle has settled on its last word (at once if it never
 * started or already ended), so another motion can wait its turn.
 */
export function whenCycleDone(): Promise<void> {
  if (done || step < 0) return Promise.resolve();
  return new Promise((resolve) => waiters.push(resolve));
}

function start() {
  const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  const timers: ReturnType<typeof setTimeout>[] = [];
  const finish = () => {
    timers.forEach(clearTimeout);
    step = LAST;
    emit();
    markDone(0);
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
  markDone(LAST * HOLD_MS + SETTLE_MS);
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
 * word; reduced motion, no JS, or a bundle that never loads reveal it by CSS alone.
 */
export function CyclingWord({ className }: { className?: string }) {
  const s = useSyncExternalStore(subscribe, readStep, notStartedOnServer);
  const pending = s < 0;
  const index = pending ? LAST : Math.min(s, LAST);

  return (
    <>
      <span aria-hidden className={cn("inline-block whitespace-nowrap", pending && "cw-pending", className)}>
        {/* the key remounts the letters, so each new word replays its entrance */}
        <span key={index}>
          {[...WORDS[index]].map((ch, i) => (
            <span key={i} className="cw-letter" style={{ "--d": `${i * 45}ms` } as React.CSSProperties}>
              {ch}
            </span>
          ))}
        </span>
      </span>
      <span className="sr-only">{WORDS[LAST]}</span>
    </>
  );
}
