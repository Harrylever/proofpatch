"use client";

import { Fragment, useEffect, useRef } from "react";

/**
 * Types the text in once, word by word, with a blinking caret.
 * The full text is always in the DOM (server-rendered and readable by screen
 * readers); typing is armed only after mount and skipped under reduced motion.
 */
// Types once per page load: returning to the entry screen shows the finished headline.
let typedOnce = false;

export function Typewriter({ text, className }: { text: string; className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    if (typedOnce) return;
    typedOnce = true;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    ref.current?.setAttribute("data-typing", "true");
  }, []);

  const words = text.split(" ");
  return (
    <span ref={ref} className={className}>
      {words.map((word, i) => (
        <Fragment key={i}>
          <span className="tw-word" style={{ "--i": i } as React.CSSProperties}>
            {word}
          </span>
          {i < words.length - 1 ? " " : null}
        </Fragment>
      ))}
      <span className="tw-caret" aria-hidden="true" />
    </span>
  );
}
