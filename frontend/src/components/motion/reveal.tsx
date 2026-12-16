"use client";

import { useEffect, useRef } from "react";

/**
 * Fades (or draws, for hairlines) its children in when they enter the viewport.
 * Content is visible in the server HTML: the hidden state is armed only after
 * mount, and skipped entirely under reduced motion or without IntersectionObserver.
 */
export function Reveal({
  children,
  className,
  delay = 0,
  variant = "fade",
  as = "div",
}: {
  children?: React.ReactNode;
  className?: string;
  delay?: number;
  variant?: "fade" | "draw";
  as?: "div" | "section" | "li" | "p";
}) {
  const ref = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (
      window.matchMedia("(prefers-reduced-motion: reduce)").matches ||
      typeof IntersectionObserver === "undefined"
    ) {
      el.setAttribute("data-shown", "true");
      return;
    }
    el.setAttribute("data-armed", "true");
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          el.setAttribute("data-shown", "true");
          io.disconnect();
        }
      },
      { rootMargin: "0px 0px -8% 0px" },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  const Tag = as as React.ElementType;
  return (
    <Tag
      ref={ref}
      data-reveal={variant}
      className={className}
      style={{ "--reveal-delay": `${delay}ms` } as React.CSSProperties}
    >
      {children}
    </Tag>
  );
}
