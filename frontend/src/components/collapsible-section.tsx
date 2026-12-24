"use client";

import { useId, useState } from "react";
import { HugeiconsIcon } from "@hugeicons/react";
import { ArrowDown01Icon } from "@hugeicons/core-free-icons";
import { cn } from "@/lib/utils";

/** A run-page section whose heading folds its list away. `note` and `summary` stay visible either way. */
export function CollapsibleSection({
  title,
  count,
  note,
  summary,
  defaultOpen = true,
  children,
}: {
  title: string;
  count: string;
  note: string;
  summary?: React.ReactNode;
  defaultOpen?: boolean;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const id = useId();
  return (
    <section aria-labelledby={`${id}-title`} className="flex flex-col gap-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 id={`${id}-title`} className="font-heading text-[22px] font-semibold tracking-[-0.02em]">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={`${id}-list`}
            onClick={() => setOpen((o) => !o)}
            className="group/toggle flex flex-wrap items-center gap-x-3 gap-y-1 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            <span>{title}</span>
            <span className="flex shrink-0 items-center gap-2 font-sans text-sm font-normal tracking-normal text-muted-foreground group-hover/toggle:text-foreground">
              <span className="font-mono text-sm tabular-nums">{count}</span>
              <HugeiconsIcon
                icon={ArrowDown01Icon}
                size={18}
                aria-hidden
                className={cn("transition-transform duration-200 motion-reduce:transition-none", !open && "-rotate-90")}
              />
            </span>
          </button>
        </h2>
        <span className="text-[13px] text-muted-foreground">{note}</span>
      </div>
      {summary}
      <div
        id={`${id}-list`}
        inert={!open}
        className={cn(
          "grid transition-[grid-template-rows,opacity] duration-300 ease-out motion-reduce:transition-none",
          open ? "grid-rows-[1fr] opacity-100" : "grid-rows-[0fr] opacity-0",
        )}
      >
        <div className="min-h-0 overflow-hidden">{children}</div>
      </div>
    </section>
  );
}
