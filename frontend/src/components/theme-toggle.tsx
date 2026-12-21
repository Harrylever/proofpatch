"use client";

import { cn } from "@/lib/utils";

import { useEffect, useSyncExternalStore } from "react";
import { HugeiconsIcon, type IconSvgElement } from "@hugeicons/react";
import { ComputerIcon, Moon02Icon, Sun03Icon } from "@hugeicons/core-free-icons";

type ThemeMode = "light" | "dark" | "system";

const STORAGE_KEY = "proofpatch-theme";
const CHANGE = "proofpatch:theme";
const NEXT: Record<ThemeMode, ThemeMode> = { system: "light", light: "dark", dark: "system" };
const LABEL: Record<ThemeMode, string> = { system: "System", light: "Light", dark: "Dark" };
const ICON: Record<ThemeMode, IconSvgElement> = {
  system: ComputerIcon,
  light: Sun03Icon,
  dark: Moon02Icon,
};

function subscribe(onChange: () => void) {
  window.addEventListener("storage", onChange);
  window.addEventListener(CHANGE, onChange);
  return () => {
    window.removeEventListener("storage", onChange);
    window.removeEventListener(CHANGE, onChange);
  };
}

function readMode(): ThemeMode {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (stored === "light" || stored === "dark" || stored === "system") return stored;
  } catch {
    // storage unavailable (e.g. private mode): fall back to system
  }
  return "system";
}

const systemOnServer = (): ThemeMode => "system";

function apply(mode: ThemeMode) {
  const dark =
    mode === "dark" || (mode === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
}

/** Small header toggle cycling system → light → dark → system, remembered in localStorage. */
export function ThemeToggle({ className }: { className?: string } = {}) {
  const mode = useSyncExternalStore(subscribe, readMode, systemOnServer);

  useEffect(() => {
    apply(mode);
    if (mode !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => apply("system");
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [mode]);

  const next = NEXT[mode];
  const label = `Theme: ${LABEL[mode]}. Switch to ${LABEL[next]}`;

  return (
    <button
      type="button"
      onClick={() => {
        try {
          window.localStorage.setItem(STORAGE_KEY, next);
        } catch {
          // storage unavailable: the choice lasts for this page view only
        }
        window.dispatchEvent(new Event(CHANGE));
      }}
      aria-label={label}
      title={label}
      className={cn("grid size-7 shrink-0 place-items-center rounded-none border border-border text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50", className)}
    >
      <HugeiconsIcon icon={ICON[mode]} size={15} aria-hidden />
    </button>
  );
}
