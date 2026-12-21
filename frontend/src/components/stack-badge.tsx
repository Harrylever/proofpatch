import {
  siAdonisjs,
  siAiohttp,
  siAngular,
  siDjango,
  siElixir,
  siExpress,
  siFastapi,
  siFastify,
  siFlask,
  siGo,
  siHono,
  siJavascript,
  siKoa,
  siKotlin,
  siLaravel,
  siLoopback,
  siNestjs,
  siNextdotjs,
  siNuxt,
  siOpenjdk,
  siPhp,
  siPreact,
  siPython,
  siReact,
  siRemix,
  siRuby,
  siRust,
  siSanic,
  siSolid,
  siSvelte,
  siTypescript,
  siVite,
  siVuedotjs,
  type SimpleIcon,
} from "simple-icons";
import type { StackApp } from "@/lib/useRun";
import { cn } from "@/lib/utils";

// Brand marks from Simple Icons (CC0), drawn in the current text colour so they follow the theme.
// They identify the detected framework; nothing here implies endorsement.
const FRAMEWORK: Record<string, SimpleIcon> = {
  Express: siExpress,
  NestJS: siNestjs,
  FastAPI: siFastapi,
  Flask: siFlask,
  Django: siDjango,
  Laravel: siLaravel,
  Fastify: siFastify,
  Koa: siKoa,
  Hono: siHono,
  AdonisJS: siAdonisjs,
  LoopBack: siLoopback,
  "Next.js": siNextdotjs,
  Nuxt: siNuxt,
  SvelteKit: siSvelte,
  Remix: siRemix,
  aiohttp: siAiohttp,
  Sanic: siSanic,
  React: siReact,
  Vue: siVuedotjs,
  Svelte: siSvelte,
  Angular: siAngular,
  Solid: siSolid,
  Preact: siPreact,
  Vite: siVite,
};
const LANGUAGE: Record<string, SimpleIcon> = {
  TypeScript: siTypescript,
  JavaScript: siJavascript,
  Python: siPython,
  Go: siGo,
  Java: siOpenjdk,
  "Java/Kotlin": siKotlin,
  Kotlin: siKotlin,
  Ruby: siRuby,
  PHP: siPhp,
  Rust: siRust,
  Elixir: siElixir,
};

export const SUPPORT: Record<string, { text: string; dot: string; tone: string }> = {
  // what proofpatch can do with this framework (the run's own outcome is shown separately above)
  full: { text: "Fully supported", dot: "bg-fixed", tone: "text-fixed" },
  map: { text: "Found, not yet proven", dot: "border border-foreground/60", tone: "text-foreground/80" },
  none: { text: "Not supported yet", dot: "bg-muted-foreground/50", tone: "text-muted-foreground" },
};

/** "React (frontend)" -> "React"; a framework named after its language ("Go") stays as it is. */
export function frameworkName(app: Pick<StackApp, "framework"> & Partial<Pick<StackApp, "language">>): string {
  if (app.framework === "no server framework found") return app.language ?? "this";
  return app.framework.replace(/ \(frontend\)$/, "");
}

/** Accessible name for a StackIcon: whatever mark it draws (framework, else language, else initial). */
export function stackIconLabel(app: Pick<StackApp, "framework" | "language">): string {
  const name = frameworkName(app);
  if (FRAMEWORK[name]) return name;
  if (LANGUAGE[app.language]) return app.language;
  return name.slice(0, 1);
}

export function StackIcon({ app, size = 18, className }: { app: Pick<StackApp, "framework" | "language">; size?: number; className?: string }) {
  const icon = FRAMEWORK[frameworkName(app)] ?? LANGUAGE[app.language];
  if (!icon) {
    return (
      <span
        aria-hidden
        style={{ width: size, height: size }}
        className={cn("inline-grid shrink-0 place-items-center border border-current font-mono text-[10px]", className)}
      >
        {frameworkName(app).slice(0, 1)}
      </span>
    );
  }
  return (
    <svg
      role="img"
      aria-hidden
      viewBox="0 0 24 24"
      width={size}
      height={size}
      style={brandVars(icon.hex)}
      // mono by default; inside a `group/stack` element, hovering it shows the brand colour
      className={cn(
        "shrink-0 fill-current transition-colors duration-200 group-hover/stack:text-(--brand) dark:group-hover/stack:text-(--brand-on-dark)",
        className,
      )}
    >
      <path d={icon.path} />
    </svg>
  );
}

/**
 * The mark's brand colour, plus a dark-theme stand-in: near-black brands (Express, Django,
 * Koa…) would vanish on the dark background, so there they stay the theme's ink.
 */
function brandVars(hex: string): React.CSSProperties {
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  const luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  return {
    "--brand": `#${hex}`,
    "--brand-on-dark": luminance < 0.08 ? "var(--foreground)" : `#${hex}`,
  } as React.CSSProperties;
}

/** One detected app: its framework mark, name, language and what proofpatch can do with it. */
export function StackBadge({ app }: { app: StackApp }) {
  const s = SUPPORT[app.support] ?? SUPPORT.none;
  const frontend = app.framework.endsWith("(frontend)");
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <span className="inline-flex items-center gap-2">
        <StackIcon app={app} />
        <span className="text-[15px] font-medium">{frameworkName(app)}</span>
        <span className="text-sm text-muted-foreground">
          {app.language}
          {frontend && " frontend"}
          {app.path !== "." && <> in <code className="font-mono text-[12.5px]">{app.path}</code></>}
        </span>
      </span>
      <span className={cn("inline-flex items-center gap-1.5 text-sm", s.tone)}>
        <span aria-hidden className={cn("inline-block size-2 rounded-full", s.dot)} />
        {s.text}
      </span>
    </div>
  );
}

/** What proofpatch scans today, shown when a repo is outside it. */
export const SUPPORTED: StackApp[] = [
  { path: ".", framework: "Express", language: "JavaScript", support: "full" },
  { path: ".", framework: "Fastify", language: "JavaScript", support: "full" },
  { path: ".", framework: "Hono", language: "TypeScript", support: "full" },
  { path: ".", framework: "NestJS", language: "TypeScript", support: "full" },
  { path: ".", framework: "Next.js", language: "TypeScript", support: "full" },
  { path: ".", framework: "Remix", language: "TypeScript", support: "full" },
  { path: ".", framework: "SvelteKit", language: "TypeScript", support: "full" },
  { path: ".", framework: "Nuxt", language: "TypeScript", support: "full" },
  { path: ".", framework: "net/http", language: "Go", support: "full" },
  { path: ".", framework: "Gin", language: "Go", support: "full" },
  { path: ".", framework: "Echo", language: "Go", support: "full" },
  { path: ".", framework: "Fiber", language: "Go", support: "full" },
  { path: ".", framework: "Chi", language: "Go", support: "full" },
  { path: ".", framework: "gorilla/mux", language: "Go", support: "full" },
  { path: ".", framework: "FastAPI", language: "Python", support: "full" },
  { path: ".", framework: "Flask", language: "Python", support: "full" },
  { path: ".", framework: "Django", language: "Python", support: "full" },
  { path: ".", framework: "Laravel", language: "PHP", support: "full" },
];
