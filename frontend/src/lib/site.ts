// What the page says about itself to search engines, link previews and installed-app shells.

// Set NEXT_PUBLIC_SITE_URL to the public address before `bun run build`; share cards and the
// sitemap need absolute URLs. The fallback is a placeholder until the page has a real home.
export const SITE_URL = (process.env.NEXT_PUBLIC_SITE_URL || "https://proofpatch.example.com").replace(/\/$/, "")

export const SITE_NAME = "proofpatch"
export const SITE_TAGLINE = "Find a flaw, prove it, fix it, and prove the fix."
export const SITE_DESCRIPTION =
  "Paste a GitHub repo. proofpatch exploits a real flaw in a sandbox, patches it, and proves the same attack now fails. Open-weight models routed by Fireworks."
export const SITE_KEYWORDS = [
  "application security",
  "exploit verification",
  "automated patching",
  "vulnerability scanner",
  "SQL injection",
  "proof of concept",
  "sandbox",
  "AI security agent",
  "Fireworks AI",
  "open-weight models",
]
export const REPO_URL = "https://github.com/Harrylever/proofpatch"
