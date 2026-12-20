// What the page says about itself to search engines, link previews and installed-app shells.

// Set NEXT_PUBLIC_SITE_URL to the public address before `bun run build`; share cards and the
// sitemap need absolute URLs. The fallback is a placeholder until the page has a real home.
export const SITE_URL = (process.env.NEXT_PUBLIC_SITE_URL || "https://proofpatch.example.com").replace(/\/$/, "")

export const SITE_NAME = "proofpatch"
export const SITE_TAGLINE = "Find a flaw, prove it, fix it, and prove the fix."
export const SITE_DESCRIPTION =
  "Security review for small teams. Paste a GitHub repo: proofpatch exploits a real flaw in a sandbox, patches it, and proves the same attack now fails. Under a cent in model spend per run on a small app."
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
  "Fireworks Nexus",
]
export const REPO_URL = "https://github.com/Harrylever/proofpatch"

export const SITE_TITLE = `${SITE_NAME}: find a flaw, prove it, fix it, and prove the fix`

/** The generic share card. Run links swap in /og?run=<id>. */
export const OG_IMAGE = { url: "/og", width: 1200, height: 630, alt: `${SITE_NAME}: ${SITE_TAGLINE}` }

// Metadata merges shallowly: a page that sets openGraph or twitter replaces the layout's whole
// object, so pages spread these and override only what changes.
export const SITE_OPEN_GRAPH = {
  type: "website" as const,
  siteName: SITE_NAME,
  locale: "en_US",
  url: "/",
  title: SITE_TITLE,
  description: SITE_DESCRIPTION,
  images: [OG_IMAGE],
}
export const SITE_TWITTER = {
  card: "summary_large_image" as const,
  title: SITE_TITLE,
  description: SITE_DESCRIPTION,
  images: [OG_IMAGE],
}
