import type { MetadataRoute } from "next"
import { SITE_URL } from "@/lib/site"

// Run links (?run=) are shared by hand, not listed: they depend on a live worker.
export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: `${SITE_URL}/`, changeFrequency: "weekly", priority: 1 },
    { url: `${SITE_URL}/docs`, changeFrequency: "weekly", priority: 0.8 },
  ]
}
