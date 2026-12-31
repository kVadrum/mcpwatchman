import type { APIRoute } from "astro";
import scans, { latest, pageModified } from "../lib/reports";
import { DOC_PAGES } from "../lib/pages";

/**
 * Generated, not hand-maintained.
 *
 * It was a static file in `public/` listing exactly one URL, and the moment
 * forty server pages shipped it was silently wrong — a sitemap that omits the
 * content is worse than none, because it reads as a complete statement of what
 * the site holds. Deriving it from the same data the pages are built from means
 * the two cannot disagree.
 */
const BASE = "https://mcpwatchman.com";

// `lastmod` only where the date is known: a server page changes when a run
// scans or relabels it, a list of them when any does. No `priority` or `changefreq`: search
// engines ignore both, and the ones typed here were wrong (a nightly page was
// "weekly").
const newest = latest(scans.map(pageModified));
const urls: { loc: string; lastmod?: string }[] = [
  { loc: `${BASE}/`, lastmod: newest },
  { loc: `${BASE}/servers/`, lastmod: newest },
  ...DOC_PAGES.map((page) => ({ loc: `${BASE}${page.path}` })),
  ...scans.map((report) => ({
    loc: `${BASE}/servers/${report.slug}/`,
    lastmod: pageModified(report),
  })),
];

export const GET: APIRoute = () =>
  new Response(
    `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls
  .map((u) => `  <url>\n    <loc>${u.loc}</loc>${u.lastmod ? `\n    <lastmod>${u.lastmod}</lastmod>` : ""}\n  </url>`)
  .join("\n")}
</urlset>
`,
    { headers: { "content-type": "application/xml; charset=utf-8" } },
  );
