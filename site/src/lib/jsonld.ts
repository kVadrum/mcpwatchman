/**
 * Structured data (schema.org), one graph per page.
 *
 * No `Review`, `AggregateRating` or `Rating` anywhere: each would hand a search
 * engine one number for a server, and the composite is withheld.
 */
import scans from "./reports";
import { metaDescription, readTheRelease, scoredAxes } from "./summary";

export const SITE = "https://mcpwatchman.com";
/** Not one licence: quoted excerpts stay their authors', and the deps.dev block is CC BY. */
export const DATA_LICENSE = "https://github.com/kVadrum/mcpwatchman/blob/main/LICENSE";
export type Crumb = { name: string; path: string };

export const PUBLISHER = {
  "@type": "Organization",
  "@id": `${SITE}/#publisher`,
  name: "KeMeK Network",
  url: "https://github.com/kVadrum",
};

export function pageGraph(page: {
  url: string;
  title: string;
  description: string;
  trail: Crumb[];
  modified?: string;
  nodes?: object[];
}) {
  const crumbs = [{ name: "mcpwatchman", path: "/" }, ...page.trail];
  return {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "WebPage",
        "@id": page.url,
        url: page.url,
        name: page.title,
        description: page.description,
        inLanguage: "en",
        isPartOf: { "@type": "WebSite", "@id": `${SITE}/#website`, name: "mcpwatchman", url: `${SITE}/` },
        publisher: PUBLISHER,
        ...(page.modified ? { dateModified: page.modified } : {}),
        breadcrumb: { "@id": `${page.url}#breadcrumb` },
      },
      {
        "@type": "BreadcrumbList",
        "@id": `${page.url}#breadcrumb`,
        itemListElement: crumbs.map((c, i) => ({
          "@type": "ListItem",
          position: i + 1,
          name: c.name,
          item: `${SITE}${c.path}`,
        })),
      },
      ...(page.nodes ?? []),
    ],
  };
}

/** One server's scan as a Dataset: every measured axis with its coverage. */
export function scanNode(report: (typeof scans)[number]) {
  const url = `${SITE}/servers/${report.slug}/`;
  return {
    "@type": "Dataset",
    "@id": `${url}#scan`,
    mainEntityOfPage: { "@id": url },
    name: `Security audit of the MCP server ${report.name}`,
    description: metaDescription(report),
    url,
    dateModified: report.scanned_at,
    isAccessibleForFree: true,
    license: DATA_LICENSE,
    creator: PUBLISHER,
    measurementTechnique: `Static analysis, methodology ${report.methodology_version} (${SITE}/methodology/)`,
    variableMeasured: scoredAxes(report).map((a) => ({
      "@type": "PropertyValue",
      name: a.label,
      value: a.score,
      minValue: 0,
      maxValue: 100,
      description: `${a.measured}% of this axis was measured; the score covers that part only.`,
    })),
    about: {
      "@type": "SoftwareSourceCode",
      name: report.name,
      // The default branch stood in for a release no tag matched: naming the
      // version would pin these scores to code nobody read.
      ...(readTheRelease(report) ? { version: report.version } : {}),
      ...(report.repository_url ? { codeRepository: report.repository_url } : {}),
    },
    distribution: {
      "@type": "DataDownload",
      encodingFormat: "application/json",
      contentUrl: `${SITE}/api/servers/${report.slug}.json`,
    },
  };
}
