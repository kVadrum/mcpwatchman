import type { APIRoute } from "astro";
import scans from "../lib/reports";
import { DOC_PAGES } from "../lib/pages";
import { PAGE_SIZE } from "../lib/api-pages";

/**
 * Generated, because its numbers are claims about the data.
 *
 * This was a static file, and it carried three statements that went false the
 * hour the server pages shipped: that no scores are published, that no JSON API
 * or per-server page exists, and an instruction not to construct a URL for
 * either. `STATE.md` records the lesson already — a prohibition that has been
 * overtaken is the most expensive kind of stale line, because it reads as live
 * to whoever finds it next. Deriving the counts from the same file the pages
 * render means a rebuild cannot leave this behind.
 */
const read = scans.filter((r) => r.source_state === "fetched").length;
// SUBJECT, not state. This paragraph carries the GitHub private-vs-404
// caveat, which has no npm meaning — attaching it to package failures made
// the aggregate a claim about repositories that were never contacted.
const unreachable = scans.filter((r) => r.source_subject === "repository").length;
const unfetchable = scans.filter((r) => r.source_subject === "package").length;
// The MOST RECENT scan date, not the first record's. A pinned server that
// leaves the registry keeps the last scan taken while it was listed, so the
// set stops sharing one date and "scanned X" would be false for that page.
const scanned = scans.length
  ? scans.map((r) => r.scanned_at).reduce((a, b) => (a > b ? a : b)).slice(0, 10)
  : "";
const flagged = scans.filter((r) => r.registry_state !== "listed").length;
const allAiPrefixed = scans.length > 0 && scans.every((r) => r.name.startsWith("ai."));
// `PROJECT` faults must be disclosed in our own voice site-wide (`reachability.
// Fault`). Build output is one: a package shipping only `dist/` is code we
// chose not to read, so it is stated here as OUR limit, derived from the data
// so the sentence appears exactly when a published record carries it.
// Derived, so the example link is always a page that exists.
const exampleSlug = scans[0]?.slug ?? "";
const buildOnly = scans.filter(
  (r) => r.axes.code_safety.score === null && r.axes.code_safety.reason.includes("only as build output"),
).length;
const fromRepo = scans.filter((r) =>
  r.axes.code_safety.reason.startsWith("scored on the declared repository"),
).length;
// Minified or bundled files are another: pruned unread, and a server left with
// no other covered source is unassessed as OUR limit (`semgrep_check`).
const minifiedOnly = scans.filter(
  (r) => r.axes.code_safety.score === null && r.axes.code_safety.reason.includes("judged machine-generated"),
).length;

const partial = scans.filter((r) =>
  Object.values(r.axes).some(
    (a) => a.score !== null && Number(a.assessed_weight) < 1,
  ),
).length;

const body = `# mcpwatchman

> Independent, continuous security and quality audit of the servers listed in the official Model Context Protocol (MCP) registry. Free; code MIT, the site's text CC BY 4.0. Not affiliated with Anthropic or with the registry.

mcpwatchman reads what an MCP server publishes and reports what it found, not
only what it concluded. Each of five axes is scored 0-100 independently: Code
Safety (weight 30), Auth Posture (20), Dependency Health (20), Maintenance (15),
Transparency (15). A score opens at 100 and every deduction names the finding,
its severity, its confidence, and the file and line that produced it.

Per-axis scores for ${scans.length} servers are published, most recently scanned
${scanned}.
The weighted COMPOSITE is computed and deliberately withheld until a
hand-audited gold set validates the weights, so there is no single number for a
server anywhere on this site or in the API. If you need one, you must weight the
axes yourself and own that choice.

Read \`assessed_weight\` before reading a score. It is the share of an axis that
could actually be measured, and it is frequently below 1. A score of 80 at an
assessed_weight of 0.25 is 80 of a quarter of that axis — NOT 80. ${partial} of
the ${scans.length} servers currently carry at least one partly-measured axis.
A \`null\` score means not assessed; it never means zero, and the two are
opposite claims about a server.

No rule in the semgrep ruleset currently claims "high" confidence. The
methodology defines that tier as a measured false-positive rate against a gold
set that has not been built, so every finding is capped at "medium" and every
server presently scores better than it eventually will.

The published set is PINNED and append-only: a server that has a page keeps it,
and its URL does not change. The set only grows, so \`/servers/<slug>/\` is safe
to store and re-fetch. It is not a random sample of the registry — the servers
published first were drawn from the registry's alphabetical head, and everything
added since is drawn from the whole registry.${allAiPrefixed ? " That head is why\nevery published name currently begins `ai.`." : ""} Do not read the set as
representative, and do not infer anything from a server's absence: it means we
have not published it, never that it was judged.${flagged ? `\n\n${flagged === 1 ? "One of these servers carries" : `${flagged} of these servers carry`} a \`registry_state\` other than "listed": "delisted" (the registry no longer lists it, so the page keeps the last scan taken while it did), "deprecated" (the publisher's own label, relayed, scored by nothing), "stale" (listed, but the most recent run could not measure it), or "changed" (the registry entry changed after the scan shown, and has not been scanned since). Each such record explains itself in \`registry_note\`, and "listed" records carry no note.` : ""}

Of the ${scans.length} servers published, ${read} shipped source we could read and
${unreachable} declare a repository that is not publicly reachable, and ${unfetchable} publish a package we could not fetch from its registry — a distinct fact, and not a claim about their repository. GitHub
answers 404 for a private repository as well as an absent one, so that figure
means "we could not read it" and never "it does not exist". We do not claim the
unreadable servers are the dangerous ones; that inference is unsupported.

${buildOnly + fromRepo ? `Build output (\`dist/\`, \`build/\`) is not read as a server's own source, because a
bundle can inline its dependencies' code. Many npm packages ship nothing else. For
${fromRepo} of them, Code Safety is scored on the repository the server declares
instead, and the axis says so; for ${buildOnly} more, no readable repository was
declared and the axis is left unassessed. That is a limit of this scanner, not
a fact about those servers.

` : ""}${minifiedOnly ? `Minified or bundled files are not read as a server's own source either. For
${minifiedOnly} ${minifiedOnly === 1 ? "server" : "servers"}, every source file in a language the ruleset covers was
judged machine-generated, so Code Safety is left unassessed. That is a limit of
this scanner, not a fact about ${minifiedOnly === 1 ? "that server" : "those servers"}.

` : ""}The analysis is static, always. Published source, manifests and lockfiles are
read; the code is never executed and no running server is contacted. The blind
spot is therefore whatever the source does not determine — behaviour gated on
remote configuration, code fetched at runtime, or a deployment that differs from
the repository it declares. Bus factor counts commit identities, so an AI agent
committing under its own identity counts as an author like a person does.

## Surfaces

- [Scanned servers](https://mcpwatchman.com/servers/): the index, with per-axis scores and coverage.
- [One server as JSON](https://mcpwatchman.com/api/servers/${exampleSlug}.json): \`/api/servers/<slug>.json\`, the machine twin of \`/servers/<slug>/\` — one record with the reading notes. Prefer this for a single server.
- [Index](https://mcpwatchman.com/api/index.json): every published server with its name, slug, package, repository and per-axis score and \`assessed_weight\`, no evidence. Use it to find a server by package name or repository URL.
- [Full JSON](https://mcpwatchman.com/api/servers.json): every record with its evidence, as page 1 of at most ${PAGE_SIZE} servers. Follow \`next\` until it is null to read them all, and read \`page_size\` rather than assuming one; \`count\` is the total. Prefer it over scraping HTML when you need everything.
- [API feed](https://mcpwatchman.com/feed/api.xml): Atom 1.0. Each announced change to this JSON API, with the date it was announced and the date it takes effect no earlier than: 30 days after announcement for a change that could break a reader. Every JSON response also lists them in-band as \`api_changes\`.
- CLI: \`mcpwatchman check <server>\` (from the PyPI package below) reads the same JSON; \`--format json\` for machines. It accepts a registry name, slug, npm or PyPI package name, or repository URL.
- README badge: \`https://mcpwatchman.com/badge/<slug>.svg\`, one per published server, e.g. [this one](https://mcpwatchman.com/badge/${exampleSlug}.svg). It names the server's LOWEST-scoring axis with that axis's measured share when partly measured, "not scored" when no axis was, or "delisted" once the registry drops the server — never an overall score. Its SVG title lists all five axes.
- [High-severity feed](https://mcpwatchman.com/feed/high-severity.xml): Atom 1.0. Critical and high findings that appeared on a server page already being tracked, newest first, each linked to the finding on its page. A page's findings at its first tracked scan are its baseline and are not announced, so an empty feed means nothing new, not nothing found.
- [Score history](https://mcpwatchman.com/api/servers/${exampleSlug}/history.json): \`/api/servers/<slug>/history.json\`, one point per recorded scan, oldest first, each with its scanner, ruleset and methodology versions and every axis's score, \`assessed_weight\` and fault. A day with no point is a night the server was not measured, not a day its score held; scores under different versions are different measurements.
- [Score-drops feed](https://mcpwatchman.com/feed/score-drops.xml): Atom 1.0. Falls of 10 points or more on ONE AXIS between two consecutive scans under the same scanner, ruleset, methodology and measured share, over 90 days — per axis because no composite is published. Maintenance is left out: it decays with time.
- [Methodology feed](https://mcpwatchman.com/feed/methodology.xml): Atom 1.0. Each announced change to the scoring methodology, with its version, the date it was announced and the date it takes effect no earlier than: 14 days after announcement for a minor version, 30 for a major one.
- [Homepage](https://mcpwatchman.com/): what the project is, how it scores, and what it cannot see.

## Documentation

${DOC_PAGES.map((page) => `- [${page.title}](https://mcpwatchman.com${page.path}): ${page.summary}`).join("\n")}
- [README](https://github.com/kVadrum/mcpwatchman#readme): the same in repository form, with the pipeline and the sourcing behind every cited figure.
- [robots.txt](https://mcpwatchman.com/robots.txt): crawl policy. All crawlers are welcome, including AI agents.
- [security.txt](https://mcpwatchman.com/.well-known/security.txt): how to report a vulnerability in mcpwatchman itself (RFC 9116).

## Source and packages

- [Repository](https://github.com/kVadrum/mcpwatchman): code and scan data MIT, the site's prose CC BY 4.0 (quoted excerpts of scanned servers' source remain their authors'; each record's install_resolution block is deps.dev's data, under CC BY 4.0). The semgrep ruleset, the scoring engine and the methodology are all public.
- [PyPI package](https://pypi.org/project/mcpwatchman/): \`pip install mcpwatchman\`. Python 3.12+.
- [npm package](https://www.npmjs.com/package/mcpwatchman): a pointer. \`npx mcpwatchman\` prints where the real tool is and exits; there is no npm distribution of the scanner itself.

## Contact

- [Report a methodology error](https://github.com/kVadrum/mcpwatchman/issues): adversarial contributions are the most useful kind right now.
- [Report a security issue in mcpwatchman](https://github.com/kVadrum/mcpwatchman/security/advisories/new): private vulnerability reporting is enabled.
`;

export const GET: APIRoute = () =>
  new Response(body, {
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
