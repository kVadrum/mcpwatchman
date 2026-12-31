import scans from "./reports";
import apiChanges from "../data/api-changes.json";

/**
 * Announced API changes, IN BAND: a program reading these files never reads
 * `/api/`, so the notice travels in every JSON response (operator ruling
 * 2026-11-16). Same home as the page and `/feed/api.xml`.
 */
export const api_changes = apiChanges.changes.map((c) => ({
  id: c.id,
  level: c.level,
  status: c.status,
  announced: c.announced,
  not_before: c.not_before,
  title: c.title,
  summary: c.summary,
  url: `https://mcpwatchman.com/api/#api-change-${c.id}`,
}));

/**
 * The reading instructions every JSON surface carries — ONE home.
 *
 * `/api/servers.json`, `/api/servers/<slug>.json` and `/api/index.json` all
 * publish these, because a score is only honest with the rules for reading it
 * beside it: `assessed_weight`, whose gap a `null` is, why there is no
 * composite. Three endpoints each holding a copy is the drift `base.md` §
 * *Canonical homes* describes — a correction reaching one and not its
 * siblings, with nothing failing.
 */
// Counted rather than asserted: the note below describes the data it ships with.
const legacyAxes = scans.flatMap((r) =>
  Object.values(r.axes).filter((a) => !("unmeasured_faults" in a)),
).length;

// ⚠ ALSO COUNTED, for the same reason. `fault_note` used to state as a
// standing fact that `03` §5's forge retrieval "is not built" — true until it
// was, and then a sentence telling every agent consumer that a whole axis is
// permanently dark while the data beside it carried scores. The example given
// for `project` has to come from the data, not from what was true the day the
// note was written.
const maintenanceScored = scans.filter((r) => r.axes.maintenance?.score !== null).length;

// Counted too: which pages are tracked decides what a null `first_seen` can mean.
const trackedPages = scans.filter(
  (r) => (r as { findings_tracked_since?: string }).findings_tracked_since,
).length;

export const notes = {
  generator: "mcpwatchman",
  api_changes,
  pages_note:
    "`/api/servers.json` is page 1 of the full records; `next` names the following page and is null on the last, and `count` is the number of servers published in total, on every page. To read every record, follow `next` until it is null, and read `page_size` rather than assuming one. `/api/index.json` stays a single document of every server, without evidence.",
  composite_published: false,
  composite_note:
    "No composite score is published. The five axes are weighted 30/20/20/15/15 and the weighted score is computed, but it stays withheld until a hand-audited gold set validates those weights.",
  ref_note:
    "`ref_matched_version` has three values, not two. true: the tree scanned is the ref the registry entry names. false: no such tag resolved and the default branch was read instead, so the findings describe branch-tip code rather than the named release. null: nothing established it — the source was never fetched, or it came from a package registry where the version is pinned in the URL. null is not false. `repository_commit` is the full commit of the repository tree the report read — the source itself when it is a repository, or, when the package's code is only build output, the declared repository Code Safety fell back to (scored there, or found to hold no covered source either; the axis reason says which). null: no commit was recorded — no repository was read, or the report predates the field. A tag can be moved and a branch tip always is; the commit is what names the tree afterwards.",
  fault_note:
    "On an axis with `score: null`, `fault` says whose gap it is. `publisher` — a property of what the server published: an unreachable repository, no lockfile where one could have been shipped (for an npm package, npm-shrinkwrap.json; for a PyPI package, a lockfile in its source distribution), a repository that holds no code at all. `project` — a limit of mcpwatchman itself, stated in our own voice: source in a language the ruleset does not cover yet (Rust, Ruby, Java, C#, shell, or one this scanner does not read), " +
    (maintenanceScored === 0
      ? "the Maintenance axis reads commit history from the hosting forge and that retrieval is not built, and "
      : "the Maintenance axis queries the GitHub API and does not query other forges, its popularity sub-check needs a registry-wide distribution that is not computed, and ") +
    "a package that ships its code only as build output (`dist/`, `build/`) with no readable repository declared — build output is not read as the server's own source, because a bundle can inline its dependencies' code — a server whose every source file in a covered language this scanner judged machine-generated (minified or bundled), which it does not read as the server's own code either — a server whose only lockfiles sit inside nested sub-projects (directories below a root project that carry their own package manifest), which are not read as the server's own because the tree cannot say whether they cover it — a server whose manifests declare no runtime dependencies, so Dependency Health has nothing to measure and is left unscored rather than credited with a 100 (when the package also runs an install hook, the reason says so, since what that hook fetches is outside the scanned source) — a walk of a very large tree, or of its build output, that stopped at our bound before it finished, so what the unread part holds is not claimed either way, and " +
    "the methodology defines no band for a vulnerability with no CVSS. Those are the only two values you will see here: a gap caused by our own run — a scanner binary missing, a clone that timed out — is refused at publication rather than printed as the reason a server went unscored, so it never reaches this API.",
  cohort_note:
    "The set of servers here is pinned and append-only: a server that has a page keeps it, its URL does not change, and the set only grows. It is not a random sample of the registry — the servers published first were drawn from the registry's alphabetical head — so do not read it as representative, and never read a server's absence as a judgement. It means we have not published that server.",
  registry_state_note:
    "`registry_state` says what the registry held for this server when the report was published, and it has more than two values. \"listed\": active in the registry, and `registry_note` is empty. The registry's own word for a non-active entry, currently \"deprecated\": the entry is still there, so the server was scanned normally and the label is the publisher's, scored by nothing. \"delisted\": no current entry at all, so the page keeps the last scan taken while the server was listed. \"stale\": still listed, but the most recent run could not measure it, so the page keeps its last successful scan. \"changed\": the registry entry changed after the scan shown, and the changed entry has not been scanned yet. Every value other than \"listed\" explains itself in `registry_note`; that invariant is the one to code against, because the registry may introduce a status we relay verbatim.",
  // DERIVED, so the caveat retires itself. `unmeasured_faults` landed
  // after the published set was last generated, so no record carries it
  // today — and a hand-written note saying so would go false, silently,
  // on the first regeneration. That is what an overtaken `do not` cost
  // in `llms.txt`, addressed to the audience least able to notice.
  unmeasured_faults_note:
    (legacyAxes
      ? `WARNING: ${legacyAxes} axes in this response PREDATE this field and omit it entirely. Check \`scanner_version\`. A missing key means unknown, never fully measured. `
      : "") +
    "On an axis that DOES carry a score, `unmeasured_faults` lists whose gap the unmeasured remainder is — the sub-checks that could not be evaluated and were renormalised out before the score was computed. Where present it is empty only when the axis was measured in full, and otherwise names the gap even when that gap is ordinary: `publisher` for a repository we could not read is the common case, not an exception. It never contains a gap caused by our own run — a partly-measured axis whose missing part is our fault is refused at publication exactly as a wholly unmeasured one is, so a scored axis here is never hiding a broken scanner. Read it together with `assessed_weight`, which says how much of the axis the score covers.",
  evidence_omitted_note:
    "`evidence` on a findings-scored axis is capped at 50, most severe first — and on Code Safety, findings that deduct come before findings in test code, which are listed with `deducts: false` and never scored, so a test-code finding can be omitted while a lower-severity deducting one is shown. `evidence_omitted` is how many further findings that axis produced and this response does not list; 0 means the list is complete. ⚠ The score was computed over ALL of them: `03`'s stacking ladder diminishes to a tenth of a finding's weight and never to zero, so the omitted findings are missing from the trail, not from the arithmetic. Do not reconstruct an axis score from `evidence` alone and do not read a capped list as the full finding set — one published server carries 4,155 vulnerable dependencies.",
  first_seen_note:
    (trackedPages
      ? ""
      : "No page in this response is tracked yet, so every `first_seen` below is null or absent. ") +
    "A finding — an `evidence` item whose `finding` is set (a rule id, or `package:OSV-id`) — carries `severity` and `first_seen`. `first_seen` is the date it first appeared on a page that was already being tracked (the page's `findings_tracked_since`). null means it was there when tracking began — the page's baseline — NOT that it is old, recent or unknown in any other sense; a missing key means the report predates the field. A finding stays the same finding while its axis, rule or vulnerability, and file are, so a moved line keeps its date. `/feed/high-severity.xml` carries the dated critical and high findings.",
  coverage_note:
    "`assessed_weight` is the share of an axis that could actually be measured. A score of 80 at an assessed_weight of 0.25 is 80 of a quarter of the axis, and must not be rendered as 80.",
  install_resolution_note:
    "`install_resolution` appears only on a server whose source is a package published to npm or PyPI; it is absent from repository sources and from records written before the field existed. It is NOT an axis and changes no score: it lists the dependency graph deps.dev's resolver picks for that package version (`nodes`, `direct`) and the known vulnerabilities in it (`findings`, the 50 most severe of `findings_total`, each `deducts: false`), read by the same vulnerability check Dependency Health uses. None of those versions was read from a lockfile the publisher shipped; deps.dev's picks can differ from what a real install picks, and it records no resolution time — `fetched_at` is when we asked. `status` is `ok` or `unavailable`; an unavailable block's `fault` is `project` or `environment`, never `publisher`. `skipped_nodes` greater than 0 means some resolved entries could not be read, so the list is incomplete. `unresolved` greater than 0 counts requirements deps.dev itself could not resolve; whatever they pull in is missing from the graph, so the list is incomplete however clean it reads (absent on records written before 0.46.3). The block's data is deps.dev's (Open Source Insights), under CC BY 4.0, and is attributed to it wherever reused.",};

// The subset an index row needs to be read correctly: small enough to ship on
// a lookup, and never a score without its coverage.
export const indexNotes = {
  generator: notes.generator,
  api_changes,
  composite_published: notes.composite_published,
  composite_note: notes.composite_note,
  coverage_note: notes.coverage_note,
  fault_note: notes.fault_note,
  cohort_note: notes.cohort_note,
};
