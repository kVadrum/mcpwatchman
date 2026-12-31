/**
 * What one server's scan found, in words — the page's opening line, its meta
 * description and its structured data, so a reader, a search result and an
 * agent are told the same thing.
 *
 * Two rules every sentence here keeps (`CLAUDE.md` § *Unassessed is not zero*):
 * a score never appears without its coverage when part of the axis went
 * unmeasured, and no sentence rolls the axes up into one number or a verdict.
 */
import scans from "./reports";

type Report = (typeof scans)[number];
type Axis = { key: string; label: string };
type AxisRecord = {
  score: number | null;
  assessed_weight: string;
  evidence: { finding?: string; severity?: string; deducts?: boolean }[];
};

export const AXES: (Axis & { weight: number })[] = [
  { key: "code_safety", label: "Code Safety", weight: 30 },
  { key: "auth_posture", label: "Auth Posture", weight: 20 },
  { key: "dependency_health", label: "Dependency Health", weight: 20 },
  { key: "maintenance", label: "Maintenance", weight: 15 },
  { key: "transparency", label: "Transparency", weight: 15 },
];

const axisOf = (report: Report, key: string) =>
  (report.axes as unknown as Record<string, AxisRecord>)[key];

/** Whole percent of an axis that was measured, rounded DOWN: a coverage claim. */
export const measuredPercent = (assessedWeight: string) => Math.floor(Number(assessedWeight) * 100);

export function scoredAxes(report: Report) {
  return AXES.flatMap((axis) => {
    const record = axisOf(report, axis.key);
    return record.score === null
      ? []
      : [{ ...axis, score: record.score, measured: measuredPercent(record.assessed_weight) }];
  });
}

const partly = (measured: number) => (measured < 100 ? ` (${measured}% measured)` : "");

/** For `<meta name="description">`: the scores themselves, not a promise of them. */
export function metaDescription(report: Report): string {
  const scored = scoredAxes(report);
  if (scored.length === 0) {
    return `mcpwatchman could not assess ${report.name}. This page states what was not evaluated and why.`;
  }
  const scores = scored.map((a) => `${a.label} ${a.score}${partly(a.measured)}`).join(", ");
  return `Scores out of 100: ${scores}. ${report.name} ${report.version}, scanned ${report.scanned_at.slice(0, 10)}, with the evidence behind each deduction.`;
}

/** The page's opening line. Empty when nothing was scored: the page then says why at length. */
export function opening(report: Report): string {
  const scored = scoredAxes(report);
  if (scored.length === 0) return "";
  const date = report.scanned_at.slice(0, 10);
  const read =
    report.source_state === "fetched"
      ? `mcpwatchman read this server's published source on ${date}`
      : `mcpwatchman could not read this server's source on ${date}, so it used the registry entry alone`;
  const lowest = scored.reduce((a, b) => (b.score < a.score ? b : a));
  const tied = scored.filter((a) => a.score === lowest.score).length;
  const low =
    tied === scored.length && scored.length > 1
      ? `Each scored ${lowest.score} of 100.`
      : scored.length === 1
        ? `${lowest.label} scored ${lowest.score} of 100${partly(lowest.measured)}.`
        : `The lowest is ${lowest.label}, ${lowest.score} of 100${partly(lowest.measured)}.`;

  const deducting = AXES.flatMap((a) => axisOf(report, a.key).evidence).filter(
    (e) => e.finding && e.deducts !== false,
  );
  const critical = deducting.filter((e) => e.severity === "critical").length;
  // "Nothing found" is only sayable about an axis that was looked at.
  const unread = AXES.filter((a) => axisOf(report, a.key).score === null).map((a) => a.label);
  const looked = !["Code Safety", "Dependency Health"].some((label) => unread.includes(label));
  const missing = unread.length > 0 ? ` Not assessed: ${unread.join(", ")}.` : "";
  const count =
    deducting.length === 0
      ? looked
        ? "No code finding or known vulnerability took points off."
        : ""
      : `${deducting.length} ${deducting.length === 1 ? "finding" : "findings"} listed below took points off` +
        (critical === 0 ? "." : deducting.length === 1 ? ", and it is critical." : `, ${critical} of them critical.`);
  return `${read} and scored ${scored.length} of ${AXES.length} axes. ${low}${count ? ` ${count}` : ""}${missing}`;
}
