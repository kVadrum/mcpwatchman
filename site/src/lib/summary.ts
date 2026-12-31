/**
 * What one server's scan found, in words — the page's opening line, its meta
 * description and its structured data, so a reader, a search result and an
 * agent are told the same thing.
 *
 * Two rules every sentence here keeps (`CLAUDE.md` § *Unassessed is not zero*):
 * a score never appears without its coverage when part of the axis went
 * unmeasured, and no sentence rolls the axes up into one number or a verdict.
 */
import { measuredPercent } from "./badge";
import { AXES as METHODOLOGY_AXES, percent } from "./methodology";
import scans from "./reports";

type Report = (typeof scans)[number];
type Axis = { key: string; label: string };
type AxisRecord = {
  score: number | null;
  assessed_weight: string;
  evidence: { finding?: string; severity?: string; deducts?: boolean }[];
};

export const AXES: (Axis & { weight: number })[] = METHODOLOGY_AXES.map((a) => ({
  key: a.key,
  label: a.label,
  weight: Number(percent(a.weight)),
}));

const axisOf = (report: Report, key: string) =>
  (report.axes as unknown as Record<string, AxisRecord>)[key];

export { measuredPercent };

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
  const scores = (key: string) => axisOf(report, key).score !== null;
  const read =
    report.source_state === "fetched"
      ? // Read, but holding no code we could score: "source" would overstate it.
        `mcpwatchman read this server's published ${scores("code_safety") ? "source" : "files"} on ${date}`
      : `mcpwatchman could not read this server's source on ${date}, so it used the registry entry ` +
        // Maintenance is measured from the repository's history, which an
        // unreadable package leaves reachable.
        (scores("maintenance") ? "and the repository's public activity" : "alone");
  const lowest = scored.reduce((a, b) => (b.score < a.score ? b : a));
  const lows = scored.filter((a) => a.score === lowest.score);
  const gaps = lows.filter((a) => a.measured < 100).map((a) => `${a.label} ${a.measured}% measured`);
  const coverage = gaps.length > 0 ? ` (${gaps.join(", ")})` : "";
  const low =
    scored.length === 1
      ? `${lowest.label} scored ${lowest.score} of 100${partly(lowest.measured)}.`
      : lows.length === scored.length
        ? `Each scored ${lowest.score} of 100${coverage}.`
        : lows.length > 1
          ? `The lowest are ${lows.map((a) => a.label).join(" and ")}, each ${lowest.score} of 100${coverage}.`
          : `The lowest is ${lowest.label}, ${lowest.score} of 100${partly(lowest.measured)}.`;

  const deducting = AXES.flatMap((a) => axisOf(report, a.key).evidence).filter(
    (e) => e.finding && e.deducts !== false,
  );
  const critical = deducting.filter((e) => e.severity === "critical").length;
  // "Nothing found" is only sayable about an axis that was looked at.
  const unread = AXES.filter((a) => axisOf(report, a.key).score === null).map((a) => a.label);
  const looked = ["code_safety", "dependency_health"].every(scores);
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
