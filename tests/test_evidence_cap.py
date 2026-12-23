"""The published evidence cap (`runner.MAX_EVIDENCE_PER_AXIS`).

A surface-size decision, not a methodological one — which is exactly why it
needs pinning. The cap changes what a page SHOWS and must not change what the
score IS, and a truncation that does not announce itself is a false claim about
the basis of a number on a page whose whole premise is that every claim is
checkable.
"""

from __future__ import annotations

from decimal import Decimal

from mcpwatchman.workers.scanner.osv_check import DependencyFinding
from mcpwatchman.workers.scanner.reachability import SourceAvailability, SourceState
from mcpwatchman.workers.scanner.runner import (
    MAX_EVIDENCE_PER_AXIS,
    _code_axis,
    _deps_axis,
)
from mcpwatchman.workers.scanner.semgrep_check import CodeFinding
from mcpwatchman.workers.scoring.composite import Confidence, Severity

READABLE = SourceAvailability(SourceState.FETCHED, "https://github.com/a/b")


class _CodeResult:
    assessed = True
    assessed_weight = "1"
    reason = ""
    pruned = 0
    files_unparsed = 0
    ruleset_version = "0.1.0"
    score = 40

    def __init__(self, findings) -> None:
        self.findings = findings


class _DepsResult:
    assessed = True
    reason = ""
    score = 0
    unscored_findings = 0

    def __init__(self, findings, unattributed=0, loose=(), *,
                 lockfiles=("package-lock.json",), unreadable=(), nested=(),
                 set_aside=(), unrecognised=()) -> None:
        self.findings = findings
        self.unattributed_findings = unattributed
        self.loose_requirements = loose
        self.withheld_from = loose if unattributed else ()
        self.unreadable_requirements = unreadable
        self.nested_lockfiles = nested
        self.set_aside = set_aside
        self.unrecognised_lockfiles = unrecognised
        self.lockfiles = lockfiles


def _code(severity: Severity, confidence: Confidence, n: int) -> CodeFinding:
    return CodeFinding(
        rule_id=f"rule-{n}", severity=severity, confidence=confidence,
        message="m", path=f"src/f{n}.py", line=n, excerpt="x",
    )


def _dep(
    severity: Severity | None, cvss: Decimal | None, n: int, *,
    direct: bool | None = True,
) -> DependencyFinding:
    return DependencyFinding(
        package=f"pkg{n}", ecosystem="PyPI", version="1.0",
        osv_id=f"OSV-{n}", severity=severity, cvss=cvss, direct=direct,
        lockfile="poetry.lock",
    )


def test_a_short_list_is_published_whole_and_says_nothing_was_omitted() -> None:
    """The positive control. A cap that always fires is indistinguishable from
    a scanner that always finds fifty things."""
    axis = _code_axis(_CodeResult([_code(Severity.HIGH, Confidence.HIGH, i)
                                   for i in range(5)]), READABLE)
    assert len(axis.evidence) == 5
    assert axis.evidence_omitted == 0


def test_a_long_list_is_capped_and_the_count_is_published() -> None:
    findings = [_code(Severity.MEDIUM, Confidence.HIGH, i) for i in range(400)]
    axis = _code_axis(_CodeResult(findings), READABLE)
    assert len(axis.evidence) == MAX_EVIDENCE_PER_AXIS
    assert axis.evidence_omitted == 400 - MAX_EVIDENCE_PER_AXIS
    # ⚠ The arithmetic is untouched. `03`'s ladder diminishes to a TENTH of a
    # finding's weight and never to zero, so "the rest changed nothing" would
    # be false — the honest claim is that the score saw them and the page does
    # not list them.
    assert axis.score == 40


def test_an_uncapped_axis_keeps_every_finding() -> None:
    """Calibration reconciles labels against the whole list: against the
    published 50, a labelled finding past the cap read as gone."""
    findings = [_code(Severity.MEDIUM, Confidence.HIGH, i) for i in range(400)]
    axis = _code_axis(_CodeResult(findings), READABLE, evidence_cap=None)
    assert len(axis.evidence) == 400
    assert axis.evidence_omitted == 0
    assert axis.score == 40


def test_the_survivors_are_the_worst_ones() -> None:
    """A cap that kept whichever findings semgrep emitted first would drop a
    critical to publish fifty informationals, on the axis a reader reads for
    exactly one reason."""
    findings = [_code(Severity.INFORMATIONAL, Confidence.LOW, i) for i in range(200)]
    findings.append(_code(Severity.CRITICAL, Confidence.HIGH, 999))
    axis = _code_axis(_CodeResult(findings), READABLE)
    assert "critical" in axis.evidence[0].label
    assert axis.evidence_omitted == 201 - MAX_EVIDENCE_PER_AXIS


def test_ordering_does_not_depend_on_the_list_length() -> None:
    """⚠ Sorting only when the cap bites would order two servers' pages by
    different rules — and the rule would be "how many findings did you have".
    """
    findings = [
        _code(Severity.LOW, Confidence.HIGH, 1),
        _code(Severity.CRITICAL, Confidence.HIGH, 2),
        _code(Severity.MEDIUM, Confidence.HIGH, 3),
    ]
    axis = _code_axis(_CodeResult(findings), READABLE)
    assert [e.label.split(" ")[0] for e in axis.evidence] == ["rule-2", "rule-3", "rule-1"]
    assert axis.evidence_omitted == 0


def test_confidence_breaks_a_severity_tie_by_rank_not_alphabet() -> None:
    """`Severity` and `Confidence` are StrEnums, so sorting on the VALUE puts
    "high" after "medium". Both ranks are derived from declaration order."""
    findings = [
        _code(Severity.CRITICAL, Confidence.MEDIUM, 1),
        _code(Severity.CRITICAL, Confidence.HIGH, 2),
    ]
    axis = _code_axis(_CodeResult(findings), READABLE)
    assert axis.evidence[0].label.startswith("rule-2")


def test_dependency_health_caps_on_its_own_dimension() -> None:
    """⚠ Severity is the only key the two axes share, and the deduction TABLE
    must not be. `03` §3 keys on (severity, confidence) and `03` §6 on
    (severity, direct-vs-transitive); borrowing one for the other compiles and
    returns a confidently wrong number.
    """
    findings = [_dep(Severity.HIGH, Decimal("7.5"), i) for i in range(120)]
    findings.append(_dep(Severity.CRITICAL, Decimal("9.8"), 999))
    # A vulnerability with no CVSS sorts last within its severity: it is the
    # one `03` §6 cannot place in its table at all.
    findings.append(_dep(Severity.CRITICAL, None, 1000))
    axis = _deps_axis(_DepsResult(findings), READABLE)

    assert len(axis.evidence) == MAX_EVIDENCE_PER_AXIS
    assert axis.evidence_omitted == 122 - MAX_EVIDENCE_PER_AXIS
    assert "OSV-999" in axis.evidence[0].label
    assert "OSV-1000" in axis.evidence[1].label


def test_the_count_survives_serialisation() -> None:
    """It reaches the API through `asdict`, so a field that is not on the
    dataclass is a field no consumer can see — and a consumer that cannot see
    it reads a capped list as a complete one."""
    from dataclasses import asdict

    axis = _code_axis(
        _CodeResult([_code(Severity.HIGH, Confidence.HIGH, i) for i in range(80)]),
        READABLE,
    )
    assert asdict(axis)["evidence_omitted"] == 30


def test_directness_outranks_cvss_because_03_6s_table_does() -> None:
    """The cap claims to keep the WORST findings, and `03` §6 decides worst.

    §6 keys on (severity, direct-vs-transitive): a direct critical deducts 25
    against a transitive one's 15. Ranking a severity band by CVSS alone
    therefore drops heavier-deducting direct findings to keep lighter
    transitive ones, so a page can omit the worst finding while saying it
    shows the worst fifty.

    The ordering is asserted rather than the cap, because the sort applies
    whether or not the cap bites — two servers' pages must not be ordered by
    different rules depending on their finding count.
    """
    # Every finding is CRITICAL, so only the tiebreak can separate them. The
    # transitive ones carry HIGHER CVSS, which is what made CVSS-only ranking
    # keep the wrong half.
    findings = (
        [_dep(Severity.CRITICAL, Decimal("9.9"), 100 + i, direct=False)
         for i in range(60)]
        + [_dep(Severity.CRITICAL, Decimal("7.1"), 1, direct=True)]
        + [_dep(Severity.CRITICAL, Decimal("9.5"), 2, direct=True)]
        # Directness unknown: `03` §6 has no band for it, so it deducts
        # nothing and is the cheapest thing to omit.
        + [_dep(Severity.CRITICAL, Decimal("10.0"), 3, direct=None)]
    )
    axis = _deps_axis(_DepsResult(findings), READABLE)

    labels = [e.label for e in axis.evidence]
    assert "OSV-2" in labels[0], labels[:3]   # direct, higher CVSS first
    assert "OSV-1" in labels[1], labels[:3]   # direct, lower CVSS still beats
    assert "OSV-100" in labels[2], labels[:3]  # transitive 9.9 only then
    # The 10.0 with unknown directness must not lead the page.
    assert "OSV-3" not in labels[0]


def test_withheld_resolved_versions_lead_the_page_however_many_findings() -> None:
    """A score that left vulnerabilities out says so FIRST, above the cap."""
    findings = [_dep(Severity.HIGH, Decimal("7.5"), i, direct=True) for i in range(80)]
    axis = _deps_axis(
        _DepsResult(findings, unattributed=12, loose=("requirements_local_models.txt",)),
        READABLE,
    )
    first = axis.evidence[0]
    assert first.label == "unpinned requirements"
    assert "12 vulnerabilities" in first.detail
    assert first.path == "requirements_local_models.txt"
    # A slot is reserved for the row, so the list stays within the cap and the
    # page's "N most severe of M" counts findings only (Codex leg).
    assert len(axis.evidence) == MAX_EVIDENCE_PER_AXIS
    assert axis.evidence_omitted == 80 - (MAX_EVIDENCE_PER_AXIS - 1)


def test_no_disclosure_row_when_nothing_was_withheld() -> None:
    axis = _deps_axis(_DepsResult([_dep(Severity.HIGH, Decimal("7.5"), 1, direct=True)]),
                      READABLE)
    assert all(e.label != "unpinned requirements" for e in axis.evidence)


def test_findings_that_deduct_lead_and_test_code_says_it_does_not() -> None:
    from dataclasses import replace

    served = [_code(Severity.MEDIUM, Confidence.MEDIUM, i) for i in range(60)]
    tests = [replace(_code(Severity.CRITICAL, Confidence.MEDIUM, 100 + i), in_test=True)
             for i in range(5)]
    result = _CodeResult(tests + served)
    result.score = 0
    axis = _code_axis(result, READABLE)
    assert len(axis.evidence) == MAX_EVIDENCE_PER_AXIS
    assert all(e.deducts for e in axis.evidence)  # the cap filled with served code
    assert "5 findings in test code are listed but not deducted" in axis.reason

    small = _code_axis(_CodeResult(tests[:1] + served[:2]), READABLE)
    assert [e.deducts for e in small.evidence] == [True, True, False]
    assert small.evidence[-1].detail.startswith("Test code — listed, not deducted")


def test_listed_findings_follow_every_deducting_one_and_say_why() -> None:
    """`feed._comparable` relies on the order: a shown non-deducting finding
    proves no deducting one was hidden behind the cap."""
    from dataclasses import replace

    served = [_code(Severity.MEDIUM, Confidence.MEDIUM, i) for i in range(2)]
    listed = [replace(_code(Severity.CRITICAL, Confidence.MEDIUM, 50), listed=True)]
    tests = [replace(_code(Severity.CRITICAL, Confidence.MEDIUM, 100), in_test=True)]
    axis = _code_axis(_CodeResult(tests + listed + served), READABLE)
    assert [e.deducts for e in axis.evidence] == [True, True, False, False]
    assert axis.evidence[2].detail.startswith("Listed, not deducted")
    assert axis.evidence[3].detail.startswith("Test code — listed, not deducted")
    assert "1 finding from checks whose precision is not yet measured is listed" in axis.reason


def test_an_unmeasured_ecosystem_narrows_the_coverage_it_claims() -> None:
    """`ai.emberverse/emberverse`: withholding resolved Python versions turned
    a fabricated 0 into a 100 at `assessed_weight` 1 — npm measured, Python
    never. The axis now covers half, and names whose gap the rest is."""
    result = _DepsResult([], unattributed=79,
                         loose=("ember6/dna/requirements.txt", "requirements_local_models.txt"))
    result.score = 100
    axis = _deps_axis(result, READABLE)
    assert axis.score == 100
    assert axis.assessed_weight == "0.33"  # one lockfile of three files, rounded down
    assert axis.unmeasured_faults == ("publisher",)
    assert "2 requirements files" in axis.reason


def test_a_loose_file_beside_a_pinned_one_still_narrows_coverage() -> None:
    """Coverage by ECOSYSTEM read PyPI as measured once any PyPI lock existed,
    so a loose nested requirements file's withheld findings left the axis at
    `assessed_weight` 1 (Codex leg, 2026-10-07)."""
    result = _DepsResult([], unattributed=3, loose=("tools/requirements.txt",),
                         lockfiles=("requirements.txt",))
    result.score = 100
    axis = _deps_axis(result, READABLE)
    assert axis.assessed_weight == "0.5"
    assert axis.unmeasured_faults == ("publisher",)


def test_a_nested_sub_projects_lockfile_narrows_coverage_as_our_gap() -> None:
    """`io.github.tlkc888-Jenkins/joy` scored 0 from three lockfiles under
    `docs/autogpt_research/` that pin a research tree, not the server. Set
    aside, they are units the score did not measure — never silently dropped,
    which would publish the root lock's number at full coverage — and the gap
    is ours, since the tree cannot say whether such a lock is the server's."""
    nested = ("docs/research/backend/poetry.lock", "templates/site/package-lock.json")
    result = _DepsResult([], nested=nested, lockfiles=("package-lock.json",))
    result.score = 100
    axis = _deps_axis(result, READABLE)
    assert axis.score == 100
    assert axis.assessed_weight == "0.33"  # one measured of three, rounded down
    assert axis.unmeasured_faults == ("project",)
    assert "2 dependency files (docs/research/backend/poetry.lock" in axis.reason
    # "each sits", never "sub-projects, each with its own": two can share one.
    assert "were not read as this server's — each sits inside a nested sub-project" in axis.reason
    assert "whether any of them also covers the server" in axis.reason
    assert "requirements file" not in axis.reason
    assert axis.reason.endswith("the 1 lockfile that was")


def test_loose_and_nested_units_are_each_named_with_their_own_fault() -> None:
    result = _DepsResult([], loose=("tools/requirements.txt",),
                         nested=("examples/app/package-lock.json",),
                         lockfiles=("package-lock.json", "uv.lock"))
    result.score = 90
    axis = _deps_axis(result, READABLE)
    assert axis.assessed_weight == "0.5"  # two measured of four
    assert axis.unmeasured_faults == ("project", "publisher")
    assert "1 requirements file (tools/requirements.txt)" in axis.reason
    assert ("1 dependency file (examples/app/package-lock.json) was not read as "
            "this server's — it sits inside") in axis.reason
    assert axis.reason.endswith("the 2 lockfiles that were")


def test_a_test_or_vendored_lockfile_is_named_and_costs_no_coverage() -> None:
    """com.nlqdb/nlqdb's `tests/e2e/mcp/bun.lock` is not the server's (Code
    Safety's test-code ruling; `EXCLUDED_DIRS` for vendored trees), so the
    score's coverage is untouched, but what was left out is still said."""
    result = _DepsResult([], set_aside=("tests/e2e/mcp/bun.lock",))
    result.score = 100
    axis = _deps_axis(result, READABLE)
    assert axis.score == 100 and axis.assessed_weight == "1"
    assert axis.unmeasured_faults == ()
    assert axis.reason == (
        "1 dependency file in a test or excluded directory (tests/e2e/mcp/bun.lock) "
        "was not read as this server's")


def test_an_unrecognised_dependency_file_narrows_coverage_as_our_gap() -> None:
    """A kind this check does not count (composer.lock, an SBOM) may be the
    server's: an unmeasured unit, never a deduction nobody decided on, and
    never silently dropped at full coverage."""
    result = _DepsResult([], unrecognised=("composer.lock",))
    result.score = 100
    axis = _deps_axis(result, READABLE)
    assert axis.assessed_weight == "0.5"
    assert axis.unmeasured_faults == ("project",)
    assert ("1 dependency file (composer.lock) was not read as this server's — it is "
            "of a kind this check does not count as a lockfile") in axis.reason
    assert axis.reason.endswith("the 1 lockfile that was")


def test_a_finding_listed_but_not_scored_does_not_claim_to_deduct() -> None:
    findings = [_dep(Severity.HIGH, Decimal("7.5"), 1, direct=True),
                _dep(Severity.HIGH, Decimal("7.5"), 2, direct=None)]
    result = _DepsResult(findings)
    result.unscored_findings = 1
    axis = _deps_axis(result, READABLE)
    assert {e.label.split(" ")[0]: e.deducts for e in axis.evidence} == {
        "pkg1": True, "pkg2": False}


def test_coverage_counts_advisories_not_installed_versions() -> None:
    """One scorable advisory at nine versions beside one with no CVSS is half
    measured. Counted by occurrence it read as 90%."""
    from dataclasses import replace

    from mcpwatchman.workers.scanner.osv_check import mark_repeats

    one = _dep(Severity.HIGH, Decimal("7.5"), 1, direct=True)
    unplaced = replace(one, osv_id="GHSA-none", aliases=(), severity=None, cvss=None)
    installed = [replace(one, version=str(v)) for v in range(9)]
    result = _DepsResult(mark_repeats([*installed, unplaced]))
    result.unscored_findings = 1
    axis = _deps_axis(result, READABLE)
    assert axis.assessed_weight == "0.5"
    assert [e.deducts for e in axis.evidence].count(True) == 1
    assert sum("counted once" in e.detail for e in axis.evidence) == 8


def test_a_client_side_request_is_listed_and_says_why() -> None:
    base = dict(rule_id="r", severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                message="m", path="a.ts", line=1, excerpt="")
    axis = _code_axis(_CodeResult([CodeFinding(**base, client_side=True),
                                   CodeFinding(**base)]), READABLE)
    assert [e.deducts for e in axis.evidence] == [True, False]
    assert axis.evidence[1].detail.startswith("Client code — listed, not deducted")
    assert "1 request made by browser or mobile code is listed" in axis.reason
