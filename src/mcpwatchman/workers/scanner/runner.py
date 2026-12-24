"""One server, all five axes, one serialisable report (`02` §208, `04` §2).

The orchestrator every surface reads from: resolve a registry entry's declared
source, fetch it, inventory it, run the five axes, and hand back a structure
that renders without needing any of them again.

**Two invariants, and both exist to stop a surface publishing more than we
measured.**

**The composite is absent from the report, not merely unrendered.** `03` §9
gates it on calibration and `weights.composite_published()` is False, so the
report carries no composite field at all. A surface cannot omit what it was
never handed, and a template that wanted one would have to fail rather than
quietly print an uncalibrated number.

**Every axis is `AxisScore`, and `score=None` is a first-class answer.** A
server whose repository 404s, one written in Rust, one with no lockfile — each
produces a real reason and no number. `None` and `0` are opposite claims about a
server and collapsing them is the failure this whole codebase is shaped against.
"""

from __future__ import annotations

import re
import shutil
import tempfile
from collections.abc import Sequence
from dataclasses import KW_ONLY, asdict, dataclass, field, replace
from datetime import UTC, date, datetime
from decimal import ROUND_DOWN, Decimal
from pathlib import Path
from typing import Any

from mcpwatchman import __version__
from mcpwatchman.slug import slugify
from mcpwatchman.workers.crawler.registry import (
    RegistryEntry,
    SourceKind,
    resolve_source,
)
from mcpwatchman.workers.scanner.auth_check import assess_auth
from mcpwatchman.workers.scanner.forge import ForgeOutcome, fetch_signals, parse_repo_url
from mcpwatchman.workers.scanner.install_resolution import InstallResolution
from mcpwatchman.workers.scanner.install_resolution import resolve as resolve_install
from mcpwatchman.workers.scanner.install_scripts import RULE_ID as INSTALL_SCRIPT_RULE
from mcpwatchman.workers.scanner.inventory import enumerate_tree
from mcpwatchman.workers.scanner.maintenance_check import (
    MaintenanceSignals,
    assess_maintenance,
)
from mcpwatchman.workers.scanner.osv_check import assess_dependency_health
from mcpwatchman.workers.scanner.reachability import (
    Fault,
    SourceAvailability,
    SourceState,
    from_exception,
    redact_cgnat,
)
from mcpwatchman.workers.scanner.semgrep_check import (
    SemgrepResult,
    SemgrepStatus,
    assess_code_safety,
)
from mcpwatchman.workers.scanner.source import SourceSpec, SourceUnreachableError, fetch
from mcpwatchman.workers.scanner.transparency_check import assess_transparency
from mcpwatchman.workers.scanner.transport_check import assess_transport
from mcpwatchman.workers.scoring.axes import AxisResult
from mcpwatchman.workers.scoring.composite import Confidence, Severity, dec
from mcpwatchman.workers.scoring.weights import (
    CURRENT_METHODOLOGY_VERSION,
    composite_published,
)

AXES = (
    "code_safety",
    "auth_posture",
    "maintenance",
    "dependency_health",
    "transparency",
)


@dataclass(frozen=True, slots=True)
class Evidence:
    """One artefact backing a score (`03` §10: no point without a trail)."""

    label: str
    detail: str = ""
    path: str = ""
    line: int = 0
    excerpt: str = ""
    url: str = ""
    # Structured for a FINDING (a rule hit or a vulnerability), empty for a
    # sub-check's prose: the rule id or OSV id, and the finding's own severity.
    # `label` carries both too, but as display text — and a feed that parsed
    # its own labels would break silently the day the wording changed.
    finding: str = ""
    severity: str = ""
    # When this finding first appeared on a page already being tracked, stamped
    # at publication (`mcpwatchman.feed.stamp_first_seen`). `None` means it was
    # there when tracking began — not that it is new. What the Atom feed reads.
    first_seen: str | None = None
    # False for a finding listed but not scored — test code (`CodeFinding.in_test`).
    deducts: bool = True


@dataclass(frozen=True, slots=True)
class AxisScore:
    """One axis's published result.

    `score is None` means NOT ASSESSED and `reason` then says why. It never
    means zero. `assessed_weight` is the share of the axis actually measured,
    as a string so the exact fraction survives JSON — a surface printing
    `score` without it is publishing a number it cannot support.
    """

    axis: str
    score: int | None
    reason: str = ""
    assessed_weight: str = "1"
    # ⚠ EVERYTHING BELOW IS KEYWORD-ONLY, and it is not a style preference.
    # This class is built positionally throughout — `AxisScore("code_safety",
    # None, reason, "0")` — so inserting `fault` as a fifth field silently
    # reinterpreted the two five-positional calls that passed `evidence`
    # there: the evidence tuple landed in `fault` and the evidence went empty,
    # on the only two axes that carry findings. **824 tests passed**, because
    # `test_findings_carry_the_evidence_they_claim` iterates the evidence list
    # and an empty one iterates vacuously. mypy caught it; nothing else did.
    # The keyword boundary makes the next field insertion unable to do this.
    _: KW_ONLY
    # WHOSE gap this is, when `score is None`. Meaningless when a score
    # exists, and read only for the unassessed case.
    #
    # ⚠ **THE ATTRIBUTION WAS COMPUTED AND DISCARDED FOR AS LONG AS THIS
    # REPORT HAS EXISTED.** `reachability.SourceState.publisher_fault` has
    # drawn the ours-vs-theirs line since the fetch stage was written, and
    # nothing read it; one stage later `SemgrepStatus.UNAVAILABLE` meant both
    # "semgrep is not on PATH" (ours) and "no source in a covered language"
    # (theirs), and this class flattened them into an identical `score=None`
    # plus a sentence. The sentence is the damage: a run with no scanner
    # binaries would have published *"semgrep is not on PATH; it ships in the
    # `workers` extra"* as the reason 500 third-party servers went unscored.
    #
    # `cohort.publication_errors` refuses `environment` and `unattributed`.
    # The default being the refused one is deliberate — a new axis that
    # forgets to attribute costs a failed run, not a public page.
    # ⚠ `None` WHEN A SCORE EXISTS, not the default token. Emitting a word
    # here on a scored axis published `fault: "publisher"` beside a real
    # number — an attribution for a gap that does not exist — while the JSON
    # API's own note told agents only two values appear and only on gaps.
    # That is the `llms.txt` class of defect this repo has paid for once
    # already: a confident claim on a machine surface, addressed to the
    # audience least able to notice it is wrong.
    fault: str | None = None
    # How many findings this axis produced that are NOT in `evidence`.
    #
    # ⚠ **A TRUNCATION THAT DOES NOT SAY SO IS A LIE ABOUT THE SCORE'S BASIS.**
    # `03` §10 commits us to a trail for every point, and the deduction ladder
    # does NOT stop at the cap: `_STACKING_TAIL` is 0.10, not 0, so finding
    # 4,000 still subtracts something. So this cannot be described as "the rest
    # changed nothing" — the honest statement is that the score was computed
    # over all of them and the page lists the worst `MAX_EVIDENCE_PER_AXIS`.
    #
    # It exists because one server — `ai.klavis/strata`, 4,155 vulnerable
    # dependencies — was a megabyte of a 4.8 MB published file, 21% of every
    # reader's download for one page nobody scrolls to the end of.
    evidence_omitted: int = 0
    # WHOSE gaps were renormalised AWAY inside this axis — the sub-checks that
    # abstained while the axis still scored.
    #
    # ⚠ `fault` ABOVE CANNOT REPRESENT THIS, and the difference is not a nuance.
    # It answers "whose gap is this axis", and is `None` the moment a score
    # exists — so an axis that scored 80 of a 0.65 coverage because OUR tool
    # died carries no attribution at all, and `cohort.unpublishable_gaps`
    # examines only axes with no score. Measured with `detect-secrets` timing
    # out: Auth Posture 85 -> 80, coverage 0.85 -> 0.65, publication reporting
    # ZERO gaps, and the published sentence naming our own toolchain as a fact
    # about a third party. A partly-measured axis is exactly where an
    # environment gap hides, because the number looks like an answer.
    unmeasured_faults: tuple[str, ...] = ()
    evidence: tuple[Evidence, ...] = ()

    @property
    def assessed(self) -> bool:
        return self.score is not None

    @property
    def partial(self) -> bool:
        return self.assessed and self.assessed_weight not in ("1", "1.00")


@dataclass(frozen=True, slots=True)
class ServerReport:
    """Everything a per-server page needs, and nothing it may not publish."""

    name: str
    version: str
    slug: str
    scanned_at: str
    methodology_version: str = CURRENT_METHODOLOGY_VERSION
    scanner_version: str = __version__
    ruleset_version: str = ""
    repository_url: str = ""
    # The published package the registry entry declares, as a source spec
    # (`npm:@scope/name@1.0.0`, `pypi:name@1.0`) — empty when there is none and
    # the repository itself is the source. What lets a consumer, and the CLI,
    # find a server by the name they would install it under (`07` §3.1).
    package: str = ""
    source_state: str = SourceState.NOT_ATTEMPTED.value
    # WHAT was unreachable — "repository", "package", or "".
    #
    # ⚠ `source_state` alone was not enough, and the gap reached the live
    # site as a false statement about a named third party. An npm 404 sets
    # state=unreachable, and four surfaces re-expressed that as "declares a
    # repository nobody can read" — including for a server whose GitHub
    # repository resolves fine. Its own page said "package" correctly while
    # the roster, the homepage tally and llms.txt said "repository": the
    # site contradicted itself, and `08-disclosure-policy.md` requires
    # factual. One judgement expressed at five sites, fixed at one.
    source_subject: str = ""
    source_reason: str = ""
    transport: str = ""
    transport_mismatch: bool = False
    # False when neither version tag resolved and `fetch_git` fell back to the
    # default branch; **None when nothing was fetched at all.**
    #
    # ⚠ It defaulted to `True`, so 7 of 40 published servers asserted "this IS
    # the released version" about a revision nobody read — an affirmative claim
    # on a path that never established it. The page hides the field when true;
    # the JSON API, a primary surface, serves it verbatim.
    ref_matched_version: bool | None = None
    # The commit of the repository tree this report read: the source itself
    # when it is a repository, or the declared repository Code Safety was
    # scored on for a build-output-only package — at most one repository is
    # read per report, so one field is unambiguous. None: no repository was
    # read, or the report predates the field. A tag can move and a branch tip
    # always does; this is what makes a scan reproducible at the tree it read.
    repository_commit: str | None = None
    # What the REGISTRY said about this server when this report was published,
    # which is a different question from whether its source could be read.
    #
    # `"listed"` on every report the scanner produces, because a report is
    # produced from a registry entry. The publisher sets `"delisted"` when a
    # pinned server has left the registry's listing: its page stays — the URL
    # is a promise (`mcpwatchman.cohort`) — carrying the last scan taken while
    # it was listed, and `registry_note` says so with both dates. Silence there
    # would leave an old scan reading as a current one.
    registry_state: str = "listed"
    registry_note: str = ""
    files_scanned: int = 0
    files_pruned: int = 0
    axes: dict[str, AxisScore] = field(default_factory=dict)
    # What an install of a registry-published npm/PyPI package would resolve,
    # from deps.dev (`install_resolution`). LISTED, never scored, never an
    # axis: None for a repository source, or a record that predates it.
    install_resolution: dict[str, Any] | None = None

    @property
    def assessed_axes(self) -> int:
        return sum(1 for a in self.axes.values() if a.assessed)

    @property
    def is_non_assessment(self) -> bool:
        """No axis could be scored — the explicit non-assessment (`STATE`, ruling
        2026-09-15): such a server gets a page stating what was not evaluated and
        why, rather than a score or an absence."""
        return self.assessed_axes == 0

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready. Deliberately carries no composite — see the module docstring."""
        # A tripwire, not a runtime condition: no input can reach it. It fires
        # the day calibration flips the gate, which is exactly when this report
        # shape needs revisiting — a raise rather than an `assert`, because
        # `python -O` strips asserts and would remove the tripwire silently.
        if composite_published(self.methodology_version):
            raise RuntimeError(
                f"composite_published({self.methodology_version}) is now True, but "
                "ServerReport carries no composite field. Decide deliberately how "
                "the composite reaches a surface before shipping this."
            )
        payload = asdict(self)
        payload["axes"] = {k: asdict(v) for k, v in self.axes.items()}
        # ONE chokepoint, default-on, over every string the report publishes —
        # not per field, because the next text field would be the one that
        # forgot (base.md § Canonical homes → the structural remedy).
        return _redacted(payload)


# A Python str holds a non-BMP character as ONE code point, so any surrogate in
# one is lone — a non-UTF-8 file name decoded with `surrogateescape`. `json`
# writes it as `\udcXX`, and the site's build REJECTS that escape ("lone leading
# surrogate in hex escape"): one such name in a scanned repository failed the
# whole site build, every page, every night (measured 2026-10-07). Replaced
# with U+FFFD here, at the one chokepoint every published string passes.
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _redacted(value: Any) -> Any:
    """`reachability.redact_cgnat` applied to every string in a JSON-ready value,
    with lone surrogates replaced (`_LONE_SURROGATE`)."""
    if isinstance(value, str):
        return redact_cgnat(_LONE_SURROGATE.sub("\ufffd", value))
    if isinstance(value, dict):
        return {k: _redacted(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redacted(v) for v in value]
    return value


def _gap_fault(default: Fault, availability: SourceAvailability) -> Fault:
    """`default`, unless our own fetch failed — then it is ours, whatever else.

    An ENVIRONMENT fault upstream cannot be reported downstream as the
    publisher's gap: if we never got their source for reasons on our side,
    every axis that needed it is unassessed because of us. `reachability`
    already says so in prose — *"reasons on our side … retryable and not a
    finding about the server"* — and published it anyway.
    """
    upstream = availability.state.fault
    return upstream if upstream is Fault.ENVIRONMENT else default


def _from_axis_result(
    result: AxisResult,
    reason_when_unassessed: str = "",
    *,
    fault: Fault = Fault.UNATTRIBUTED,
) -> AxisScore:
    """Project a sub-check-scored axis (`03` §4, §5, §7) onto the report shape."""
    evidence = tuple(
        Evidence(
            label=sub.name,
            # ⚠ THE EVIDENCE PROSE GOES IN `detail`, and putting it anywhere
            # else has now failed in both directions. It was first assigned to
            # `path`, so the page rendered "declared endpoint(s) are HTTPS: …"
            # as a file location; the fix filtered non-paths out of that field
            # and carried the prose NOWHERE, leaving a scored sub-check with
            # `detail: "scored 80"` and no trail at all. `03` §10 owes a reason
            # for every point, and for these three axes the prose IS the
            # evidence — there is no file to cite.
            detail=(
                "; ".join(sub.evidence) if sub.evidence
                else (sub.reason if sub.score is None else f"scored {sub.score}")
            ),
            # `path` only when the string genuinely names an artefact.
            path=_as_path(sub.evidence[0]) if sub.evidence else "",
        )
        for sub in result.subchecks
    )
    reason = ""
    if result.score is None:
        unassessed = [s.reason for s in result.unassessed if s.reason]
        reason = reason_when_unassessed or (unassessed[0] if unassessed else "")
    return AxisScore(
        axis=result.axis,
        score=result.score,
        reason=reason,
        assessed_weight=_fmt(result.assessed_weight),
        fault=None if result.score is not None else fault.value,
        # ⚠ EVERY abstention, not only the ones that differ from the axis. The
        # filter here was `and s.fault`, which silently dropped the default —
        # so a sub-check that forgot to attribute vanished instead of being
        # refused, which is the fail-open this whole field exists to close.
        #
        # ⚠ AND THE UPSTREAM TAKE-BACK APPLIES PER SUB-CHECK, which is the case
        # the axis level alone cannot cover. `_gap_fault` already says that if
        # OUR fetch failed, the gap is ours whatever else — but an axis can
        # still SCORE through a sub-check that needs no source: Auth Posture
        # reads transport off the registry manifest, so a fetch we broke leaves
        # it scored at 0.25 coverage with its other three sub-checks abstaining.
        # Attributed on their own merits those read `publisher`, which is false
        # and publishable — the exact pair that lets our failure onto a page.
        unmeasured_faults=tuple(sorted({
            fault.value if fault is Fault.ENVIRONMENT else s.fault
            for s in result.subchecks if s.score is None
        })),
        evidence=evidence,
    )


# `03` §10 owes a trail for every point, and a reader owes nothing to the
# 4,000th entry of a list. 50 is a surface-size decision rather than a
# methodological one: it is far past where a page stays readable and far past
# where the stacking ladder is still moving the number materially.
# Prefixed to the path of a finding read from the published package when the
# rest of the axis was scored on the declared repository: the two trees
# share relative paths, and the reader must know which one a line is in.
PACKAGE_PATH_PREFIX = "published package: "

MAX_EVIDENCE_PER_AXIS = 50

# Derived from the enum's own declaration order, never a parallel list — a
# severity added to `Severity` would otherwise sort as unknown here while
# every test stayed green.
_SEVERITY_RANK = {level: rank for rank, level in enumerate(Severity)}
# Same construction, same reason. Note `.value` would NOT work here: both enums
# are StrEnums, so sorting on the string puts "high" after "critical" by luck
# and after "medium" by alphabet.
_CONFIDENCE_RANK = {level: rank for rank, level in enumerate(Confidence)}


def _worst_first(
    findings: Sequence[Any], tiebreak, cap: int | None = MAX_EVIDENCE_PER_AXIS
) -> tuple[list[Any], int]:
    """The worst `cap` findings (all of them for None), and how many were left out.

    ⚠ **SEVERITY IS THE ONLY KEY SHARED HERE. The deduction TABLE is not, and
    must not be.** `03` §3 keys on (severity, confidence) and `03` §6 on
    (severity, direct-vs-transitive); every row differs, and `CLAUDE.md` is
    explicit that borrowing one for the other compiles and returns a
    confidently wrong number. So each caller passes its own `tiebreak` and no
    table crosses this boundary.

    Sorting applies whether or not the cap bites. A page whose worst finding is
    35th because that is the order semgrep emitted is worse for every reader,
    and making the order depend on the list's LENGTH would mean two servers'
    pages are ordered by different rules.
    """
    ordered = sorted(
        findings,
        key=lambda f: (_SEVERITY_RANK.get(f.severity, len(_SEVERITY_RANK)), tiebreak(f)),
    )
    if cap is None:
        return ordered, 0
    return ordered[:cap], max(len(ordered) - cap, 0)


_BARE_ARTEFACTS = frozenset(
    {"LICENSE", "LICENCE", "COPYING", "NOTICE", "README", "DOCKERFILE",
     "MAKEFILE", "CHANGELOG", "SECURITY", "CODEOWNERS"}
)


def _as_path(value: str) -> str:
    """The evidence string if it plausibly names a file, else empty.

    Deliberately conservative: prose in a path field is worse than an empty
    path field, because the page renders one as a location a reader could go
    and check.
    """
    candidate = value.strip()
    if not candidate or " " in candidate or len(candidate) > 200:
        return ""
    if "/" in candidate or "." in candidate:
        return candidate
    # Extensionless artefacts are real files and the dot-or-slash test drops
    # them: `Dockerfile` and `LICENSE` are exactly the kind of thing a
    # sub-check would cite. Named rather than inferred, because a bare word
    # with no separator is otherwise indistinguishable from a one-word
    # sentence fragment.
    return candidate if candidate.upper() in _BARE_ARTEFACTS else ""


def _fmt(value: Decimal) -> str:
    return format(value.normalize(), "f")


def scan_entry(
    entry: RegistryEntry,
    workspace: Path | None = None,
    *,
    version: str = CURRENT_METHODOLOGY_VERSION,
    evidence_cap: int | None = MAX_EVIDENCE_PER_AXIS,
    commit: str | None = None,
) -> ServerReport:
    """Scan one registry entry end to end and return its publishable report.

    `commit` pins the repository read to one tree — the primary source when it
    is a repository, else the declared repository Code Safety falls back to —
    instead of resolving the version (calibration: a gold entry pins what its
    audit read). The report's `repository_commit` says what was actually read.

    `evidence_cap=None` keeps every Code Safety finding as evidence. The cap is
    a page-size decision; calibration needs the whole list, because a label
    whose finding merely fell past the cap is not a label whose finding is gone.

    Never raises for a server's own defects. A repository that cannot be read is
    an OUTCOME — `reachability` decides whose fault it was — and the report says
    so on every axis that needed the source, which is all five.
    """
    scanned_at = datetime.now(UTC).isoformat(timespec="seconds")
    resolution = resolve_source(entry)
    repo_url = entry.repository.url if entry.repository else ""

    # Bound to a concrete Path before use: the ternary form left it
    # `Path | None`, which is true of the expression and false of the value —
    # and the one place that difference bites is `shutil.rmtree`, which would
    # be handed None only if the invariant were ever broken.
    ws = workspace if workspace is not None else Path(tempfile.mkdtemp(prefix="mcpw-scan-"))
    ref_matched: bool | None = None
    repo_commit: str | None = None
    # A pin reaches the supplement only when the primary is a package: it names
    # ONE repository tree, and a repository primary is that tree.
    supplement_pin = commit
    owned = workspace is None

    availability = SourceAvailability(SourceState.NOT_ATTEMPTED, repo_url)
    root: Path | None = None
    try:
        if not (resolution.scannable and resolution.primary):
            availability = SourceAvailability(
                SourceState.NOT_DECLARED, repo_url,
                detail=resolution.skip_reason or "",
            )
        else:
            try:
                spec = SourceSpec.parse(resolution.primary)
                if spec.kind in (SourceKind.GITHUB, SourceKind.GITLAB):
                    fetched = fetch(spec, ws, commit=commit)
                    supplement_pin = None
                else:
                    fetched = fetch(spec, ws)
                root = fetched.scan_root
                repo_commit = fetched.commit
                # `fetch_git` falls back to the default branch when neither
                # version tag resolves, and says so in `ref_matched_version`.
                # Dropping that published a score for BRANCH-TIP code under the
                # released version's number, with nothing on the page to say
                # which revision was actually read — the precise failure
                # `CLAUDE.md`'s refs/tags rule exists to prevent, reintroduced
                # one layer up by discarding the signal that detects it.
                ref_matched = fetched.ref_matched_version
                availability = SourceAvailability(SourceState.FETCHED, repo_url)
            except Exception as exc:  # noqa: BLE001 - classified, never swallowed
                # Attribute the failure to what was actually FETCHED. The
                # primary may be an npm or PyPI package, and a 404 there says
                # nothing about the declared repository — which may be healthy,
                # or may not exist. Blaming it would be a published accusation
                # about a party we never contacted.
                from_a_repo = resolution.kind in (SourceKind.GITHUB, SourceKind.GITLAB)
                attributed = repo_url if from_a_repo else resolution.primary
                availability = from_exception(exc, attributed)

        return _assemble(
            entry, resolution, availability, root, scanned_at, version, ref_matched,
            workspace=ws, evidence_cap=evidence_cap,
            repository_commit=repo_commit, supplement_pin=supplement_pin,
        )
    finally:
        if owned:
            shutil.rmtree(ws, ignore_errors=True)


def _scan_date(scanned_at: str) -> date:
    """The scan's own date, so a re-run against stored signals reproduces it.

    `03` §5's ladders are all "days since", so the answer moves with the clock.
    Deriving it from `scanned_at` rather than calling `date.today()` is what
    makes a report recomputable from its own published timestamp — which is the
    claim `06` makes for every number on the site.
    """
    try:
        return datetime.fromisoformat(scanned_at).date()
    except ValueError:
        return datetime.now(UTC).date()


def _forge_signals(entry, scanned_at: str) -> ForgeOutcome:
    """`03` §5's forge signals for this entry, or whose gap it is that there are none.

    ⚠ **Never raises.** `scan_entry`'s contract is that a server's own defects
    are outcomes, and the forge honours it: an unreadable repository comes back
    as a `PUBLISHER` outcome. The bare `except` is for the third class — a bug
    of ours in the fetch path — which must degrade this axis rather than lose
    the other four. It is attributed `ENVIRONMENT`, so it is refused at
    publication and retried instead of reaching a page.
    """
    url = entry.repository.url if entry.repository else ""
    try:
        return fetch_signals(url, as_of=_scan_date(scanned_at))
    except Exception as exc:  # noqa: BLE001 - attributed to us, never published
        return ForgeOutcome(
            MaintenanceSignals(fault=Fault.ENVIRONMENT.value),
            Fault.ENVIRONMENT,
            f"the maintenance fetch failed unexpectedly ({type(exc).__name__}); "
            "this is retryable and is not a finding about the server",
        )


def _install_resolution(
    resolution, artifact: str, workspace: Path | None
) -> dict[str, Any]:
    """The listed deps.dev block for a published package (ruling 2026-11-06, 1a).

    ⚠ **Never raises**, as `_forge_signals` does not: a defect of ours in this
    path must cost this block, never the server's report. Nothing here is
    scored, so no fault on it can reach a publication gate; an unexpected
    exception is still attributed `environment`, never to the publisher.

    `fetched_at` is stamped here, when deps.dev is asked, not at scan start:
    the page and the API say it is when we asked, and a long scan can cross
    a UTC midnight first (Codex leg, 2026-11-09).
    """
    asked = datetime.now(UTC).isoformat(timespec="seconds")
    try:
        spec = SourceSpec.parse(resolution.primary)
        return resolve_install(
            artifact, spec.identifier, spec.version, fetched_at=asked,
            workdir=workspace or Path(tempfile.gettempdir()),
        ).to_dict()
    except Exception as exc:  # noqa: BLE001 - one block, attributed to us
        return InstallResolution(
            status="unavailable", fault=Fault.ENVIRONMENT.value, fetched_at=asked,
            reason=f"the resolution failed unexpectedly ({type(exc).__name__})",
        ).to_dict()


def _wants_supplement(code: SemgrepResult) -> bool:
    """Whether the package's Code Safety gap is one the declared repository can fill."""
    return code.build_output_only or code.build_output_unfinished


def _with_package_hooks(result: SemgrepResult, package_result: SemgrepResult) -> SemgrepResult:
    """Add the published package's own install hooks to a repository's scan.

    npm runs the hooks in the package, so a hook the repository does not carry
    — added at publish time — would otherwise vanish when the score comes from
    the repository. Listed, like every install hook, so the score is unchanged.
    The path names the package, because the rest of the axis is the
    repository's; a hook the repository declares identically is not listed
    twice.
    """
    hooks = [f for f in package_result.findings if f.rule_id == INSTALL_SCRIPT_RULE]
    if not hooks:
        return result
    seen = {(f.path, f.excerpt) for f in result.findings if f.rule_id == INSTALL_SCRIPT_RULE}
    added = [
        replace(f, path=f"{PACKAGE_PATH_PREFIX}{f.path}")
        for f in hooks if (f.path, f.excerpt) not in seen
    ]
    if not added:
        return result
    findings = sorted((*result.findings, *added), key=lambda f: (f.path, f.line, f.rule_id))
    return replace(result, findings=tuple(findings))


def _code_from_supplement(
    package_result: SemgrepResult, supplement: str, workspace: Path, version: str,
    *, commit: str | None = None,
) -> tuple[SemgrepResult, str, str | None]:
    """Code Safety from the declared repository, for a package that ships only
    build output — or whose build output our bounded look could not finish,
    with no covered source outside it. Returns the result to publish, a note
    naming its source and which of the two it was, and the commit read (None
    when no tree was). `commit` pins that tree instead of resolving the version.

    `04` §2 is the authority: the repository supplements the package "for rules
    that benefit from full file context not present in a published tarball",
    and a tarball holding nothing but `dist/` is the limiting case. Every other
    axis still reads the package, which is what a user installs.

    Whose gap each failure is, because the package's own result is already
    `PROJECT` (we declined to read its build output):
    - the repository cannot be read, or holds no covered source either — still
      `PROJECT`, with the repository's part stated;
    - OUR fetch or scan failed — `ENVIRONMENT`, refused at publication, because
      this run could have scored it and did not.
    """
    try:
        spec = SourceSpec.parse(supplement)
        fetched = fetch(spec, workspace / "supplement", commit=commit)
    except SourceUnreachableError:
        return replace(
            package_result,
            reason=f"{package_result.reason}; the declared repository could not "
                   "be read to score instead",
        ), "", None
    except Exception as exc:  # noqa: BLE001 - classified: this run's accident
        return replace(
            package_result,
            status=SemgrepStatus.FAILED,
            reason=f"the declared repository could not be fetched to score "
                   f"instead ({type(exc).__name__})",
            explicit_fault=Fault.ENVIRONMENT,
            build_output_only=False,
        ), "", None

    tree = fetched.scan_root
    result = assess_code_safety(tree, enumerate_tree(tree), version=version)
    if not result.assessed and result.fault is Fault.PUBLISHER:
        return replace(
            package_result,
            reason=f"{package_result.reason}; the declared repository holds no "
                   "source in a covered language either",
        ), "", fetched.commit
    if not result.assessed:
        return result, "", fetched.commit
    because = (
        "the published package holds no source in a covered language outside "
        "its build output, and this scanner's bounded look inside that build "
        "output stopped before it finished"
        if package_result.build_output_unfinished else
        "the published package carries its code only as build output, which is "
        "not read as the server's own source"
    )
    note = f"scored on the declared repository at version {spec.version}, because {because}"
    result = _with_package_hooks(result, package_result)
    if commit is not None:
        # Pinned: the version was never resolved, so "at version" would be false.
        note = f"scored on the declared repository at commit {commit}, because {because}"
    elif fetched.ref_matched_version is not True:
        # None is "nobody checked", never "a tag matched" — the branch-tip
        # wording is the one that claims nothing it did not establish.
        note = (
            f"scored on the declared repository, because {because}; "
            "no tag matched this version, so the repository's default branch "
            "was read and the findings describe that code, "
            "not necessarily the release"
        )
    return result, note, fetched.commit


def _assemble(
    entry, resolution, availability, root, scanned_at, version, ref_matched=None,
    *, workspace: Path | None = None,
    evidence_cap: int | None = MAX_EVIDENCE_PER_AXIS,
    repository_commit: str | None = None,
    supplement_pin: str | None = None,
) -> ServerReport:
    # Derived from what was actually FETCHED, which is the only thing that
    # licenses a claim about it.
    subject = ""
    if availability.state is SourceState.UNREACHABLE:
        subject = (
            "repository"
            if resolution.kind in (SourceKind.GITHUB, SourceKind.GITLAB)
            else "package"
        )

    inventory = enumerate_tree(root) if root is not None else None

    transport = assess_transport(entry, root, inventory)
    # ⚠ NO PRE-SCAN HERE. This used to run `scan_secrets` and pass the result
    # in, and `assess_auth` then re-ran it on exactly the path where the first
    # call returned None — i.e. after a TIMEOUT — so a slow tree paid the
    # budget twice, doubled again by the per-server retry in
    # `ops/scan_cohort.py`. That is the failure class `CLAUDE.md` flags as
    # tracking machine state rather than the repository. The result was used
    # nowhere else, so ownership moves wholly to `assess_auth`, which is also
    # the only place that can tell a missing binary from a dead one.
    auth = assess_auth(entry, transport, root, inventory)
    transparency = assess_transparency(root, inventory, availability)
    # `03` §5's forge signals come from the API, not the tree — nothing a
    # repository ships tells you whether anyone answers its issues. The fetch
    # carries its own fault attribution because the three ways it can come back
    # empty are not the same claim: their repository is unreadable, their forge
    # is one we have not built for, or our own run failed.
    forge = _forge_signals(entry, scanned_at)
    maintenance = assess_maintenance(forge.signals, as_of=_scan_date(scanned_at))

    code = assess_code_safety(root, inventory, version=version) if root else None
    code_note = ""
    if code is not None and _wants_supplement(code) and resolution.supplement and workspace:
        code, code_note, read = _code_from_supplement(
            code, resolution.supplement, workspace, version, commit=supplement_pin
        )
        repository_commit = read or repository_commit
    # What was fetched decides only what a no-lockfile reason may say the
    # publisher could have shipped (`osv_check._PUBLISHABLE`).
    artifact = (
        resolution.kind.value
        if resolution.kind in (SourceKind.NPM, SourceKind.PYPI) else None
    )
    deps = (
        assess_dependency_health(root, inventory, version=version, artifact=artifact)
        if root else None
    )
    install = (
        _install_resolution(resolution, artifact, workspace)
        if artifact and root else None
    )

    axes: dict[str, AxisScore] = {
        # These three abstain only when there was nothing of the publisher's
        # to read — an unreachable repository, or a fetched tree whose every
        # file was oversized or excluded. Both are theirs. `_gap_fault` takes
        # it back if OUR fetch is what failed.
        "auth_posture": _from_axis_result(
            auth, availability.reason, fault=_gap_fault(Fault.PUBLISHER, availability)
        ),
        # ⚠ THIS WAS HARDCODED `PROJECT` — correct while the fetch did not
        # exist and wrong the moment it did. Maintenance now abstains for three
        # distinguishable reasons and only `forge` knows which: a repository
        # nobody can read is PUBLISHER and belongs on their page; a forge we
        # have not built for is PROJECT and is disclosed in our own voice; a
        # rate limit or a dead network is ENVIRONMENT, which
        # `cohort.publication_errors` refuses and the driver retries. A
        # constant here would have published our outage as their neglect.
        "maintenance": _from_axis_result(
            maintenance, forge.reason, fault=forge.fault
        ),
        "transparency": _from_axis_result(
            transparency,
            availability.reason,
            fault=_gap_fault(Fault.PUBLISHER, availability),
        ),
        "code_safety": _code_axis(code, availability, code_note, evidence_cap),
        "dependency_health": _deps_axis(deps, availability),
    }

    return ServerReport(
        name=entry.name,
        version=entry.version,
        slug=slugify(entry.name),
        scanned_at=scanned_at,
        methodology_version=version,
        ruleset_version=(code.ruleset_version if code else ""),
        repository_url=_repository_link(entry.repository.url if entry.repository else ""),
        package=(
            resolution.primary or ""
            if resolution.kind in (SourceKind.NPM, SourceKind.PYPI) else ""
        ),
        source_state=availability.state.value,
        source_subject=subject,
        source_reason=availability.reason,
        transport=transport.declared.value if transport.declared else "",
        transport_mismatch=bool(transport.mismatch),
        ref_matched_version=ref_matched,
        repository_commit=repository_commit,
        files_scanned=(code.files_scanned if code else 0),
        files_pruned=(code.pruned if code else 0),
        axes={k: axes[k] for k in AXES},
        install_resolution=install,
    )


def _repository_link(url: str) -> str:
    """The declared repository as a link a page may carry, or "" for none.

    The field is the publisher's free text, and the site's build refuses the
    WHOLE night over one link that is not http(s) (`site/scripts/nightly-data.mjs`).
    A GitHub address in another form (`git+https:`, `ssh:`) becomes its https
    one, never "": `ops/visibility_gate.py` reads this field to ask whether the
    repository is private, and withholds a row it cannot ask about.
    """
    url = url.strip()
    if re.match(r"https?://", url, re.I):
        return url
    ref = parse_repo_url(url)
    return f"https://github.com/{ref.slug}" if ref else ""


def _code_axis(
    result, availability, source_note: str = "",
    evidence_cap: int | None = MAX_EVIDENCE_PER_AXIS,
) -> AxisScore:
    if result is None:
        # No tree to scan, so the fetch stage owns the attribution.
        return AxisScore(
            "code_safety", None, availability.reason, "0",
            fault=availability.state.fault.value,
        )
    if not result.assessed:
        # semgrep knows which of the two it was — a missing binary or a repo
        # with no source in a covered language — and now says so.
        return AxisScore(
            "code_safety", None, result.reason, "0",
            fault=_gap_fault(result.fault, availability).value,
        )
    # Tiebreak on CONFIDENCE, which is Code Safety's own second dimension
    # (`03` §3) — a high-confidence critical belongs above a medium-confidence
    # one. `Confidence` declares HIGH first, so its rank orders correctly for
    # free; `.value` would sort alphabetically and put "high" after "medium".
    def by_confidence(f):
        return _CONFIDENCE_RANK.get(f.confidence, len(_CONFIDENCE_RANK))

    # Findings that DEDUCT lead; findings that deduct nothing — from a rule
    # whose precision is unmeasured (`listed`), then from test code — take
    # whatever room the cap leaves. `feed._comparable` relies on this order: a
    # shown non-deducting finding proves no deducting one was hidden.
    served = [f for f in result.findings if f.deducts]
    clients = [f for f in result.findings if f.client_side and not (f.in_test or f.listed)]
    listed = [f for f in result.findings if f.listed and not f.in_test]
    tests = [f for f in result.findings if f.in_test]
    shown, omitted = _worst_first(served, by_confidence, evidence_cap)
    for tail in (clients, listed, tests):
        room = None if evidence_cap is None else max(evidence_cap - len(shown), 0)
        shown_tail, omitted_tail = _worst_first(tail, by_confidence, room)
        shown, omitted = shown + shown_tail, omitted + omitted_tail
    evidence = tuple(
        Evidence(
            label=f"{f.rule_id} ({f.severity}/{f.confidence})",
            detail=(
                ("Test code — listed, not deducted: `03` §3 grades the code a "
                 "user runs. " if f.in_test else
                 "Listed, not deducted: this check is new and its precision has "
                 "not been measured, so it is shown for review and scores "
                 "nothing. " if f.listed else
                 "Client code — listed, not deducted: this request is made by a "
                 "browser or mobile app, not by the server. " if f.client_side else "")
                + f.message
            ),
            path=f.path,
            line=f.line,
            excerpt=f.excerpt,
            finding=f.rule_id,
            severity=str(f.severity),
            deducts=f.deducts,
        )
        for f in shown
    )
    reason = source_note
    if clients:
        n = len(clients)
        note = (
            f"{n} request{'' if n == 1 else 's'} made by browser or mobile code "
            f"{'is' if n == 1 else 'are'} listed but not deducted"
        )
        reason = f"{reason}; {note}" if reason else note
    if listed:
        n = len(listed)
        note = (
            f"{n} finding{'' if n == 1 else 's'} from checks whose precision is "
            f"not yet measured {'is' if n == 1 else 'are'} listed but not deducted"
        )
        reason = f"{reason}; {note}" if reason else note
    if tests:
        n = len(tests)
        note = (
            f"{n} finding{'' if n == 1 else 's'} in test code "
            f"{'is' if n == 1 else 'are'} listed but not deducted"
        )
        reason = f"{reason}; {note}" if reason else note
    if result.pruned:
        # Rendered, never silent. A reader comparing two servers deserves to
        # know that one shipped 245 files and was scored on a dozen of them.
        plural = "" if result.pruned == 1 else "s"
        verb = "was" if result.pruned == 1 else "were"
        pruned = (
            f"{result.pruned} vendored or minified path{plural} {verb} excluded "
            "before scanning; machine-generated bundles are not the server's "
            "own code"
        )
        reason = f"{reason}; {pruned}" if reason else pruned
    if result.files_unparsed:
        note = (
            f"{result.files_unparsed} file"
            f"{'' if result.files_unparsed == 1 else 's'} could not be parsed "
            f"and {'was' if result.files_unparsed == 1 else 'were'} not scanned"
        )
        reason = f"{reason}; {note}" if reason else note
    return AxisScore(
        "code_safety", result.score, reason, result.assessed_weight,
        # ⚠ PARTIAL COVERAGE IS A GAP TOO, and this constructor left it
        # unattributed while the axis published a number. semgrep can succeed
        # having parsed only part of the tree, which drops `assessed_weight`
        # below 1 — the same shape `unmeasured_faults` exists for, arriving on
        # the axes that do NOT go through `_from_axis_result`. Theirs: the
        # files that would not parse are the ones they published.
        unmeasured_faults=(
            () if result.assessed_weight in ("1", "1.00")
            else (Fault.PUBLISHER.value,)
        ),
        evidence_omitted=omitted,
        evidence=evidence,
    )


def _deps_axis(result, availability) -> AxisScore:
    if result is None:
        return AxisScore(
            "dependency_health", None, availability.reason, "0",
            fault=availability.state.fault.value,
        )
    if not result.assessed:
        return AxisScore(
            "dependency_health", None, result.reason, "0",
            fault=_gap_fault(result.fault, availability).value,
        )
    # ⚠ **DIRECTNESS OUTRANKS CVSS, because `03` §6's TABLE does.** §6 keys on
    # (severity, direct-vs-transitive) and a direct critical deducts 25 against
    # a transitive one's 15 — so ranking a severity band by CVSS alone can drop
    # a heavier-deducting direct finding to keep a lighter transitive one, and
    # the page then claims to be showing the worst 50 while omitting the worst.
    # Unknown directness sorts last: `03` §6 defines no band for it, so it
    # deducts nothing and is the cheapest thing to omit.
    #
    # This is the same table `CLAUDE.md` forbids sharing with `03` §3, which is
    # why it is applied HERE as this caller's own tiebreak rather than inside
    # `_worst_first`.
    # One slot is reserved for the disclosure row below, so the list stays
    # within the cap and every other row is a finding (Codex leg, 2026-10-07).
    cap = MAX_EVIDENCE_PER_AXIS - (1 if result.unattributed_findings else 0)

    def heaviest(f):
        return (
            0 if f.direct is True else (1 if f.direct is False else 2),
            -f.cvss if f.cvss is not None else 1,
        )

    # A repeated advisory deducts nothing, so it takes only the room left over.
    shown, omitted = _worst_first(
        [f for f in result.findings if not f.repeat], heaviest, cap
    )
    repeats, omitted_repeats = _worst_first(
        [f for f in result.findings if f.repeat], heaviest, max(cap - len(shown), 0)
    )
    shown, omitted = shown + repeats, omitted + omitted_repeats
    evidence = tuple(
        Evidence(
            label=f"{f.package} {f.version} — {f.osv_id}",
            detail=(
                # ⚠ `None` IS FALSY, so this rendered "transitive" — the exact
                # cell the scorer was changed to stop defaulting to. The axis
                # reason correctly said the finding could not be placed in
                # `03` §6's table while the evidence beside it asserted the one
                # fact we had just said we did not know. A tri-state read as a
                # boolean, one layer below the tri-state that was fixed.
                (
                    "direct" if f.direct
                    else "transitive" if f.direct is False
                    else "direct or transitive unknown — no parseable manifest "
                         "for this ecosystem"
                )
                + (f", CVSS {f.cvss}" if f.cvss is not None else ", no CVSS published")
                + (f", fixed in {f.fixed_version}" if f.fixed_version else "")
                + (" — the same advisory as another entry here, counted once"
                   if f.repeat else "")
            ),
            path=f.lockfile,
            url=f"https://osv.dev/vulnerability/{f.osv_id}" if f.osv_id else "",
            finding=f"{f.package}:{f.osv_id}",
            severity=str(f.severity) if f.severity is not None else "",
            # Listed but not scored (no CVSS, or directness unknown) says so,
            # or the JSON — and the feed — would present it as a deduction.
            deducts=f.deducts,
        )
        for f in shown
    )
    # First, so no evidence cap can hide it: what the score left out and why.
    if result.unattributed_findings:
        n = result.unattributed_findings
        evidence = (
            Evidence(
                label="unpinned requirements",
                detail=(
                    f"{n} vulnerabilit{'y' if n == 1 else 'ies'} osv-scanner "
                    "reported at versions it resolved rather than read from "
                    f"a pin ({', '.join(result.withheld_from[:3])}) "
                    f"{'is' if n == 1 else 'are'} not attributed — nobody "
                    "pinned those versions, so they say nothing about what "
                    "this server ships"
                ),
                path=next((p for p in result.withheld_from if "/" in p or "." in p), ""),
            ),
        ) + evidence
    # ⚠ `assessed_weight` was hardcoded "1" here, which is the one field the
    # whole product promises not to overstate. A vulnerability excluded from
    # the arithmetic for want of a CVSS is precisely the "of what we could
    # measure" case — narrating it in prose while the meter drew a fully
    # measured axis is the misreading `AxisMeter` exists to prevent, and the
    # site's own "partly-measured" tally counted these servers as complete.
    reason = ""
    # Distinct advisories: one repeated at nine installed versions is one
    # measured thing, not nine.
    found = sum(1 for f in result.findings if not f.repeat)
    scored = found - result.unscored_findings
    weight = "1"
    if result.findings and scored == 0:
        # EVERY finding lacked a CVSS. `dependency_axis_score` deducts nothing
        # from an empty set and returns 100 — a perfect score measured on none
        # of the vulnerabilities actually found, which is the worst possible
        # combination: a clean number over known-unassessed risk. It also
        # violated this report's own invariant that a score carries positive
        # coverage.
        return AxisScore(
            "dependency_health", None,
            f"{found} vulnerabilit"
            f"{'y was' if found == 1 else 'ies were'} found and "
            "none could be placed in `03` §6's table — no CVSS score, or an "
            "ecosystem whose manifest we cannot parse for direct-vs-transitive",
            # PROJECT: `03` §6 bands on a CVSS and defines nothing for its
            # absence, so this abstention is our methodology declining to
            # invent a band — disclosed, and nothing to do with this server.
            "0", fault=Fault.PROJECT.value,
            evidence_omitted=omitted, evidence=evidence,
        )
    if result.unscored_findings:
        plural = "y" if result.unscored_findings == 1 else "ies"
        verb = "is" if result.unscored_findings == 1 else "are"
        reason = (
            f"{result.unscored_findings} vulnerabilit{plural} could not be "
            f"placed in `03` §6's table and {verb} listed but not scored"
        )
        # ⚠ QUANTIZED, AND ROUNDED **DOWN** — both halves were missing, and
        # the result is live on the site today: two servers publish an
        # `assessed_weight` of 28 significant digits, because this was the one
        # coverage claim computed by an ad-hoc division rather than through
        # the convention `semgrep_check` already states at length. It only
        # surfaced when a wider cohort produced a server with 4,155
        # dependency findings, i.e. the first non-terminating division — at 40
        # servers the axis was scored once and divided evenly.
        #
        # Down, not half-up: `CLAUDE.md` is explicit that a coverage CLAIM is
        # the exception to rounding the published value, because 4110 of 4155
        # rounds UP to "0.99" and then to "1.00" at two more findings, which
        # publishes a partly-measured axis as fully measured — and the site
        # keys its partly-measured banner on `Number(w) < 1`, so the
        # over-claim erases its own disclosure.
        coverage = (dec(scored) / dec(found)).quantize(
            Decimal("0.01"), rounding=ROUND_DOWN
        )
        # ⚠ THE QUANTIZATION FIX CREATED THIS ONE HOUR LATER. Rounding a
        # coverage claim DOWN is right, and it means any ratio under 1% lands
        # on exactly zero — so 1 scorable finding of 101 published a real
        # score at `assessed_weight: "0"`, which is the report's own
        # contradiction (`test_a_score_never_travels_without_its_coverage`:
        # scored implies positive coverage). Measured: 1/101, 1/4155 and
        # 41/4155 all quantize to "0".
        #
        # Below 1% is not a measurement, so it abstains exactly as the
        # all-unscored case does — and the test is on the QUANTIZED value, not
        # on the ratio. `CLAUDE.md` names that precise trap: the first guard
        # written for this family compared `< 0.005` against a number produced
        # by ROUND_DOWN, and so tested a boundary that could not occur.
        if coverage == 0:
            return AxisScore(
                "dependency_health", None,
                f"{scored} of {found} vulnerabilities could be "
                f"placed in `03` §6's table — under 1% of what was found, "
                "which is too little to score the axis on",
                "0", fault=Fault.PROJECT.value,
                evidence_omitted=omitted, evidence=evidence,
            )
        weight = _fmt(coverage)
    # PROJECT, for the same reason the all-unscored branch above is: the
    # findings that could not be placed were dropped because `03` §6 bands
    # on a CVSS and defines nothing for its absence. Our methodology
    # declining to invent a band, disclosed in our own voice — never a
    # property of this server.
    faults = set() if weight in ("1", "1.00") else {Fault.PROJECT.value}
    # ⚠ A SCORE IS ONLY AS WIDE AS WHAT WAS MEASURED, counted by FILE.
    # Withholding resolved versions turned `ai.emberverse/emberverse`'s
    # fabricated 0 into a 100 at `assessed_weight` 1 — its npm lockfile
    # measured, its Python requirements never. Coverage by ECOSYSTEM was the
    # first fix and still over-claimed whenever a pinned requirements file sat
    # beside a loose one (Codex leg, 2026-10-07), so each requirements file
    # that pins nothing is a unit the score did not measure. That understates
    # coverage when the loose file repeats a lockfile, which is the direction a
    # coverage claim is allowed to err in. Theirs when the requirements pin
    # nothing; ours when a file was too large for us to read.
    # A nested sub-project's lockfile is a unit too (`OsvResult.nested_lockfiles`)
    # — ours, because whether it also covers the server cannot be told.
    requirements_files = result.loose_requirements + result.unreadable_requirements
    unmeasured_files = (
        requirements_files + result.nested_lockfiles + result.unrecognised_lockfiles
    )
    if unmeasured_files:
        measured = len(result.lockfiles)
        share = dec(measured) / dec(measured + len(unmeasured_files))
        narrowed = (Decimal(weight) * share).quantize(Decimal("0.01"), rounding=ROUND_DOWN)
        if narrowed == 0:
            # Same floor as the unscored-findings branch above: below 1% is
            # not a measurement.
            return AxisScore(
                "dependency_health", None,
                "under 1% of this server's dependencies could be measured",
                "0", fault=Fault.PROJECT.value,
                evidence_omitted=omitted, evidence=evidence,
            )
        weight = _fmt(narrowed)
        if result.loose_requirements:
            faults.add(Fault.PUBLISHER.value)
        if (result.unreadable_requirements or result.nested_lockfiles
                or result.unrecognised_lockfiles):
            faults.add(Fault.PROJECT.value)
        notes = []
        if requirements_files:
            n = len(requirements_files)
            notes.append(
                f"the dependencies in {n} requirements file{'' if n == 1 else 's'} "
                f"({', '.join(requirements_files[:3])}) were not measured — "
                # Not "pins no exact version": a loose file can pin some.
                f"{'it does' if n == 1 else 'they do'} not pin every requirement "
                "to one exact version, or could not be read whole"
            )
        if result.nested_lockfiles:
            # "dependency file", not "lockfile": osv-scanner also reports a
            # nested module's bare `go.mod`. "each sits": two can share one
            # sub-project, so the plural never claims a project apiece.
            n = len(result.nested_lockfiles)
            notes.append(
                f"{n} dependency file{'' if n == 1 else 's'} "
                f"({', '.join(result.nested_lockfiles[:3])}) "
                f"{'was' if n == 1 else 'were'} not read as this server's — "
                f"{'it sits' if n == 1 else 'each sits'} inside a nested "
                "sub-project, a directory below this one with its own package "
                "manifest, and whether "
                + ("it" if n == 1 else "any of them")
                + " also covers the server cannot be told from the tree"
            )
        if result.unrecognised_lockfiles:
            n = len(result.unrecognised_lockfiles)
            notes.append(
                f"{n} dependency file{'' if n == 1 else 's'} "
                f"({', '.join(result.unrecognised_lockfiles[:3])}) "
                f"{'was' if n == 1 else 'were'} not read as this server's — "
                f"{'it is' if n == 1 else 'they are'} of a kind this check does "
                "not count as a lockfile, or outside the files it listed, so "
                "whether " + ("it belongs" if n == 1 else "any of them belongs")
                + " to the server was not established"
            )
        note = (
            "; ".join(notes) + f" — so the score covers the {measured} "
            f"lockfile{'' if measured == 1 else 's'} that "
            f"{'was' if measured == 1 else 'were'}"
        )
        reason = f"{reason}; {note}" if reason else note
    if result.set_aside:
        # No coverage cost — a test tree's or a vendored directory's lockfile
        # is not the server's (`osv_check._set_aside`) — but never silent:
        # findings left out of a score are named, here as everywhere.
        n = len(result.set_aside)
        aside = (
            f"{n} dependency file{'' if n == 1 else 's'} in a test or excluded "
            f"directory ({', '.join(result.set_aside[:3])}) "
            f"{'was' if n == 1 else 'were'} not read as this server's"
        )
        reason = f"{reason}; {aside}" if reason else aside
    return AxisScore(
        "dependency_health", result.score, reason, weight,
        unmeasured_faults=tuple(sorted(faults)),
        evidence_omitted=omitted,
        evidence=evidence,
    )


__all__ = ["AXES", "AxisScore", "Evidence", "ServerReport", "scan_entry", "slugify"]
