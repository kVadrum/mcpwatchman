"""Gates on the pinned cohort — the promise that a published URL keeps working.

Every assertion here guards a failure that is **silent in production**: a
regeneration that drops a server writes a clean file, builds a valid site,
passes every other gate in this suite, and 404s a page that is in the sitemap
and in agents' hands. There is no error to notice, which is why the checks are
here rather than left to review.

The history is in `mcpwatchman.cohort`: nine committed generations, 140 distinct
servers published, 100 of them now gone from the live site.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from mcpwatchman import store
from mcpwatchman.cohort import (
    OUR_STATES,
    Cohort,
    CohortError,
    PinnedServer,
    carry_forward,
    load,
    mark_status,
    parse,
    pass_by,
    publication_errors,
    save,
    unpublishable_gaps,
)
from mcpwatchman.workers.scanner.runner import slugify

ROOT = Path(__file__).resolve().parents[1]
COHORT = ROOT / "ops" / "cohort.json"
DATA = ROOT / "site" / "src" / "data" / "scans.json"


def _pin(name: str, published: str = "2026-09-18") -> PinnedServer:
    return PinnedServer(name=name, slug=slugify(name), first_published=published)


# --- the module's own invariants -----------------------------------------


def test_a_malformed_file_is_never_read_as_an_empty_cohort() -> None:
    """The failure that would unpublish everything at once.

    An empty cohort is not a harmless default: it means "nothing is promised",
    so the driver would publish whatever it drew and every existing URL would
    be free to disappear. Same shape as `parse_page` refusing a 200 with no
    `servers` array, and for the same reason.
    """
    with pytest.raises(CohortError, match="no 'servers' array"):
        parse({"note": "looks fine"})
    with pytest.raises(CohortError, match="JSON object"):
        parse([])


def test_a_pinned_slug_that_no_longer_derives_from_its_name_is_a_hard_error() -> None:
    """The stored slug is the live URL; `slugify` is what the generator will emit.

    When they disagree the published page moves and nothing says so, so the
    disagreement has to be the loud event rather than the quiet one.
    """
    with pytest.raises(CohortError, match="no longer what slugify"):
        parse(
            {
                "servers": [
                    {
                        "name": "ai.example/server",
                        "slug": "some-other-page",
                        "first_published": "2026-09-18",
                    }
                ]
            }
        )


def test_two_entries_may_not_resolve_to_one_page() -> None:
    duplicate = {
        "name": "ai.example/server",
        "slug": "ai-example-server",
        "first_published": "2026-09-18",
    }
    with pytest.raises(CohortError, match="duplicate"):
        parse({"servers": [duplicate, dict(duplicate)]})


def test_first_published_must_be_a_date() -> None:
    with pytest.raises(CohortError, match="YYYY-MM-DD"):
        parse(
            {
                "servers": [
                    {
                        "name": "ai.example/server",
                        "slug": "ai-example-server",
                        "first_published": "last Tuesday",
                    }
                ]
            }
        )


def test_growth_only_ever_adds() -> None:
    """`extended_with` is the only mutation, and it cannot lose a server."""
    start = Cohort(servers=(_pin("ai.a/one"), _pin("ai.b/two")))
    grown = start.extended_with(["io.github.c/three"], on="2026-10-01")
    assert start.names < grown.names
    assert len(grown) == 3
    # Idempotent: re-growing with an already-pinned name changes nothing, and
    # in particular does not re-date it.
    again = grown.extended_with(["ai.a/one"], on="2026-12-25")
    assert again.names == grown.names
    assert {s.first_published for s in again.servers if s.name == "ai.a/one"} == {
        "2026-09-18"
    }


def test_the_cohort_is_name_ordered_so_an_append_reads_as_added_lines() -> None:
    grown = Cohort(servers=(_pin("ai.z/last"),)).extended_with(
        ["ai.a/first"], on="2026-10-01"
    )
    assert [s.name for s in grown.servers] == ["ai.a/first", "ai.z/last"]


def test_an_absent_cohort_file_is_not_an_empty_one(tmp_path: Path) -> None:
    with pytest.raises(CohortError, match="an absent pin is not an empty one"):
        load(tmp_path / "cohort.json")


def test_save_then_load_round_trips(tmp_path: Path) -> None:
    original = Cohort(servers=(_pin("ai.a/one"), _pin("io.github.b/two")))
    path = tmp_path / "cohort.json"
    save(path, original)
    assert load(path).servers == original.servers
    # ⚠ THIS TEST ASSERTED THE WEAKER CONTRACT AND SO PROTECTED THE DEFECT:
    # it required `load` to IGNORE a disagreeing `count`, which is what left
    # `"servers": []` parseable. An empty array unpublishes every page and
    # exits 0 — the one outcome `parse`'s own docstring says it refuses. The
    # count is now the cross-check that makes a half-written file loud.
    payload = json.loads(path.read_text())
    assert payload["count"] == 2
    payload["count"] = 99
    path.write_text(json.dumps(payload))
    with pytest.raises(CohortError, match="declares 99"):
        load(path)


def test_a_truncated_cohort_file_is_refused_rather_than_read_as_empty(
    tmp_path: Path,
) -> None:
    """The failure the count cross-check exists for.

    A half-written or half-edited file leaving `"servers": []` parsed to an
    empty cohort, published nothing, and exited 0 — unpublishing all 140 pages
    while reporting success. The bootstrap case (both zero) stays legal,
    because a cohort has to start somewhere.
    """
    path = tmp_path / "cohort.json"
    path.write_text(json.dumps({"count": 140, "servers": []}))
    with pytest.raises(CohortError, match="refusing a half-written file"):
        load(path)

    path.write_text(json.dumps({"count": 0, "servers": []}))
    assert len(load(path)) == 0


def test_a_deprecated_server_is_scanned_and_labelled_not_carried_forward() -> None:
    """The distinction the first real run turned up.

    `ai.haymon/database` is `deprecated` in the registry today, and 349 of
    33,081 entries are not active-and-latest — so this is an ordinary state,
    not an edge case. Its entry is still in the manifest, so its source
    resolves and the scan can be current; carrying a stale report forward
    instead would publish an old measurement while a readable repository sat
    right there.

    What the label must NOT do is read as a finding: the status is the
    publisher's word, and `03` defines no band for it.
    """
    marked = mark_status(
        {"name": "ai.example/server", "scanned_at": "2026-09-18T04:18:16+00:00"},
        status="deprecated",
        observed_on="2026-09-18",
    )
    assert marked["registry_state"] == "deprecated"
    assert "publisher's own label" in marked["registry_note"]
    assert "no axis scores it" in marked["registry_note"]
    assert "current" in marked["registry_note"]
    # The label must not disable the gap check for the server it labels.
    assert unpublishable_gaps("x", {
        "name": "x", "registry_state": marked["registry_state"],
        "axes": {"a": {"score": None, "fault": "environment", "reason": "r"}},
    }), "a relayed status turned off the publication gate"


@pytest.mark.parametrize("collision", sorted(OUR_STATES))
def test_a_registry_status_may_not_impersonate_one_of_ours(collision: str) -> None:
    """`registry_state` holds two vocabularies and only one of them is ours.

    ⚠ `mark_status` relays the registry's word VERBATIM, and
    `unpublishable_gaps` short-circuits on `CARRIED_STATES` — meaning "already
    vetted when it was published, do not re-judge". Those are the same field.
    A registry that introduced `delisted` (a natural word for it to pick, and
    `06`'s API note says new statuses are relayed as-is) would hand a
    freshly-scanned server a bypass of the publication gate: measured, an
    `environment` gap on such a report went from 1 refusal to 0, publishing
    our own broken toolchain as the reason a third party went unscored.

    Fail closed, symmetric with `carry_forward`, which already refuses a state
    outside `CARRIED_STATES`. Unreachable today — the registry uses `active`
    and `deprecated` — which is why it is installed now rather than after.
    """
    with pytest.raises(CohortError, match="collides"):
        mark_status({"name": "x"}, status=collision, observed_on="2026-09-18")


def test_the_states_we_write_are_all_reserved() -> None:
    """`listed` was missed when the set was named: a registry status of that
    word would have published an explained page under the state that promises
    readers an empty note."""
    assert {"listed", "changed", "delisted", "stale"} == OUR_STATES


@pytest.mark.parametrize(("status", "moved"), [("deprecated", False), ("active", True),
                                                ("deprecated", True)])
def test_a_page_passed_by_never_calls_its_scan_current(status: str, moved: bool) -> None:
    page = {"name": "x", "version": "1", "scanned_at": "2026-09-10T00:00:00+00:00",
            "registry_state": "deprecated", "registry_note": "The scan below is current."}
    note = pass_by(page, version="2", moved=moved, status=status,
                   observed_on="2026-12-31")["registry_note"]
    assert "current" not in note
    assert "2026-09-10" in note and "2026-12-31" in note


@pytest.mark.parametrize("raw", [".".join(["100", "64", "1", "2"]), "1.0\ud800"])
def test_registry_text_in_a_note_passes_the_same_redaction_as_a_report(raw: str) -> None:
    """One lone surrogate fails the whole site build and a CGNAT literal the
    data commit, so either would cost the night over one publisher's string."""
    page = {"name": "x", "version": "1", "scanned_at": "2026-09-10T00:00:00+00:00"}
    moved = pass_by(page, version=raw, moved=True, status=raw, observed_on="2026-12-31")
    marked = mark_status(page, status=raw, observed_on="2026-12-31")
    for text in (moved["registry_note"], marked["registry_note"], marked["registry_state"]):
        assert raw not in text
        text.encode()


def test_a_page_is_stamped_when_its_registry_line_changes_and_only_then() -> None:
    from mcpwatchman.cohort import stamp_status_change

    page = {"name": "x", "version": "1", "scanned_at": "2026-09-10T00:00:00+00:00",
            "registry_state": "listed", "registry_note": ""}
    moved = pass_by(page, version="2", moved=True, status="active", observed_on="2026-12-31")
    changed = stamp_status_change(page, moved, "t1")
    assert changed == {**moved, "status_changed_at": "t1"}
    assert "status_changed_at" not in stamp_status_change(page, dict(page), "t1")
    # A retry the same day says the same thing, whatever `checked_at` does.
    kept = carry_forward(changed, checked_on="2027-01-01", observation="o", checked_at="t2")
    kept = stamp_status_change(changed, kept, "t2")
    assert kept["status_changed_at"] == "t2"
    again = carry_forward(kept, checked_on="2027-01-01", observation="o", checked_at="t3")
    assert stamp_status_change(kept, again, "t3")["status_changed_at"] == "t2"
    # Relabelled before the field existed: a no-op retry keeps the older date.
    legacy = {k: v for k, v in kept.items() if k != "status_changed_at"}
    assert stamp_status_change(legacy, {**legacy, "checked_at": "t3"}, "t3") == {
        **legacy, "checked_at": "t3", "status_changed_at": "t2"}
    # Scanned while deprecated, then passed by: nothing was relabelled.
    fresh = {**legacy, "checked_at": "2026-09-09T00:00:00+00:00"}
    assert stamp_status_change(fresh, dict(fresh), "t3") == fresh
    # A new scan dates itself, and a page nobody had has nothing to compare.
    rescan = {**page, "scanned_at": "2027-01-02T00:00:00+00:00"}
    assert stamp_status_change(kept, rescan, "t4") == rescan
    assert stamp_status_change(None, moved, "t4") == moved


def test_a_carried_forward_report_keeps_its_scan_date_and_says_it_did() -> None:
    """The dormant path, tested here because production cannot exercise it yet.

    A pinned server that leaves the registry cannot be re-scanned, so its page
    keeps the last scan taken while it was listed. Carrying it forward SILENTLY
    would leave an old measurement reading as a current one — so the marker and
    both dates are the point of the operation, not decoration on it.
    """
    previous = {
        "name": "ai.example/server",
        "scanned_at": "2026-09-18T04:18:16+00:00",
        "registry_state": "listed",
        "registry_note": "",
        "axes": {"code_safety": {"score": 70}},
    }
    carried = carry_forward(
        previous,
        checked_on="2026-11-02",
        observation="The registry no longer lists this server",
    )
    assert carried["registry_state"] == "delisted"
    assert carried["scanned_at"] == previous["scanned_at"], (
        "the scan happened when it happened; re-dating it would publish a "
        "measurement we did not take"
    )
    assert carried["axes"] == previous["axes"]
    assert "2026-11-02" in carried["registry_note"]
    assert "2026-09-18" in carried["registry_note"]
    # The input is not mutated: the caller may still hold the previous report.
    assert previous["registry_state"] == "listed"


def test_publishing_is_refused_when_a_pinned_server_produced_no_report() -> None:
    """The driver's refusal, tested where it can be: a dropped server 404s.

    This is the case the whole mechanism exists to stop, and it is the one that
    leaves no trace — the write succeeds, the site builds, and the gap is only
    visible to whoever follows the link.
    """
    cohort = Cohort(servers=(_pin("ai.a/one"), _pin("ai.b/two")))
    problems = publication_errors(cohort, [{"name": "ai.a/one", "slug": "ai-a-one"}])
    assert len(problems) == 1
    assert "ai.b/two" in problems[0]
    assert "stop existing" in problems[0]


def test_publishing_is_refused_for_a_report_with_no_pin() -> None:
    """The other direction: a URL served without the promise to keep it.

    Not symmetry for its own sake — this is precisely how 100 pages came to
    exist and then not.
    """
    cohort = Cohort(servers=(_pin("ai.a/one"),))
    problems = publication_errors(
        cohort,
        [
            {"name": "ai.a/one", "slug": "ai-a-one"},
            {"name": "ai.surprise/extra", "slug": "ai-surprise-extra"},
        ],
    )
    assert len(problems) == 1
    assert "ai.surprise/extra" in problems[0]
    assert "without being pinned" in problems[0]


def test_publishing_is_refused_when_a_report_lands_on_the_wrong_url() -> None:
    """The right servers at the wrong addresses — a mass move nobody announced."""
    cohort = Cohort(servers=(_pin("ai.a/one"),))
    problems = publication_errors(
        cohort, [{"name": "ai.a/one", "slug": "ai-a-one-v2"}]
    )
    assert len(problems) == 1
    assert "/servers/ai-a-one/" in problems[0]
    assert "/servers/ai-a-one-v2/" in problems[0]


def test_an_our_side_gap_is_refused_at_publication() -> None:
    """The recurring failure shape, caught at the chokepoint rather than at N sites.

    A missing scanner binary produces a clean non-assessment, exit 0, and no
    gate objects — so the run publishes 500 pages whose reason for not scoring
    a third party is *our* broken environment. Measured 2026-09-18: 40 servers
    scanned in 15 seconds with `code=—` on every one.

    `environment` and `unattributed` are both refused, and the second is the
    load-bearing one: it is the DEFAULT, so an axis or a tool added later
    inherits the refusal without anyone remembering to wire it. The site
    nobody remembers to guard is the site that generates no symbol to grep
    and no failure to observe.
    """
    cohort = Cohort(servers=(_pin("ai.a/one"),))

    def report(fault: str) -> dict:
        return {
            "name": "ai.a/one",
            "slug": "ai-a-one",
            "axes": {
                "code_safety": {
                    "score": None,
                    "reason": "semgrep is not on PATH; it ships in the `workers` extra",
                    "fault": fault,
                }
            },
        }

    for refused in ("environment", "unattributed", "", "typo-nobody-noticed"):
        problems = publication_errors(cohort, [report(refused)])
        assert problems, f"{refused!r} reached publication"
        assert "code_safety" in problems[0]

    for allowed in ("publisher", "project"):
        assert publication_errors(cohort, [report(allowed)]) == [], allowed

    # A MISSING key is the same as unattributed: data written before the field
    # existed must not read as publishable.
    bare = report("publisher")
    del bare["axes"]["code_safety"]["fault"]
    assert publication_errors(cohort, [bare])


def test_a_scored_axis_needs_no_attribution() -> None:
    """The narrowing half, and skipping it would make the gate fire on everything.

    `fault` answers "whose gap is this", which is a question only an
    unassessed axis has. A scored axis has a number and the field is
    meaningless there — so it is read only when `score is None`.
    """
    cohort = Cohort(servers=(_pin("ai.a/one"),))
    assert publication_errors(
        cohort,
        [{
            "name": "ai.a/one",
            "slug": "ai-a-one",
            "axes": {"code_safety": {"score": 78, "reason": "", "fault": "unattributed"}},
        }],
    ) == []


def test_a_correct_publication_produces_no_problems() -> None:
    """The negative control: the checks above must be capable of passing."""
    cohort = Cohort(servers=(_pin("ai.a/one"), _pin("ai.b/two")))
    assert (
        publication_errors(
            cohort,
            [
                {"name": "ai.a/one", "slug": "ai-a-one"},
                {"name": "ai.b/two", "slug": "ai-b-two"},
            ],
        )
        == []
    )


# --- the real files ------------------------------------------------------


@pytest.fixture(scope="module")
def cohort() -> Cohort:
    return load(COHORT)


@pytest.fixture(scope="module")
def published() -> list[dict]:
    if not store.exists(DATA):  # never `is_file()`: one file per server has none
        pytest.skip("no published scan data in this checkout")
    return store.read_reports(DATA)


def test_the_committed_cohort_is_valid(cohort: Cohort) -> None:
    assert len(cohort) >= 1, "the positive control: every check below needs entries"
    cohort.validate()


def test_every_pinned_server_is_published(cohort: Cohort, published: list[dict]) -> None:
    """The gate this whole mechanism exists for.

    A pinned server missing from the published data is a live URL that 404s on
    the next deploy. The driver refuses to write in that case; this catches a
    file edited by hand afterwards, which the driver never sees.
    """
    have = {r["name"] for r in published}
    missing = sorted(cohort.names - have)
    assert not missing, (
        f"pinned but not published, so /servers/<slug>/ would 404: {missing}"
    )


def test_nothing_is_published_without_being_pinned(
    cohort: Cohort, published: list[dict]
) -> None:
    """The other direction, and it is not symmetric decoration.

    An unpinned published server is a URL we started serving without recording
    the promise to keep serving it — which is exactly how 100 pages were
    published and lost.
    """
    orphans = sorted({r["name"] for r in published} - cohort.names)
    assert not orphans, f"published without a pin: {orphans}"


def test_the_published_slug_is_the_pinned_slug(
    cohort: Cohort, published: list[dict]
) -> None:
    pinned = {s.name: s.slug for s in cohort.servers}
    for report in published:
        if report["name"] not in pinned:
            continue  # the orphan case, and the test above names it properly
        assert report["slug"] == pinned[report["name"]], (
            f"{report['name']} is published at /servers/{report['slug']}/ but "
            f"pinned at /servers/{pinned[report['name']]}/"
        )


def test_the_cohort_has_not_shrunk_since_it_last_changed(cohort: Cohort) -> None:
    """Append-only, enforced against the last revision whose contents differ.

    ⚠ **THE FIRST VERSION OF THIS GATE COULD NOT FIRE IN CI, AND I
    POSITIVE-CONTROLLED IT IN THE ONE STATE WHERE IT WORKS.** It compared the
    working-tree file against `HEAD:ops/cohort.json`. That differs only while
    the change is UNCOMMITTED — which is exactly when I tested it, watching a
    deleted entry turn it red. In CI the checkout is clean at HEAD, so the
    comparison was the file against itself: measured 492 vs 492, identical,
    and therefore green over any removal that had already been committed. The
    advertised protection was absent in the only environment that runs it.

    Walking back to the last revision whose NAME SET differs fixes both
    states: dirty, the baseline is HEAD; clean, it is the revision before the
    one that changed the file. It also makes a committed removal stay red
    rather than becoming invisible one commit later — an append-only breach
    does not age out.

    Nothing else can catch a removal. Delete a line, regenerate, and every
    other gate here passes over a consistent, smaller set of promises.
    """
    git = shutil.which("git")
    if git is None:  # pragma: no cover - git is present everywhere this runs
        pytest.skip("git unavailable, so earlier revisions cannot be read")

    # ⚠ A SHALLOW CLONE IS A DARK GATE, NOT A MISSING ONE, so it fails rather
    # than skips. At `fetch-depth: 1` — actions/checkout's DEFAULT — HEAD is
    # grafted with no parents, the walk below sees one revision, the file is
    # compared against itself, and the loop falls through to a skip. Measured
    # 2026-09-18 in a real depth-1 clone: a pinned server deleted from both
    # files committed green with `1 skipped`. That is the second time this
    # gate has been green while protecting nothing, and the first fix — the
    # dirty-vs-clean baseline below — did not touch this half. The environment
    # is now asserted, so the protection cannot be removed by a workflow edit
    # without something going red.
    shallow = subprocess.run(  # noqa: S603 - argument list, never a shell string
        [git, "rev-parse", "--is-shallow-repository"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert shallow.stdout.strip() != "true", (
        "this is a shallow clone, so the append-only gate cannot read the "
        "history it needs and would skip silently — set `fetch-depth: 0` on "
        "the checkout"
    )

    revs = subprocess.run(  # noqa: S603 - argument list, never a shell string
        [git, "log", "--format=%H", "--", "ops/cohort.json"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    if revs.returncode != 0 or not revs.stdout.strip():
        pytest.skip("ops/cohort.json has no history yet")

    for rev in revs.stdout.split():
        blob = subprocess.run(  # noqa: S603 - argument list, never a shell string
            [git, "show", f"{rev}:ops/cohort.json"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        if blob.returncode != 0:
            continue
        try:
            was = parse(json.loads(blob.stdout))
        except (CohortError, json.JSONDecodeError):
            continue
        if was.names != cohort.names:
            break
    else:
        pytest.skip("no earlier revision of the cohort differs from this one")

    assert len(was) > 0, "the positive control: the baseline parsed to nothing"
    dropped = sorted(was.names - cohort.names)
    assert not dropped, (
        f"these servers were pinned at {rev[:8]} and are not pinned now, so "
        f"their published pages would stop existing: {dropped}"
    )


def test_a_scored_axis_hiding_our_own_failure_is_refused() -> None:
    """The gap an axis-level fault structurally cannot represent.

    ⚠ `score_axis` RENORMALISES an unassessable sub-check away, so an axis
    whose credential scan died for reasons of ours still publishes a number —
    and `fault` is `None` the moment a score exists, so the attribution that
    would have caught it does not exist on a scored axis. This function used to
    `continue` past any scored axis before looking at anything.

    Measured before the fix, through the real code path: with `detect-secrets`
    timing out, Auth Posture went 85 -> 80 at coverage 0.85 -> 0.65, publication
    reported ZERO gaps, and the page carried *"`detect-secrets` was not
    available to this worker"* as the stated reason a third party was not fully
    assessed. A partly-measured axis is exactly where this hides, because the
    number reads as an answer.
    """
    def report(faults: tuple[str, ...]) -> dict:
        return {"name": "x/y", "axes": {"auth_posture": {
            "score": 80, "assessed_weight": "0.65", "fault": None,
            "unmeasured_faults": list(faults), "reason": "",
        }}}

    assert unpublishable_gaps("x/y", report(("environment",))), (
        "a scored axis whose missing part is OUR fault reached publication"
    )
    assert unpublishable_gaps("x/y", report(("unattributed",))), (
        "the default must be refused on a scored axis too, or forgetting to "
        "attribute a new sub-check costs a public page rather than a failed run"
    )
    assert unpublishable_gaps("x/y", report(("nonsense",))), (
        "an unrecognised token must fail closed"
    )
    # The negative control, which is the half that keeps the gate usable: a
    # publisher-side or project-side gap inside a scored axis is publishable,
    # and an empty list means the axis fault already explains it.
    assert not unpublishable_gaps("x/y", report(("publisher", "project")))
    assert not unpublishable_gaps("x/y", report(()))
    # Absent entirely — every report published before this field existed.
    assert not unpublishable_gaps("x/y", {"name": "x/y", "axes": {"auth_posture": {
        "score": 80, "assessed_weight": "0.65", "fault": None, "reason": "",
    }}})


@pytest.mark.parametrize(
    ("total", "stale", "refused"),
    [(8, 5, False), (8, 6, True), (492, 49, False), (492, 50, True), (0, 0, False)],
)
def test_systemic_staleness_boundary(total, stale, refused) -> None:
    """`max(5, 10%)`, asserted at the boundary rather than the happy case."""
    from mcpwatchman.cohort import systemic_staleness

    rows = [
        {"name": f"s{i}", "registry_state": "stale" if i < stale else "listed"}
        for i in range(total)
    ]
    assert (systemic_staleness(rows) is not None) is refused


# --- the rows a run is judged on (D1a, the rolling nightly) -------------------

TONIGHT = "2026-11-18T02:00:00+00:00"
LAST_NIGHT = "2026-11-17T02:00:00+00:00"


def _row(i: int, *, checked: str | None, scanned: str, state: str = "listed") -> dict:
    row = {"name": f"s{i}", "registry_state": state, "scanned_at": scanned}
    if checked:
        row["checked_at"] = checked
    return row


@pytest.mark.parametrize(
    ("total", "stale", "refused"),
    [(8, 5, False), (8, 6, True), (492, 49, False), (492, 50, True)],
)
def test_a_run_that_looked_at_every_row_is_judged_as_before(total, stale, refused) -> None:
    """The boundary above, with every row stamped by one run: the rule this
    replaces, exactly, on the night shape the nightly has today."""
    from mcpwatchman.cohort import systemic_staleness

    rows = [
        _row(i, checked=TONIGHT, scanned="2026-11-18T02:30:00+00:00",
             state="stale" if i < stale else "listed")
        for i in range(total)
    ]
    assert (systemic_staleness(rows) is not None) is refused


def test_a_rolled_night_is_judged_on_what_it_looked_at_not_on_the_whole_set() -> None:
    """200 rows, 40 looked at tonight, 6 of those failed: 6 > max(5, 4) is a
    broken night. Against the whole set (limit 20) it passed — the weakening a
    rolling nightly would have brought with it at 5,000 servers."""
    from mcpwatchman.cohort import checked_this_run, systemic_staleness

    tonight = [
        _row(i, checked=TONIGHT, state="stale" if i < 6 else "listed",
             scanned="2026-11-01T00:00:00+00:00" if i < 6 else "2026-11-18T02:30:00+00:00")
        for i in range(40)
    ]
    waiting = [
        _row(i, checked=LAST_NIGHT, scanned="2026-11-17T02:30:00+00:00")
        for i in range(40, 200)
    ]
    assert len(checked_this_run(tonight + waiting)) == 40
    assert systemic_staleness(tonight + waiting) is not None
    assert systemic_staleness([{k: v for k, v in r.items() if k != "checked_at"}
                               for r in tonight + waiting]) is None, "the old rule passed it"


@pytest.mark.parametrize(
    "rows",
    [
        # Nothing stamped: every row published before the field existed.
        [_row(0, checked=None, scanned=LAST_NIGHT), _row(1, checked=None, scanned=TONIGHT)],
        # A stamp inherited through a kept page, and tonight's rows from code
        # that does not stamp — `main` before this field reached it.
        [_row(0, checked=LAST_NIGHT, scanned="2026-11-01T00:00:00+00:00", state="stale"),
         _row(1, checked=None, scanned="2026-11-18T02:30:00+00:00")],
        # A stamp nobody can read, beside readable ones that would otherwise
        # name a run: judging only those would drop the stale row from view.
        [_row(0, checked="not a time", scanned="2026-11-01T00:00:00+00:00", state="stale"),
         _row(1, checked=TONIGHT, scanned="2026-11-18T02:30:00+00:00"),
         _row(2, checked=LAST_NIGHT, scanned="2026-11-17T02:30:00+00:00")],
    ],
)
def test_a_stamp_this_sets_run_did_not_write_judges_every_row(rows) -> None:
    from mcpwatchman.cohort import checked_this_run

    assert checked_this_run(rows) == rows


def test_every_stale_row_counts_whatever_its_stamp() -> None:
    """A file edited, merged or regenerated into mostly-stale pages is what the
    second enforcer exists to refuse: 300 stale under last night's stamp beside
    192 fresh under tonight's. Counting only the stale rows among the rows a run
    looked at, it passed; every stale row counts, against tonight's share."""
    from mcpwatchman.cohort import systemic_staleness

    rows = [_row(i, checked=LAST_NIGHT, scanned="2026-11-01T00:00:00+00:00", state="stale")
            for i in range(300)]
    rows += [_row(i, checked=TONIGHT, scanned="2026-11-18T02:30:00+00:00")
             for i in range(300, 492)]
    assert systemic_staleness(rows) is not None


def test_two_spellings_of_one_stamp_are_one_stamp_whatever_the_row_order() -> None:
    """`Z` and `+00:00` name the same instant. Matched as strings, the rows
    judged depended on which spelling came first — 40 or 100 of the same set."""
    from mcpwatchman.cohort import checked_this_run

    fresh = [_row(i, checked=TONIGHT, scanned="2026-11-18T02:30:00+00:00") for i in range(40)]
    kept = [_row(i, checked="2026-11-18T02:00:00Z", scanned="2026-11-01T00:00:00+00:00",
                 state="stale") for i in range(40, 80)]
    waiting = [_row(i, checked=LAST_NIGHT, scanned="2026-11-17T02:30:00+00:00")
               for i in range(80, 100)]
    assert len(checked_this_run(fresh + kept + waiting)) == 80
    assert len(checked_this_run(kept + fresh + waiting)) == 80


def test_a_row_scanned_at_the_very_stamp_without_it_is_a_run_that_did_not_stamp() -> None:
    from mcpwatchman.cohort import checked_this_run

    rows = [_row(0, checked=TONIGHT, scanned="2026-11-01T00:00:00+00:00", state="stale"),
            _row(1, checked=None, scanned=TONIGHT),
            _row(2, checked=None, scanned=LAST_NIGHT)]
    assert checked_this_run(rows) == rows


def test_a_time_with_no_offset_judges_every_row_rather_than_raising() -> None:
    from mcpwatchman.cohort import checked_this_run, systemic_staleness

    rows = [_row(0, checked=TONIGHT, scanned="2026-11-18T02:30:00+00:00"),
            _row(1, checked=None, scanned="2026-11-17T02:30:00")]
    assert checked_this_run(rows) == rows
    naive = [_row(0, checked="2026-11-18T02:00:00", scanned="2026-11-01T00:00:00+00:00",
                  state="stale"),
             _row(1, checked=TONIGHT, scanned="2026-11-18T02:30:00+00:00"),
             _row(2, checked=LAST_NIGHT, scanned="2026-11-17T02:30:00+00:00")]
    assert checked_this_run(naive) == naive
    assert systemic_staleness(rows) is None


def test_a_carried_page_takes_the_stamp_of_the_attempt_not_of_its_old_scan() -> None:
    from mcpwatchman.cohort import carry_forward

    page = {"name": "x/y", "scanned_at": "2026-11-01T00:00:00+00:00", "checked_at": LAST_NIGHT}
    kept = carry_forward(page, checked_on="2026-11-18", observation="o", state="stale",
                         checked_at=TONIGHT)
    assert kept["checked_at"] == TONIGHT
    assert carry_forward(page, checked_on="2026-11-18", observation="o")["checked_at"] == LAST_NIGHT
    assert "checked_at" not in carry_forward(
        {"name": "x/y", "scanned_at": LAST_NIGHT}, checked_on="2026-11-18", observation="o"
    )
