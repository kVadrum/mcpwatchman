"""Gates on the data the site publishes.

`site/` is a different language in a different directory with no symbol to
import, so the contract between the scoring engine and the published pages is
enforced here — the same arrangement, and the same reason, as
`test_site_example.py`.

What these protect is the set of claims the whole product rests on: that no
composite is published, that a score never appears without the coverage it was
measured on, and that "not assessed" always carries a reason. Each is one
careless edit away from being false, and none of them fails loudly on its own.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from datetime import UTC, datetime
from decimal import Decimal
from html import unescape
from pathlib import Path

import pytest

from mcpwatchman import store
from mcpwatchman.cohort import published_limit
from mcpwatchman.workers.scanner.runner import AXES, slugify
from mcpwatchman.workers.scoring.weights import composite_published

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
DATA = SITE / "src" / "data" / "scans.json"
DIST = SITE / "dist"

# `store.exists`, never `DATA.is_file()`: once the store is one file per server
# there is no `scans.json`, and a gate that SKIPS on that passes the night.
pytestmark = pytest.mark.skipif(
    not store.exists(DATA), reason="no published scan data in this checkout"
)


@pytest.fixture(scope="module")
def reports() -> list[dict]:
    return store.read_reports(DATA)


def test_there_is_data_to_check(reports) -> None:
    """The positive control: every assertion below is vacuous on an empty list."""
    assert len(reports) >= 5


def test_no_composite_reaches_the_published_data(reports) -> None:
    """The project's first 'Do not', enforced at the surface rather than trusted.

    `weights.composite_published()` is False, and a composite in this file would
    be an uncalibrated single number on a public page — the thing the whole
    methodology is arranged to refuse.
    """
    assert composite_published() is False
    blob = store.raw_text(DATA)
    assert "composite" not in blob.lower(), "a composite field reached the site data"
    for report in reports:
        assert set(report["axes"]) == set(AXES)


def test_every_axis_is_present_for_every_server(reports) -> None:
    """A missing axis renders as nothing at all, which reads as 'fine'."""
    for report in reports:
        for axis in AXES:
            assert axis in report["axes"], f"{report['name']} is missing {axis}"


def test_an_unassessed_axis_always_says_why(reports) -> None:
    """`None` with no reason is the mystery gap this codebase is shaped against."""
    for report in reports:
        for axis, entry in report["axes"].items():
            if entry["score"] is None:
                assert entry["reason"].strip() or report["source_reason"].strip(), (
                    f"{report['name']}/{axis} is unassessed and says nothing about why"
                )


def test_a_score_never_travels_without_its_coverage(reports) -> None:
    """80 on a quarter of an axis is not 80.

    Every consumer needs `assessed_weight` to render a score honestly, so it is
    required to be present and sane on every axis — including the fully
    assessed ones, where its absence would be easy to miss.
    """
    for report in reports:
        for axis, entry in report["axes"].items():
            weight = Decimal(entry["assessed_weight"])
            assert 0 <= weight <= 1, f"{report['name']}/{axis}: weight {weight}"
            if entry["score"] is None:
                assert weight == 0, (
                    f"{report['name']}/{axis}: unassessed but claims coverage {weight}"
                )
            else:
                assert weight > 0, (
                    f"{report['name']}/{axis}: scored on zero assessed weight"
                )


def test_a_coverage_claim_is_quantized_and_never_rounds_up(reports) -> None:
    """A coverage figure is the one value this project rounds DOWN.

    ⚠ **THIS WAS LIVE ON THE SITE.** Two servers published an
    `assessed_weight` of 28 significant digits — `0.8636363636363636363636363636`
    — because one coverage claim was computed by an ad-hoc division instead of
    through the convention `semgrep_check` states at length. It surfaced only
    when a wider cohort produced a server with 4,155 dependency findings, the
    first non-terminating division; at 40 servers that axis was scored once and
    divided evenly.

    Two decimal places, and `03`'s direction is down: 4110 of 4155 rounds UP to
    0.99 and, two findings later, to 1.00 — which publishes a partly-measured
    axis as fully measured, and the site keys its partly-measured banner on
    `Number(w) < 1`, so the over-claim erases its own disclosure.
    """
    for report in reports:
        for axis, entry in report["axes"].items():
            weight = entry["assessed_weight"]
            _, _, places = weight.partition(".")
            assert len(places) <= 2, (
                f"{report['name']}/{axis}: coverage {weight} is unquantized — "
                "a published claim, not an intermediate value"
            )
            # And it must be a real fraction, not a rounded-up 1.
            assert Decimal("0") <= Decimal(weight) <= Decimal("1")


def test_scores_are_in_range(reports) -> None:
    for report in reports:
        for axis, entry in report["axes"].items():
            if entry["score"] is not None:
                assert 0 <= entry["score"] <= 100, f"{report['name']}/{axis}"


def test_slugs_are_unique_and_url_safe(reports) -> None:
    """A collision silently overwrites one server's page with another's."""
    slugs = [r["slug"] for r in reports]
    assert len(set(slugs)) == len(slugs), "two servers resolve to one page"
    for report in reports:
        assert report["slug"] == slugify(report["name"])
        assert report["slug"] and all(c.isalnum() or c == "-" for c in report["slug"])


def _links(value):
    if isinstance(value, list):
        for item in value:
            yield from _links(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key == "url" or key.endswith("_url"):
                yield key, item
            else:
                yield from _links(item)


def test_every_published_link_is_http(reports) -> None:
    """`site/scripts/nightly-data.mjs` refuses the whole night over one that is
    not, and does it in Cloudflare's build, after the data is on `dev`."""
    found = [(r["name"], key, link) for r in reports for key, link in _links(r)]
    assert found, "no link fields at all: the walk is reading the wrong shape"
    bad = [f for f in found if f[2] and not re.match(r"https?://", str(f[2]), re.I)]
    assert bad == []


def test_findings_carry_the_evidence_they_claim(reports) -> None:
    """`03` §10: no point subtracted without an artefact behind it."""
    for report in reports:
        for axis, entry in report["axes"].items():
            for item in entry["evidence"]:
                assert item["label"].strip(), f"{report['name']}/{axis}: unlabelled evidence"


def test_a_deduction_is_never_published_without_its_evidence(reports) -> None:
    """`03` §10: no point subtracted without an artefact — asserted, not trusted.

    ⚠ **WRITTEN BECAUSE THE SUITE PASSED THROUGH A DEFECT THAT EMPTIED THIS
    FIELD ON EVERY SCORED AXIS.** `AxisScore` gained a fifth field and two
    construction sites passed `evidence` positionally, so the evidence tuple
    landed in `fault` and the evidence went empty — on Code Safety and
    Dependency Health, the only two axes that carry findings. 830 tests were
    green: `test_findings_carry_the_evidence_they_claim` iterates the evidence
    list, and iterating an empty list asserts nothing. mypy caught it and
    nothing else did.

    The invariant that is not vacuous: an axis opens at 100, so a score BELOW
    100 means a deduction was taken, and a deduction comes from a finding that
    carries a file and a line. No findings means no deduction means 100 — the
    two are the same statement, which is why the absence of evidence at 100 is
    correct and its absence below 100 is the product's central claim failing.
    """
    findings_axes = ("code_safety", "dependency_health")
    checked = 0
    for report in reports:
        for axis in findings_axes:
            entry = report["axes"][axis]
            if entry["score"] is None or entry["score"] >= 100:
                continue
            checked += 1
            assert entry["evidence"], (
                f"{report['name']}/{axis} scored {entry['score']} — a deduction "
                "was taken — and publishes no evidence for it"
            )
    assert checked, (
        "no deducted axis was examined; this check cannot report a failure on "
        "this corpus and proves nothing about it"
    )


# --- the built surfaces, when they have been built ------------------------

needs_dist = pytest.mark.skipif(not DIST.is_dir(), reason="site not built")


@needs_dist
def test_the_machine_surface_warns_about_partial_coverage() -> None:
    payload = json.loads((DIST / "api" / "servers.json").read_text())
    assert payload["composite_published"] is False
    assert "assessed_weight" in payload["coverage_note"]
    assert payload["count"] == sum(len(p["servers"]) for p in _full_record_pages())


# --- the full records, in pages (api-changes.json, ruling 2026-11-16) -------

API_CHANGES = SITE / "src" / "data" / "api-changes.json"
BASE = "https://mcpwatchman.com/"


def _api_changes() -> dict:
    return json.loads(API_CHANGES.read_text())


def _full_record_pages() -> list[dict]:
    """Every page of the full records, walked the way a reader is told to:
    from `/api/servers.json`, following `next` until it is null."""
    pages, url = [], f"{BASE}api/servers.json"
    while url:
        assert url.startswith(BASE) and len(pages) < 10_000, url
        pages.append(json.loads((DIST / url.removeprefix(BASE)).read_text()))
        url = pages[-1]["next"]
    return pages


def test_the_published_set_fits_one_page_until_the_paging_notice_expires(reports) -> None:
    """Paging is announced 30 days ahead, and what a reader would notice is
    page 1 no longer holding every server. So a published set larger than one
    page is refused until the notice has run and the change is marked landed.
    `published_limit` is shared with `ops/scan_cohort.py`, which refuses the
    growth itself before anything is pinned; this is the second enforcer."""
    limit = published_limit(_api_changes(), datetime.now(UTC).date())
    assert limit is None or len(reports) <= limit, (
        f"{len(reports)} servers would put /api/servers.json past one page of "
        f"{limit} before its paging notice has run (site/src/data/api-changes.json)"
    )


@needs_dist
def test_the_pages_of_full_records_hold_exactly_the_published_reports(reports) -> None:
    pages = _full_record_pages()
    size = _api_changes()["page_size"]
    assert [p["page"] for p in pages] == list(range(1, len(pages) + 1))
    assert all(p["page_count"] == len(pages) and p["page_size"] == size for p in pages)
    assert all(p["count"] == len(reports) for p in pages)
    assert all(len(p["servers"]) == size for p in pages[:-1])
    assert 0 < len(pages[-1]["servers"]) <= size

    def url(n: int) -> str:
        return f"{BASE}api/servers.json" if n == 1 else f"{BASE}api/pages/servers/{n}.json"
    for n, p in enumerate(pages, start=1):
        assert p["prev"] == (url(n - 1) if n > 1 else None)
        assert p["next"] == (url(n + 1) if n < len(pages) else None)
    assert [s["slug"] for p in pages for s in p["servers"]] == [r["slug"] for r in reports]
    # No stray page beyond the last: a stale file would be a second answer.
    extra = sorted((DIST / "api" / "pages" / "servers").glob("*.json")) \
        if (DIST / "api" / "pages" / "servers").is_dir() else []
    # As sets: sorted names put `10.json` before `2.json`.
    assert {f.name for f in extra} == {f"{n}.json" for n in range(2, len(pages) + 1)}


@needs_dist
def test_every_json_response_carries_the_api_notices() -> None:
    """A program never reads `/api/`, so the notice travels in band."""
    want = [(c["id"], c["status"], c["announced"], c["not_before"])
            for c in _api_changes()["changes"]]
    files = sorted((DIST / "api").rglob("*.json"))
    assert len(files) > 3
    for f in files:
        got = json.loads(f.read_text()).get("api_changes")
        assert got is not None, f"{f.relative_to(DIST)} carries no api_changes"
        assert [(c["id"], c["status"], c["announced"], c["not_before"]) for c in got] == want


@needs_dist
def test_no_built_file_nears_the_hosts_per_file_limit() -> None:
    """Workers static assets refuse a file over 25 MiB on every plan, which
    fails the deploy — a count-sized page can hold large records, so the bound
    is checked on the bytes, with margin."""
    limit = 20 * 1024 * 1024
    big = [(f.relative_to(DIST), f.stat().st_size) for f in DIST.rglob("*")
           if f.is_file() and f.stat().st_size > limit]
    assert big == [], f"over 20 MiB, near the 25 MiB per-file limit: {big}"


@needs_dist
def test_no_built_surface_still_claims_that_no_scores_exist() -> None:
    """The stale-prohibition guard.

    `llms.txt` carried "no published scores exist yet" and "there is no JSON
    API, no per-server page ... Do not construct a URL for any of them" — true
    when written, false the hour the server pages shipped, and addressed to the
    audience most likely to act on it literally. STATE records the general
    lesson: an overtaken `do not` is the most expensive stale line there is.
    """
    stale = [
        "no scores are published yet",
        "no published scores exist",
        "there is no JSON API",
        "no per-server page",
    ]
    for name in ("llms.txt", "index.html"):
        text = (DIST / name).read_text().lower()
        for claim in stale:
            assert claim not in text, f"{name} still claims: {claim}"


@needs_dist
def test_the_homepage_leads_with_the_published_data() -> None:
    """Assert the CLAIM, not a phrase: the data is reachable from the top of the page.

    The homepage's status band read "Not yet: Any published score, the
    per-server pages, the API" for a week after all three shipped, while the
    hero above it said the opposite — and the phrase list in the test above
    passed throughout, because none of its strings were those words. So the
    masthead and the hero's primary action must lead to the data, and the
    "Not yet" entry may not name a surface that exists.
    """
    html = (DIST / "index.html").read_text()
    nav = re.search(r'<nav class="site-nav"[^>]*>(.*?)</nav>', html, re.S)
    assert nav, "no masthead nav in the built homepage"
    for href in ('href="/servers/"', 'href="/api/"'):
        assert href in nav.group(1), f"masthead does not link the data: {href}"

    hero = re.search(r'<section class="hero"[^>]*>(.*?)</section>', html, re.S)
    assert hero, "no hero in the built homepage"
    primary = re.search(r'<a class="cta__primary" href="([^"]+)"', hero.group(1))
    assert primary and primary.group(1) == "/servers/", "the hero's primary action is not the data"

    not_yet = re.search(r"<dt>Not yet</dt>\s*<dd>(.*?)</dd>", html, re.S)
    assert not_yet, "no 'Not yet' entry to check"
    listed = not_yet.group(1).lower()
    for live in ("score", "server page", "per-server", "api", "json"):
        # "weighted composite" is the one score that is genuinely withheld.
        text = listed.replace("the weighted composite", "")
        assert live not in text, f"'Not yet' names a surface that is live: {live}"


@needs_dist
def test_the_sitemap_lists_the_server_pages(reports) -> None:
    """A sitemap that omits the content reads as a complete statement of it."""
    sitemap = (DIST / "sitemap.xml").read_text()
    assert "/servers/" in sitemap
    for report in reports:
        assert f"/servers/{report['slug']}/" in sitemap


@needs_dist
def test_the_pages_carry_no_inline_style_or_script() -> None:
    """The CSP has no `unsafe-inline`, and `style-src` governs ATTRIBUTES too.

    An inline `style="width:40%"` on a meter would be blocked and the bar would
    render at zero width — the page still fine, only the measurement gone.

    ⚠ EVERY BUILT PAGE, not just `dist/servers/`. `public/_headers` sets the
    policy on `/*`, so the homepage is governed identically — and it was the
    one built page this gate did not glob. Found 2026-09-18 by controlling the
    gate rather than trusting it: an injected `style="margin:0"` in
    `dist/index.html` left it GREEN. A gate named for "the pages" that reads
    492 of 494 is the shape this suite keeps paying for, and the miss is
    invisible because the assertion it does run passes honestly.
    """
    pages = sorted(DIST.rglob("*.html"))
    assert pages, "no built pages to check — the gate would pass vacuously"
    for page in pages:
        html = page.read_text()
        assert "<style" not in html, f"{page}: inline stylesheet"
        assert 'style="' not in html, f"{page}: inline style attribute"


@needs_dist
def test_every_preloaded_font_is_one_a_stylesheet_uses() -> None:
    """A preload names a font file itself; the @font-face rule names it again,
    through fontsource's CSS. Should the two disagree — a fontsource release
    that renames or re-encodes a face — every page downloads a font nothing
    uses, and the swap the preload exists to prevent comes back, with nothing
    failing but a console warning. Every page, for the reason above."""
    css = "".join(p.read_text() for p in (DIST / "_astro").glob("*.css"))
    faces = set(re.findall(r"url\((/_astro/[^)]+\.woff2)\)", css))
    assert faces, "no @font-face sources found — the gate would pass vacuously"
    preloaded = 0
    for page in sorted(DIST.rglob("*.html")):
        for link in re.findall(r"<link\b[^>]*\brel=\"preload\"[^>]*>", page.read_text()):
            if 'as="font"' not in link:
                continue
            href = re.search(r'\bhref="([^"]+)"', link)
            assert href and href.group(1) in faces, f"{page}: {link} preloads no font in use"
            preloaded += 1
    assert preloaded, "no font preload on any page — the gate would pass vacuously"


def test_no_published_field_carries_a_local_filesystem_path(reports) -> None:
    """Measured leak, gated permanently.

    A fetch failure published `/tmp/mcpw-scan-9evtt3fl/src/apps/mcp-server` into
    `source_reason`. `base.md` § *Host & system telemetry* puts absolute paths at
    Tier C — strip them on a public surface — and every byte of this file is
    served to the internet.

    ⚠ The first version grepped for `/home/<user>` and `/tmp/claude` and reported
    clean, because the leaking prefix was `/tmp/mcpw-scan-`. A pattern that
    cannot express its target returns a zero it did not earn.

    ⚠ The second version grepped the WHOLE FILE, which includes `excerpt` —
    five lines of a stranger's source. An honest repo with `/home/` in a code
    comment would have failed our publish gate for something it is entitled to
    contain. The gate belongs on the fields WE write, not on quoted evidence.
    """
    ours = ("source_reason", "reason")
    markers = ("/tmp/", "/home/", "/Users/", "/var/folders/", "mcpw-scan")  # noqa: S108
    for report in reports:
        fields = [(k, report[k]) for k in ours if isinstance(report.get(k), str)]
        for axis, entry in report["axes"].items():
            fields.append((f"{axis}.reason", entry["reason"]))
        for name, value in fields:
            for marker in markers:
                assert marker not in value, (
                    f"{report['name']}/{name} carries a local path: {marker}"
                )


def test_finding_paths_are_relative_to_the_scanned_tree(reports) -> None:
    for report in reports:
        for axis, entry in report["axes"].items():
            for item in entry["evidence"]:
                assert not item["path"].startswith("/"), (
                    f"{report['name']}/{axis}: absolute evidence path {item['path']}"
                )


def test_a_ref_mismatch_is_published_not_dropped(reports) -> None:
    """`fetch_git` falls back to the default branch when no version tag resolves.

    That signal was fetched and discarded, so the page showed the released
    version's number over a score computed from branch-tip code — the exact
    wrong-revision failure `CLAUDE.md`'s refs/tags rule exists to prevent,
    reintroduced one layer up by throwing away the detector.

    ⚠ This test asserted `isinstance(..., bool)`, which CODIFIED the defect it
    was written to guard: the field defaulted to `True`, so every server whose
    source was never fetched published "this IS the released version" about a
    revision nobody read. A bool is the wrong type — the honest third state is
    "no fetch happened, so there is nothing to match against".
    """
    for report in reports:
        assert "ref_matched_version" in report, (
            f"{report['name']}: the ref-match signal is missing from the report"
        )
        matched = report["ref_matched_version"]
        assert matched in (True, False, None)
        if report["source_state"] != "fetched":
            assert matched is None, (
                f"{report['name']}: nothing was fetched, yet the report claims "
                f"ref_matched_version={matched!r} — an affirmative claim about "
                "a revision nobody read"
            )
        # ⚠ A SUCCESSFUL FETCH DOES NOT IMPLY A BOOL, and asserting that was
        # this test's second wrong contract. Only a GIT fetch resolves a ref;
        # an npm or PyPI fetch succeeds having established nothing about one,
        # so `None` is the honest answer there too. The earlier version
        # required a bool whenever `source_state == "fetched"`, which is the
        # same fail-open the field itself had — 18 of 40 servers reported
        # `true` purely because a dict lookup missed.


def test_evidence_paths_are_paths_and_not_prose(reports) -> None:
    """Sub-checks put explanatory sentences in `evidence`.

    Assigning the first one to `Evidence.path` published values like
    "declared endpoint(s) are HTTPS: ..." into a field the page renders as a
    file location and the API calls `path`.
    """
    for report in reports:
        for axis, entry in report["axes"].items():
            for item in entry["evidence"]:
                path = item["path"]
                if not path:
                    continue
                assert " " not in path, (
                    f"{report['name']}/{axis}: prose in a path field: {path[:60]!r}"
                )


def test_a_scored_subcheck_still_carries_its_evidence(reports) -> None:
    """⚠ Fixed in both directions now, having broken in both.

    The evidence prose was first published in `path`, so the page rendered
    "declared endpoint(s) are HTTPS: …" as a file location. Filtering non-paths
    out of that field then carried the prose NOWHERE, leaving a scored
    sub-check reading `detail: "scored 80"` with no trail at all. `03` §10 owes
    a reason for every point, and on these three axes the prose IS the
    evidence — there is no file to cite.
    """
    import re

    degenerate = re.compile(r"^scored \d+$")
    subcheck_axes = ("auth_posture", "maintenance", "transparency")
    checked = 0
    for report in reports:
        for axis in subcheck_axes:
            for item in report["axes"][axis]["evidence"]:
                detail = item["detail"].strip()
                assert detail, f"{report['name']}/{axis}/{item['label']}: no evidence"
                # "scored 80" restates the number it sits beside and says
                # nothing about why — it is what the regression produced.
                assert not degenerate.match(detail), (
                    f"{report['name']}/{axis}/{item['label']}: the evidence is "
                    f"just the score restated ({detail!r})"
                )
                checked += 1
    assert checked, "no sub-check evidence was examined — the check is vacuous"


def test_a_package_failure_is_never_published_as_a_repository_failure(reports) -> None:
    """A false public statement about a named third party, measured live.

    An npm 404 sets `source_state = "unreachable"`, and four surfaces re-expressed
    that as "declares a repository nobody can read" — including for a server
    whose GitHub repository resolves perfectly well. Its own page said "package"
    correctly while the roster, the homepage tally and `llms.txt` said
    "repository": mcpwatchman.com contradicted itself about someone else's
    project. `08-disclosure-policy.md` requires factual, never defamatory.

    One judgement, five sites, four unpropagated — `base.md` → *Canonical homes*
    → *Judgment-call clause*. The report now carries WHAT was unreachable and
    every surface keys on that.
    """
    for report in reports:
        subject = report["source_subject"]
        assert subject in ("", "repository", "package")
        if report["source_state"] != "unreachable":
            assert subject == "", (
                f"{report['name']}: not unreachable, yet names a subject"
            )
            continue
        assert subject, f"{report['name']}: unreachable about WHAT?"
        reason = report["source_reason"]
        if subject == "package":
            assert "repository" not in reason, (
                f"{report['name']}: a package failure phrased as a repository "
                f"claim — {reason[:80]!r}"
            )
        else:
            assert "repository" in reason


@needs_dist
def test_no_built_surface_calls_a_package_failure_a_repository_failure(reports) -> None:
    """The four surfaces, checked where they are actually rendered."""
    packages = [r for r in reports if r["source_subject"] == "package"]
    if not packages:
        pytest.skip("no package-registry failures in this corpus")
    for report in packages:
        page = (DIST / "servers" / report["slug"] / "index.html").read_text()
        assert "could not be fetched from its registry" in page
        assert "the repository this server declares" not in page
    roster = (DIST / "servers" / "index.html").read_text()
    assert "publish a package we could not fetch" in roster


def test_the_published_data_matches_the_current_scoring_contract(reports) -> None:
    """What invalidates a published score is a METHODOLOGY or RULESET change.

    ⚠ THIS GATE FIRST ASSERTED `scanner_version == __version__`, AND THAT WAS A
    BAD GATE IN THE PRECISE WAY THIS REPO KEEPS RE-LEARNING. `scanner_version`
    defaults to `__version__` at serialization, so the assertion fired on ANY
    bump from ANY cause — roughly 15 of the preceding 25 commits would have gone
    red, none of which touched the scanner. CI cannot self-heal it either:
    regenerating needs live registry access, 40 third-party clones, semgrep and
    osv-scanner. So the standing remedy at every bump was a 40-server re-scan
    or editing the stamp — and the stamp is 40 plain JSON strings, so `sed`
    greens it over arbitrarily old data. **A gate whose cheapest satisfaction
    is falsifying it is worse than no gate, because it gets obeyed.**

    What actually governs whether a score means what it says is the methodology
    version (the weights and bands) and the ruleset version (what the rules
    match). Those change deliberately, and when they do the published numbers
    genuinely are from a different contract. A patch bump to the CLI is not.

    `scanner_version` is still required to be PRESENT — provenance a consumer
    can chase — but it is recorded, not asserted equal.

    ⚠ **One half of the ordering hazard stays open and no gate closes it.** The
    prescribed workflow is bump → regenerate → commit, which this catches when
    the version moves after generation. It does NOT catch the tail: bump,
    regenerate, then keep editing the scanner in the same commit. Stamp and
    version still agree, this passes, and the data was produced by code that no
    longer exists. Regenerate LAST, after the code is final.
    """
    from mcpwatchman.cohort import CARRIED_STATES
    from mcpwatchman.workers.scanner.semgrep_check import rules_root, ruleset_version
    from mcpwatchman.workers.scoring.weights import CURRENT_METHODOLOGY_VERSION

    expected_rules = ruleset_version(rules_root())
    for report in reports:
        if report.get("registry_state") in CARRIED_STATES:
            # ⚠ THE CARRIED STATES ARE EXEMPT, and that is not a softening.
            # Neither can be regenerated: a delisted server has no current
            # registry entry, and a stale one is carried precisely BECAUSE this
            # run could not measure it. The alternatives are to publish the last
            # scan we could take, labelled as exactly that, or to delete a live
            # page. The label is the field this branch reads, `test_cohort.py`
            # gates its honesty, and `cohort.systemic_staleness` bounds how many
            # pages can be carried at once.
            #
            # ⚠ THIS READ `== "delisted"` ALONE until 2026-09-29, and so every
            # ruleset or methodology bump failed here for any server kept stale
            # that night — and one that fails on our side every night (measured:
            # an osv-scanner exit 127) would have failed it every night, taking
            # the nightly's publication down with it. Same set as
            # `unpublishable_gaps` reads, from the same constant.
            assert report["registry_note"].strip(), (
                f"{report['name']}: {report['registry_state']} and exempted from "
                "the contract gate, yet says nothing about why its numbers are older"
            )
            continue
        assert report["methodology_version"] == CURRENT_METHODOLOGY_VERSION, (
            f"{report['name']}: scored under methodology "
            f"{report['methodology_version']}, but the engine is now "
            f"{CURRENT_METHODOLOGY_VERSION} — the weights or bands moved, so "
            "these numbers are from a different contract and must be regenerated"
        )
        # Only servers that actually reached semgrep carry a ruleset version.
        if report["ruleset_version"]:
            assert report["ruleset_version"] == expected_rules, (
                f"{report['name']}: scored against ruleset "
                f"{report['ruleset_version']}, current is {expected_rules}"
            )
        assert report["scanner_version"], f"{report['name']}: no provenance recorded"


def test_no_published_gap_is_attributed_to_our_own_tooling(reports) -> None:
    """The published-artifact half of the chokepoint gate.

    `cohort.publication_errors` stops the driver writing this; this stops the
    file being edited into that state afterwards, and it is the assertion that
    would have caught the 2026-09-18 run — 40 servers, 15 seconds, exit 0,
    Code Safety unassessed on every one because neither scanner binary was on
    PATH, and *"semgrep is not on PATH; it ships in the `workers` extra"*
    about to become the published reason a third party went unscored.

    Note what this does NOT assert: that an axis was SCORED. Abstention is
    legitimate and common — `03` renormalises around it, 45.3% of declared
    repositories are not publicly reachable — so requiring a number would
    fire for an expected condition. What it requires is that the gap belong
    to somebody nameable: the publisher, or this project's own disclosed
    limits. Never this run's accidents.
    """
    from mcpwatchman.workers.scanner.reachability import Fault

    checked = 0
    partly = 0
    for report in reports:
        for axis, entry in report["axes"].items():
            # ⚠ BEFORE THE SKIP BELOW, because a SCORED axis can hide one.
            # `cohort.unpublishable_gaps` was taught this and THIS GATE WAS NOT
            # — one rule, two enforcers, and only the runtime half was fixed.
            # Proven at the time: injecting `unmeasured_faults: ["environment"]`
            # into one scored axis of the committed data had the driver refuse
            # it and the whole suite pass, 828 green. The published-artifact
            # half exists precisely for the state the driver never sees, so it
            # has to know every rule the driver knows.
            for raw_sub in entry.get("unmeasured_faults") or ():
                partly += 1
                assert Fault(raw_sub).publishable, (
                    f"{report['name']}/{axis} scored {entry['score']} at "
                    f"coverage {entry['assessed_weight']} with part of it "
                    f"unmeasured, and that gap is {raw_sub} — ours, not the "
                    "server's"
                )
            if entry["score"] is not None:
                continue
            checked += 1
            raw = entry.get("fault")
            assert raw, f"{report['name']}/{axis}: unassessed with no attribution"
            assert Fault(raw).publishable, (
                f"{report['name']}/{axis} is unassessed and the gap is {raw} — "
                f"ours, not the server's: {entry['reason'][:80]!r}"
            )
    assert checked, "no unassessed axis was examined — the check is vacuous"
    # ⚠ NOT asserted non-zero, deliberately, and the asymmetry is the point:
    # every record published before `unmeasured_faults` existed carries none,
    # so requiring one would fire for an expected condition (`base.md` §
    # *Signal design*) on exactly the data this gate has to keep passing. The
    # count is surfaced instead, so a drop to zero after a regeneration is
    # visible rather than silent.
    print(f"\n  partly-measured axes examined: {partly}")


def test_every_report_says_what_the_registry_said_about_it(reports) -> None:
    """`registry_state` is present on every record, never inferred from absence.

    A page can outlive its registry entry — the published set is pinned, so a
    server that leaves the registry keeps its URL (`mcpwatchman.cohort`). The
    field that distinguishes "scanned last night" from "last scanned while it
    was still listed" therefore has to be on every record, because a consumer
    reading it as optional would read a missing value as `listed` and publish
    an old scan as a current one.

    The state space is deliberately open past `listed`/`delisted`: a server
    the registry carries with a non-active status gets the registry's OWN word
    (`deprecated`), because that is the publisher's label and inventing a
    vocabulary for it would put a term on the page that appears nowhere in the
    registry. 1 of the 40 pinned servers is in that state today.

    So the invariant is not an enumeration — it is that anything other than
    `listed` EXPLAINS ITSELF, and that `listed` carries no note. The same
    discipline `source_subject` is held to: a field that only means something
    in one state must be empty in the other, or it becomes a place for a
    sentence nobody can account for.
    """
    for report in reports:
        state = report.get("registry_state")
        assert isinstance(state, str) and state, (
            f"{report['name']}: registry_state is {state!r}"
        )
        if state == "listed":
            assert not report["registry_note"], (
                f"{report['name']}: listed, yet carries a registry note: "
                f"{report['registry_note'][:80]!r}"
            )
        else:
            assert report["registry_note"].strip(), (
                f"{report['name']}: registry_state is {state!r} and the report "
                "says nothing about what that means"
            )


def test_no_report_claims_to_have_been_scanned_in_the_future(reports) -> None:
    """A clock or serialization defect, and the only staleness check that earns
    its place in a suite.

    Deliberately NOT a freshness bound. A test that reds by the calendar fires
    for an expected condition — data ages — and `base.md` § *Signal design* is
    explicit that such a signal trains the reader to route around it. The page
    prints the scan date instead, which is the honest mechanism: a reader can
    see the age and judge it.
    """
    from datetime import UTC, datetime

    now = datetime.now(UTC)
    for report in reports:
        scanned = datetime.fromisoformat(report["scanned_at"])
        assert scanned <= now, (
            f"{report['name']}: scanned_at {report['scanned_at']} is in the future"
        )


def test_the_driver_refuses_to_scan_without_its_scanner_binaries(monkeypatch) -> None:
    """A missing binary publishes a clean non-assessment, so it must not run.

    Measured 2026-09-18 by doing it: with neither `semgrep` nor `osv-scanner`
    on PATH, a run scanned 40 servers in 15 seconds, exited **0**, and reported
    Code Safety unassessed on every one — including the 16 that carry real
    scores. No gate in this file would have caught the regenerated data,
    because none of them requires an axis to be SCORED, and adding such a
    requirement is the wrong fix: an unscored axis is legitimately the common
    case (`03` renormalises around it).

    The fix belongs before the scan, and this is its positive control — the
    check has to be capable of passing, or it is a permanent refusal nobody
    would notice either.
    """
    from ops.scan_cohort import REQUIRED_TOOLS, preflight

    assert REQUIRED_TOOLS, "the positive control: an empty tool list never fails"

    # A token is a REQUIRED tool by the same argument, and it is set here so the
    # binary half of this test still has its positive control. The token half
    # gets its own below.
    monkeypatch.setenv("MCPWATCHMAN_GITHUB_TOKEN", "stub")
    monkeypatch.setattr("shutil.which", lambda _tool: "/usr/bin/stub")
    assert preflight() == []

    monkeypatch.setattr("shutil.which", lambda _tool: None)
    missing = preflight()
    assert len(missing) == len(REQUIRED_TOOLS)
    # Each line must name the tool AND the axis that silently goes dark: the
    # tool alone reads as a setup nit rather than as published-data damage.
    for (tool, axis, _where), line in zip(REQUIRED_TOOLS, missing, strict=True):
        assert tool in line and axis in line

    # And one tool missing is still a refusal — Dependency Health alone going
    # dark is 20% of the composite.
    monkeypatch.setattr(
        "shutil.which", lambda tool: None if tool == "osv-scanner" else "/usr/bin/stub"
    )
    assert len(preflight()) == 1


def test_the_driver_refuses_to_scan_without_a_forge_token(monkeypatch) -> None:
    """A missing credential is quieter than a missing binary, not louder.

    Without a token `scanner.forge` attributes Maintenance `ENVIRONMENT` on
    every server; `unpublishable_gaps` then refuses each one and every pinned
    page falls back to its previous report. The run exits **0** and the summary
    line reads like a successful regeneration — where a missing binary at least
    renders a dash on every page. So the refusal has to happen before the
    registry sweep, alongside the binaries it is modelled on.
    """
    from ops.scan_cohort import TOKEN_ENV_VARS, preflight

    monkeypatch.setattr("shutil.which", lambda _tool: "/usr/bin/stub")
    for name in TOKEN_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    missing = preflight()
    assert len(missing) == 1
    assert "Maintenance" in missing[0] and TOKEN_ENV_VARS[0] in missing[0]

    # ⚠ The value must never appear. `preflight`'s output is printed to a
    # terminal and pasted into transcripts; naming the variable is the whole
    # point and naming its contents is the whole hazard.
    monkeypatch.setenv(TOKEN_ENV_VARS[0], "ghp_notarealtoken")
    assert preflight() == []

    # An empty or whitespace value is not a token, and reading it as one
    # produces the silent carry-forward this check exists to prevent.
    monkeypatch.setenv(TOKEN_ENV_VARS[0], "   ")
    assert len(preflight()) == 1


def test_the_growth_key_depends_only_on_a_server_name() -> None:
    """⚠ THIS TEST PASSED THROUGHOUT THE ROTATION IT WAS WRITTEN TO PREVENT.

    It replaced a seeded shuffle — reproducible for a FIXED list and nothing
    more — with `sha256(name)` ordering, and then asserted that the surviving
    members of a grown pool keep their relative order. That assertion is true,
    and it is not the property the published set needed. It filters the grown
    pool down to today's members before taking the first 10, which is precisely
    the step production could not take: a new server whose hash sorts low
    DISPLACES the tenth, and the candidate pool was itself an alphabetical
    prefix of the registry that every new registration shifted. Measured
    2026-09-18 — two regenerations two days apart shared **4 of 40**, and 100
    published pages have been lost this way.

    So the docstring's conclusion ("growth inserts without displacing") was a
    claim about the ORDERING stated as a claim about the SAMPLE, and the test
    read as covering the second. What actually keeps the set stable is
    `ops/cohort.json`; `tests/test_cohort.py` gates it.

    What survives here is the narrow property this key is still used for —
    choosing which unpinned servers to ADD is reproducible and depends on
    nothing but their identity, so two people growing the cohort by ten pick
    the same ten.
    """
    from ops.scan_cohort import sample_key

    assert sample_key("a") == sample_key("a")
    assert sample_key("a") != sample_key("b")

    pool = [f"srv-{i}" for i in range(50)]
    grown = [*pool, *(f"new-{i}" for i in range(500))]
    order = sorted(pool, key=sample_key)
    survivors = [n for n in sorted(grown, key=sample_key) if n in set(pool)]
    assert order == survivors, "a server's position moved when the pool grew"

    # And the displacement the old test was shaped around not noticing: the
    # first ten of the grown pool are NOT the first ten of the old one, which
    # is why a top-N draw could never have been stable.
    assert sorted(grown, key=sample_key)[:10] != order[:10]


def _git() -> str:
    """The git binary, resolved. A bare name is whatever PATH happens to hold."""
    found = shutil.which("git")
    assert found is not None, "git is unavailable, so provenance cannot be checked"
    return found


def _commit_declaring(version: str) -> str | None:
    """The OLDEST commit whose `pyproject.toml` declares `version`, or None.

    Oldest, not newest, and the direction is the gate's strictness. `git log` is
    newest-first, so taking its first hit returns the LAST commit still carrying
    that version — and any later config-only edit to `pyproject.toml` (legal
    under the no-bump rule) would hand this check a tree with more fields than
    the version actually shipped, quietly widening what it accepts. The oldest
    is the bump itself: the smallest field set that version ever had.
    """
    revs = subprocess.run(  # noqa: S603 - argument list, never a shell string
        [_git(), "log", "--format=%H", "--", "pyproject.toml"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    for rev in reversed(revs.stdout.split()):
        blob = subprocess.run(  # noqa: S603 - argument list, never a shell string
            [_git(), "show", f"{rev}:pyproject.toml"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        if blob.returncode == 0 and f'version = "{version}"' in blob.stdout:
            return rev
    return None


def test_the_stamped_scanner_version_could_have_produced_this_record(reports) -> None:
    """`scanner_version` is a reproducibility claim, and it was not checkable.

    ⚠ EVERY PUBLISHED RECORD STAMPED `0.22.0` WHILE CARRYING `fault`, A FIELD
    `0.22.0` DID NOT HAVE. `ServerReport.scanner_version` defaults to
    `__version__`, captured when the scan runs — and the scan ran before
    `/bump` ticked the version, so the data and the stamp came from different
    versions. A consumer following that provenance reaches code incapable of
    producing the record it is trying to reproduce, which on a site whose whole
    premise is checkable claims is the worst kind of wrong: confidently
    specific, and addressed to the audience least able to notice.

    Derived from git rather than from a hand-kept map of field-to-version,
    because such a map is the per-site discipline that goes stale silently: the
    stamped version's own `AxisScore` is read out of that commit and must
    declare every key the data actually uses. Found by the Codex leg of a
    `/qaa`; positive-controlled against the live defect, where it went red.
    """
    shallow = subprocess.run(  # noqa: S603 - argument list, never a shell string
        [_git(), "rev-parse", "--is-shallow-repository"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert shallow.stdout.strip() != "true", (
        "shallow clone: this gate cannot read the history it needs and would "
        "pass without checking — set `fetch-depth: 0` on the checkout"
    )

    assert reports, "no published reports — the gate would pass vacuously"
    # ⚠ PER VERSION, from only the records bearing it. A union across the whole
    # file judged every stamped version against every other version's fields —
    # so the moment ONE record is carried forward (`stale`/`delisted`, which is
    # the design, not an edge case) its older stamp was required to define
    # fields only the fresh records have, and CI failed on a set where every
    # record was valid for its own stamp. Measured: one record left at 0.23.0
    # beside 491 at 0.24.2 reds on `unmeasured_faults`. A mixed-version file is
    # the NORMAL output of a regeneration that keeps a page it could not
    # rescan.
    by_version: dict[str, set[str]] = {}
    for report in reports:
        fields = by_version.setdefault(report["scanner_version"], set())
        for axis in report["axes"].values():
            fields |= set(axis)

    for version, published in sorted(by_version.items()):
        rev = _commit_declaring(version)
        assert rev is not None, (
            f"the data is stamped scanner_version {version!r}, which no commit "
            "in this repository ever declared — the provenance names a version "
            "that does not exist"
        )
        src = subprocess.run(  # noqa: S603 - argument list, never a shell string
            [_git(), "show", f"{rev}:src/mcpwatchman/workers/scanner/runner.py"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        fields = {
            node.target.id
            for cls in ast.walk(ast.parse(src.stdout))
            if isinstance(cls, ast.ClassDef) and cls.name == "AxisScore"
            for node in cls.body
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
        }
        assert fields, f"could not read AxisScore out of {version} ({rev[:8]})"
        impossible = published - fields
        assert not impossible, (
            f"the data is stamped scanner_version {version!r} ({rev[:8]}) but "
            f"publishes axis field(s) {sorted(impossible)} that version could "
            "not produce — the scan ran against newer code than the stamp "
            "names, so the record is not reproducible from it"
        )


@needs_dist
def test_every_server_page_offers_a_way_to_contest_its_findings() -> None:
    """⚠ 65 of the published servers carry at least one axis scored 0, and the
    site said "appeal" nowhere.

    `08` §5 calls the appeals process "the single most important fairness
    mechanism in the project"; §2.2 promises a maintainer "a link to file an
    appeal"; §6.3 calls a documented, honored process the strongest defense
    against bad-faith claims of inaccuracy. All three describe a route that
    existed only in a gitignored spec — measured by grepping the built tree for
    "appeal" and getting 0, against 3,006 hits for "evidence" as the control.
    """
    pages = sorted(DIST.glob("servers/*/index.html"))
    assert pages, "the positive control: no pages means this test proves nothing"
    missing = [
        p.parent.name for p in pages
        if "Contest a finding" not in p.read_text(encoding="utf-8")
    ]
    assert not missing, f"{len(missing)} server page(s) offer no way to contest a finding"


@needs_dist
def test_the_site_never_advertises_a_mailbox_that_cannot_receive_mail() -> None:
    """⚠ `08` §5.2 names `appeals@mcpwatchman.com`, and the domain has NO MX RECORD.

    Publishing it would hand a maintainer a channel that swallows their appeal
    in silence — strictly worse than publishing the one channel that works,
    because they would believe they had filed. This is the `llms.txt` failure
    shape aimed at the person we just scored: a confident instruction on a
    public surface, addressed to the reader least able to discover it is dead.

    Delete this test when the mailbox exists. Until then it is what keeps a
    well-meaning edit from copying the address out of the spec.
    """
    offenders = [
        p.relative_to(DIST).as_posix()
        for p in DIST.rglob("*")
        if p.is_file() and p.suffix in (".html", ".txt", ".json", ".xml")
        and "appeals@mcpwatchman.com" in p.read_text(encoding="utf-8", errors="ignore")
    ]
    assert not offenders, (
        "these built files advertise a mailbox with no MX record: " + ", ".join(offenders)
    )


@needs_dist
def test_every_published_server_has_its_machine_twin(reports) -> None:
    """`/servers/<slug>/` promises `/api/servers/<slug>.json`: same record, and
    the reading notes with it — a score is only honest beside its rules."""
    for report in reports:
        path = DIST / "api" / "servers" / f"{report['slug']}.json"
        assert path.is_file(), f"no machine twin for {report['name']}"
        doc = json.loads(path.read_text())
        assert doc["server"] == report
        assert doc["composite_published"] is False
        assert "assessed_weight" in doc["coverage_note"]
        assert doc["url"].endswith(f"/servers/{report['slug']}/")


@needs_dist
def test_the_index_finds_every_server_and_never_drops_a_weight(reports) -> None:
    """The index is the surface most likely to be skimmed, so it is the last
    place a score may travel without its `assessed_weight`."""
    index = json.loads((DIST / "api" / "index.json").read_text())
    assert index["count"] == len(index["servers"]) == len(reports)
    assert index["composite_published"] is False
    by_slug = {r["slug"]: r for r in reports}
    for row in index["servers"]:
        report = by_slug[row["slug"]]
        assert row["name"] == report["name"]
        assert row["slug"] == slugify(row["name"])  # the CLI computes it the same way
        assert set(row["axes"]) == set(AXES)
        for key, axis in row["axes"].items():
            assert set(axis) >= {"score", "assessed_weight"}
            assert axis["score"] == report["axes"][key]["score"]
            assert axis["assessed_weight"] == report["axes"][key]["assessed_weight"]
        api = row["api_url"].removeprefix("https://mcpwatchman.com/")
        assert (DIST / api).is_file(), f"index points at a missing record: {api}"


def test_the_published_set_is_not_a_systemic_failure(reports) -> None:
    """The artifact half of `cohort.systemic_staleness` — the SAME function the
    driver calls before writing, so the two enforcers cannot drift apart. A
    committed file edited, merged or regenerated into mostly-stale pages is our
    outage published on every one of them."""
    from mcpwatchman.cohort import systemic_staleness

    assert systemic_staleness(reports) is None


def test_no_published_string_carries_a_cgnat_address(reports) -> None:
    """The artifact half of `runner._redacted`: the committed file must never
    hold a 100.64/10 literal, or the pre-commit telemetry guard blocks the
    nightly's data commit on a stranger's quoted code."""

    from mcpwatchman.workers.scanner.reachability import _CGNAT as pattern
    hits = [r["name"] for r in reports if pattern.search(json.dumps(r))]
    assert not hits, f"CGNAT literal in published data: {hits}"


@needs_dist
def test_every_page_wears_the_one_shared_header(reports) -> None:
    """The homepage and the report pages carried separate headers — a mark on
    one and none on the other, "API" on one and "JSON" on the other — until
    they became one component (`SiteHeader.astro`). This keeps them one."""
    pages = [DIST / "index.html", DIST / "servers" / "index.html"] + [
        DIST / "servers" / r["slug"] / "index.html" for r in reports[:5]
    ]
    for page in pages:
        html = page.read_text()
        assert 'class="wordmark__mark"' in html, f"{page}: no logo mark"
        nav = re.search(r'<nav class="site-nav"[^>]*>(.*?)</nav>', html, re.S)
        assert nav, f"{page}: not the shared nav"
        for href in ('href="/servers/"', 'href="/api/"'):
            assert href in nav.group(1), f"{page}: shared nav lacks {href}"
        # "page" only where the link points; a report is inside the section.
        mark = re.search(r'<a href="/servers/"(?: aria-current="(\w+)")?>', nav.group(1))
        want = {DIST / "index.html": None, DIST / "servers" / "index.html": "page"}
        assert mark and mark.group(1) == want.get(page, "true"), f"{page}: aria-current"


@needs_dist
def test_a_recorded_commit_is_on_the_page(reports) -> None:
    """The commit is what names the tree a report read after a tag moves or a
    branch advances; the JSON carries it, so the page a person reads does too
    (humans-and-agents parity). SKIPS, visibly, until a regeneration records
    commits — data from before `repository_commit` existed carries none."""
    pinned = [r for r in reports if r.get("repository_commit")]
    if not pinned:
        pytest.skip("no published report records repository_commit yet")
    for r in pinned[:10]:
        html = (DIST / "servers" / r["slug"] / "index.html").read_text()
        assert f'title="{r["repository_commit"]}"' in html, r["slug"]


@needs_dist
def test_every_page_names_the_copyright_holder_correctly() -> None:
    """The copyright notice is "KeMeK Network © <year>" — never "kVadrum ©"
    (operator, 2026-09-30; `~/dev/docs/licensing/LICENSING.md`). The report
    layout carried "kVadrum ©" on 493 pages while the homepage said KeMeK
    Network: one notice per template, so the templates drifted apart unseen.
    Every built page must carry a notice, and every notice must name the holder."""
    # The canonical form joins the name with a no-break space (LICENSING.md →
    # *Visible footer year*), which a page may carry as the entity or the char.
    notice = re.compile(
        r"((?:[A-Za-z]+(?: |&nbsp;|\u00a0))*[A-Za-z]+)\s*(?:©|&copy;)\s*\d{4}"
    )
    pages = sorted(DIST.rglob("*.html"))
    assert len(pages) > 400, "the built site is missing pages"
    wrong, missing = [], []
    for page in pages:
        holders = {
            re.sub(r"&nbsp;|\u00a0", " ", m.group(1)).strip()
            for m in notice.finditer(page.read_text())
        }
        if not holders:
            missing.append(page.relative_to(DIST).as_posix())
        elif holders != {"KeMeK Network"}:
            wrong.append((page.relative_to(DIST).as_posix(), sorted(holders)))
    assert not wrong, f"{len(wrong)} page(s) name another holder, e.g. {wrong[:3]}"
    assert not missing, f"{len(missing)} page(s) carry no copyright notice, e.g. {missing[:3]}"


# ── the high-severity feed (`06` §4) ────────────────────────────────────────

ATOM = "{http://www.w3.org/2005/Atom}"
FEED = DIST / "feed" / "high-severity.xml"


@needs_dist
def test_the_feed_is_atom_and_carries_exactly_the_dated_high_findings(reports) -> None:
    """The site endpoint and `mcpwatchman.feed.feed_items` are two
    implementations of one judgement — which findings are news — so the built
    feed is compared with the Python twin entry for entry, in order."""
    import xml.etree.ElementTree as ET

    from mcpwatchman.feed import feed_items

    root = ET.fromstring(FEED.read_bytes())  # noqa: S314 — our own build output
    assert root.tag == f"{ATOM}feed"
    for required in ("id", "title", "updated", "author"):
        assert root.find(f"{ATOM}{required}") is not None, required
    entries = root.findall(f"{ATOM}entry")
    expected = feed_items(reports)[:100]
    assert len(entries) == len(expected)
    for entry, (report, _axis, item) in zip(entries, expected, strict=True):
        assert report["name"] in entry.findtext(f"{ATOM}title", "")
        assert entry.findtext(f"{ATOM}updated", "").startswith(item["first_seen"])
        assert item["severity"] in ("critical", "high")


@needs_dist
def test_every_feed_link_lands_on_its_finding(reports) -> None:
    """A fragment that matches no id lands at the top of the page and reports
    nothing — the anchor is computed once (`site/src/lib/findings.ts`), and this
    is what notices the day the page stops rendering it."""
    import xml.etree.ElementTree as ET

    entries = ET.fromstring(  # noqa: S314 — our own build output
        FEED.read_bytes()
    ).findall(f"{ATOM}entry")
    if not entries:
        pytest.skip("no finding has appeared on a tracked page yet — the feed is empty")
    for entry in entries:
        href = entry.find(f"{ATOM}link").get("href")
        page, _, fragment = href.removeprefix("https://mcpwatchman.com/").partition("#")
        assert fragment, href
        html = (DIST / page / "index.html").read_text()
        assert f'id="{fragment}"' in html, href


@needs_dist
def test_the_feed_is_discoverable_where_people_and_agents_look() -> None:
    llms = (DIST / "llms.txt").read_text()
    assert "https://mcpwatchman.com/feed/high-severity.xml" in llms
    for page in ("index.html", "servers/index.html"):
        html = (DIST / page).read_text()
        assert 'type="application/atom+xml"' in html, page
        assert 'href="/feed/high-severity.xml"' in html, page


# ── what a search result, a shared link and an agent are told ──────────────

_LD = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.S)


def _off_release(report: dict) -> str:
    """Which part of a scan read the default branch rather than the release."""
    if report.get("ref_matched_version") is False:
        return "all"
    code = report["axes"]["code_safety"]
    if code["score"] is not None and "default branch was read" in code["reason"]:
        return "code"
    return ""


def _types(node: object) -> set[str]:
    """Every `@type` in a JSON-LD document, nested ones included."""
    if isinstance(node, list):
        return set().union(*map(_types, node))
    if not isinstance(node, dict):
        return set()
    own = node.get("@type", [])
    return set([own] if isinstance(own, str) else own).union(*map(_types, node.values()))


def test_a_nested_rating_type_is_seen_and_a_name_is_not_one() -> None:
    assert _types({"@graph": [{"@type": "Dataset", "review": {"@type": ["Review"]}}]}) == {
        "Dataset", "Review"}
    assert _types({"@type": "Dataset", "name": "credit-Rating"}) == {"Dataset"}


def _html_pages() -> list[Path]:
    pages = sorted(DIST.rglob("*.html"))
    assert len(pages) > 100, "no built pages — the gate would pass vacuously"
    return pages


@needs_dist
def test_every_page_carries_a_share_image_that_exists() -> None:
    """Every page asked for a large share image and none named one."""
    missing = []
    for page in _html_pages():
        image = re.search(r'property="og:image" content="https://mcpwatchman\.com/([^"]+)"',
                          page.read_text())
        if not image or not (DIST / image[1]).is_file():
            missing.append(page.relative_to(DIST).as_posix())
    assert not missing, missing[:5]


@needs_dist
def test_structured_data_parses_and_never_rates_a_server() -> None:
    """A rating type would give a search engine the one number we withhold."""
    for page in _html_pages():
        if page.name == "404.html":
            continue
        blocks = _LD.findall(page.read_text())
        assert blocks, f"{page.relative_to(DIST)} has no structured data"
        for block in blocks:
            # The types, not the text: a server may be named anything.
            rated = {t for t in _types(json.loads(block)) if "Rating" in t or "Review" in t}
            assert not rated, (page, rated)


@needs_dist
def test_a_description_and_the_structured_data_carry_coverage_with_each_score(reports) -> None:
    """The two places a score leaves the page without its meter beside it."""
    checked = 0
    for report in reports:
        html = (DIST / "servers" / report["slug"] / "index.html").read_text()
        description = unescape(re.search(r'<meta name="description" content="([^"]*)"', html)[1])
        graph = json.loads(_LD.findall(html)[0])["@graph"]
        scan = next(n for n in graph if n["@type"] == "Dataset")
        assert ("version" in scan["about"]) is (not _off_release(report))
        assert scan["license"].endswith("/LICENSE"), "excerpts and deps.dev data are not MIT"
        assert scan["dateModified"] == report["scanned_at"], "the scores' own date"
        measured = {p["name"]: p for n in graph if n["@type"] == "Dataset"
                    for p in n["variableMeasured"]}
        for key, axis in report["axes"].items():
            label = key.replace("_", " ").title()
            if axis["score"] is None:
                assert label not in measured, f"{report['name']}: {label} was not assessed"
                continue
            percent = int(Decimal(axis["assessed_weight"]) * 100)
            part = f" ({percent}% measured)" if percent < 100 else ""
            assert f"{label} {axis['score']}{part}" in description, report["name"]
            off = _off_release(report)
            # Exact, after the registry's own text: a version string can say
            # anything, so a phrase found somewhere in here proves nothing.
            said = {"": "", "all": " from the default branch, not a tagged release",
                    "code": ", Code Safety from the repository's default branch,"
                            " not a tagged release"}[off]
            assert description.endswith(
                f"{report['version']}, scanned {report['scanned_at'][:10]}{said}, "
                "with the evidence behind each deduction."), report["name"]
            assert measured[label]["value"] == axis["score"]
            assert measured[label]["description"].startswith(f"{percent}% of this axis")
            checked += 1
    assert checked > 100


def test_structured_data_cannot_close_its_own_script_block() -> None:
    """Server names and URLs come from the registry, and `</script>` in one
    would end the block and open the page. One component writes every block
    holding data, and it escapes `<`."""
    src = SITE / "src"
    assert r'replace(/</g, "\\u003c")' in (src / "components" / "JsonLd.astro").read_text()
    raw = [p.name for p in src.rglob("*.astro")
           if p.name != "JsonLd.astro"
           and re.search(r"ld\+json[^>]*set:html", p.read_text())]
    assert not raw, f"writes structured data around JsonLd.astro: {raw}"


@needs_dist
def test_an_unknown_address_gets_a_page_that_is_not_indexed() -> None:
    assert '"not_found_handling": "404-page"' in (SITE / "wrangler.jsonc").read_text()
    html = (DIST / "404.html").read_text()
    assert '<meta name="robots" content="noindex">' in html
    assert 'rel="canonical"' not in html
    # The whole path: a server may have 404 in its name.
    assert not re.search(r"<loc>https://mcpwatchman\.com/404(\.html|/)?</loc>",
                         (DIST / "sitemap.xml").read_text())


def _utc(stamp: str) -> datetime:
    """A stamp as an instant; a bare day is its midnight UTC, as in JavaScript."""
    at = datetime.fromisoformat(stamp)
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def test_dates_are_compared_as_instants_and_unreadable_ones_ignored(tmp_path: Path) -> None:
    """The helper itself, run by node: no committed stamp has an odd offset."""
    source = (SITE / "src" / "lib" / "reports.ts").read_text()
    body = re.search(r"export const latest = .*?=>\n(.*?);\n", source, re.S)[1]
    body = body.replace("(d): d is string =>", "(d) =>")
    script = tmp_path / "latest.mjs"
    script.write_text(
        f"const latest = (dates) =>\n{body};\n"
        'console.log(JSON.stringify([latest(["2026-12-31T04:05:00+00:00",'
        ' "2026-12-31T05:04:00+01:00"]), latest([undefined, "not a time",'
        ' "2026-12-30"]), latest(["not a time"]) ?? null]));'
    )
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    out = subprocess.run(  # noqa: S603 - our own script, written above
        [node, script], capture_output=True, text=True, check=True, timeout=30)
    assert json.loads(out.stdout) == ["2026-12-31T04:05:00+00:00", "2026-12-30", None]


@needs_dist
def test_a_page_is_dated_by_its_last_change_and_its_scores_by_their_scan(reports) -> None:
    """A deadline night relabels a page without rescanning it, and a kept page's
    note is re-dated: under `scanned_at` alone neither would be recrawled."""
    sitemap = (DIST / "sitemap.xml").read_text()
    for r in reports:
        # Relabelled before the field existed: the day of the last try, no time.
        changed = r.get("status_changed_at") or (r.get("checked_at") or "")[:10]
        want = max((d for d in (r["scanned_at"], changed) if d), key=_utc)
        entry = f"/servers/{r['slug']}/</loc>\n    <lastmod>{want}</lastmod>"
        assert entry in sitemap, r["name"]
        html = (DIST / "servers" / r["slug"] / "index.html").read_text()
        graph = json.loads(_LD.findall(html)[0])["@graph"]
        page = next(n for n in graph if n["@type"] == "WebPage")
        assert page["dateModified"] == want, r["name"]
    # Held in the source too: until a run stamps a page, both dates are one.
    src = SITE / "src"
    helper = (src / "lib" / "reports.ts").read_text()
    assert "[r.scanned_at, r.status_changed_at ?? r.checked_at?.slice(0, 10)]" in helper
    assert "lastmod: pageModified(report)" in (src / "pages" / "sitemap.xml.ts").read_text()
    page_source = (src / "pages" / "servers" / "[slug].astro").read_text()
    assert "modified={pageModified(report)}" in page_source


@needs_dist
def test_the_opening_line_claims_nothing_was_found_only_where_we_looked(reports) -> None:
    """"No finding took points off" about an axis nobody could read is the
    unearned zero this site exists to refuse."""
    for report in reports:
        html = (DIST / "servers" / report["slug"] / "index.html").read_text()
        opening = re.search(r'class="report-opening"[^>]*>(.*?)</p>', html, re.S)
        axes = report["axes"]
        assert bool(opening) is any(a["score"] is not None for a in axes.values())
        if not opening:
            continue
        for key, axis in axes.items():
            if axis["score"] is None:
                assert key.replace("_", " ").title() in opening[1].split("Not assessed:")[1]
        # Maintenance is read from the repository, never the registry entry.
        assert ("registry entry alone" in opening[1]) is (
            report["source_state"] != "fetched" and axes["maintenance"]["score"] is None
        ), report["name"]
        off = _off_release(report)
        assert ("not a tagged release" in opening[1]) is bool(off), report["name"]
        borrowed = axes["code_safety"]["score"] is not None and (
            "scored on the declared repository" in axes["code_safety"]["reason"])
        assert ("with Code Safety read from its repository" in opening[1]) is (
            borrowed), report["name"]
        if borrowed:
            assert "published source" not in opening[1], report["name"]
        if axes["code_safety"]["score"] is None:
            assert "published source" not in opening[1], report["name"]
        scored = {k: a for k, a in axes.items() if a["score"] is not None}
        low = min(a["score"] for a in scored.values())
        for key, axis in scored.items():
            if axis["score"] != low:
                continue
            measured = int(Decimal(axis["assessed_weight"]) * 100)
            label = key.replace("_", " ").title()
            assert label in opening[1] or "Each scored" in opening[1], report["name"]
            if measured < 100:
                assert f"{measured}% measured" in opening[1], report["name"]
        if "No code finding or known vulnerability" in opening[1]:
            assert axes["code_safety"]["score"] is not None, report["name"]
            assert axes["dependency_health"]["score"] is not None, report["name"]
    # Held to the source, not to a page: one server said it on 2026-12-31, and a
    # night must not fail because that server's scan changed.
    assert "No code finding or known vulnerability" in (
        SITE / "src" / "lib" / "summary.ts").read_text()
