"""The weakness guides under `/findings/`: true to the ruleset, reachable from
every finding, and never saying more than a pattern match establishes."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from ops import site_rules

from mcpwatchman import store

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
DIST = SITE / "dist"
DATA = SITE / "src" / "data" / "scans.json"

needs_dist = pytest.mark.skipif(
    not (DIST / "findings").is_dir(), reason="site not built")


def _guide_ids() -> dict[str, str]:
    """rule id -> guide slug, read from the built pages."""
    out = {}
    for page in (DIST / "findings").glob("*/index.html"):
        for rule in re.findall(r'<div id="(mcp-[a-z0-9-]+)"', page.read_text()):
            assert rule not in out, f"{rule} is explained on two pages"
            out[rule] = page.parent.name
    return out


def test_the_sites_rules_are_the_rulesets() -> None:
    assert site_rules.OUT.read_text() == site_rules.render(site_rules.collect()), (
        "rules changed: run `python ops/site_rules.py`"
    )


def test_the_grades_of_published_findings_are_the_ones_the_guides_print() -> None:
    """The three checks written in Python are graded by hand in `site_rules`,
    so hold every grade against what a real scan recorded."""
    rules = {str(r["id"]): r for r in site_rules.collect()}
    seen = set()
    for report in store.read_reports(DATA):
        if report["ruleset_version"] != _current_ruleset():
            continue
        for item in report["axes"]["code_safety"]["evidence"]:
            rule = rules.get(item["finding"])
            assert rule, f"{item['finding']} is published and has no rule entry"
            assert item["label"].endswith(f"({rule['severity']}/{rule['confidence']})")
            if not rule["deducts"]:
                assert item["deducts"] is False, item["finding"]
            seen.add(item["finding"])
    assert seen, "no finding under the current ruleset — the check would pass vacuously"


def _current_ruleset() -> str:
    from mcpwatchman.workers.scanner.semgrep_check import rules_root, ruleset_version

    return ruleset_version(rules_root())


@needs_dist
def test_every_rule_is_explained_once_and_every_finding_links_there() -> None:
    explained = _guide_ids()
    assert set(explained) == {r["id"] for r in site_rules.collect()}
    linked = 0
    current = _current_ruleset()
    for report in store.read_reports(DATA):
        found = {e["finding"] for e in report["axes"]["code_safety"]["evidence"] if e["path"]}
        if not found:
            continue
        html = (DIST / "servers" / report["slug"] / "index.html").read_text()
        # A page kept from an older ruleset may cite a rule since retired: it
        # renders without a link, and only today's rules owe one.
        if report["ruleset_version"] != current:
            found &= set(explained)
        for rule in found:
            assert f'href="/findings/{explained[rule]}/#{rule}"' in html, (report["name"], rule)
            linked += 1
    assert linked


@needs_dist
def test_the_counts_are_the_datas_and_say_what_a_match_is() -> None:
    reports = [r for r in store.read_reports(DATA)
               if r["axes"]["code_safety"]["score"] is not None]
    by_guide: dict[str, set[str]] = {slug: set() for slug in _guide_ids().values()}
    explained = _guide_ids()
    for r in reports:
        for e in r["axes"]["code_safety"]["evidence"]:
            if e["finding"] in explained:  # or a kept page's retired rule
                by_guide[explained[e["finding"]]].add(r["slug"])
    for slug, servers in by_guide.items():
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", (
            DIST / "findings" / slug / "index.html").read_text()))
        if servers:
            claim = rf"At least {len(servers)} servers? of the {len(reports)} whose"
            assert re.search(claim, text), slug
        else:
            none = f"No match among the findings published for the {len(reports)} servers"
            assert none in text, slug
        assert "not a confirmed vulnerability" in text, slug


@needs_dist
def test_the_package_table_says_how_many_of_its_lists_are_cut_short() -> None:
    deps = [r["axes"]["dependency_health"] for r in store.read_reports(DATA)]
    measured = [d for d in deps if d["score"] is not None]
    cut = sum(d["evidence_omitted"] > 0 for d in measured)
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", (
        DIST / "findings" / "index.html").read_text()))
    assert f"Of the {len(measured)} servers whose dependencies" in text
    assert f"counts are floors: {cut} of those servers have more findings" in text


@needs_dist
def test_the_guides_never_name_a_server_as_an_example() -> None:
    """Counts only. A list of servers by weakness would be a target list built
    from checks whose precision nobody has measured."""
    for page in (DIST / "findings").rglob("index.html"):
        assert not re.search(r'href="/servers/[^"]', page.read_text()), page


def test_rules_json_is_plain_data() -> None:
    assert len(json.loads(site_rules.OUT.read_text())) >= 40
