"""The semgrep runner's failure paths (`04` §4.4).

Every test here is about a way the scanner can report a CLEAN result having
established nothing — the failure shape this project exists to oppose, pointed
at ourselves. None of them need semgrep installed; they drive the parser
directly, which is the point: the dangerous cases are the ones where semgrep is
broken or absent.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import types
from pathlib import Path

import pytest

from mcpwatchman.workers.scanner import semgrep_check as sc
from mcpwatchman.workers.scanner.inventory import (
    FileRecord,
    Inventory,
    Language,
    Role,
    enumerate_tree,
)
from mcpwatchman.workers.scanner.reachability import Fault
from mcpwatchman.workers.scanner.semgrep_check import _prune_unscannable
from mcpwatchman.workers.scoring.composite import Confidence, Severity

RULES = sc.rules_root()


def _inventory(*languages: Language) -> Inventory:
    return Inventory(
        files=tuple(
            FileRecord(
                path=f"s{i}.x", language=lang, role=Role.SOURCE,
                size_bytes=10, sha256="0" * 64,
            )
            for i, lang in enumerate(languages)
        )
    )


def _payload(results, scanned=("server.py",)):
    return json.dumps({"results": list(results), "errors": [],
                       "paths": {"scanned": list(scanned)}})


def _result(rule_id, path="server.py", line=1, severity="ERROR"):
    return {
        "check_id": f"rules.python.{rule_id}",
        "path": path,
        "start": {"line": line},
        "extra": {"message": "bad thing", "severity": severity,
                  "lines": "requires login",
                  "metadata": {"mcp_pattern": "value-to-shell", "cwe": "CWE-78"}},
    }


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "server.py").write_text(
        "import subprocess\n\n\ndef run(cmd):\n"
        "    subprocess.run(cmd, shell=True)\n\n\nprint('tail')\n"
    )
    return tmp_path


def _fake_run(monkeypatch, stdout, returncode=0, raises=None):
    """Stub the bounded runner, not `subprocess.run`.

    The seam moved when the scanner stopped orphaning `semgrep-core` on
    timeout: `run_bounded` must SURVIVE the expiry in order to kill the process
    group, so a timeout is a returned `timed_out=True` rather than a raised
    `TimeoutExpired`. Tests that passed the exception keep passing it and it is
    translated here, so each test still says what it means.
    """
    import subprocess as _sp

    def fake(cmd, **kw):
        if isinstance(raises, _sp.TimeoutExpired):
            return types.SimpleNamespace(
                returncode=-9, stdout="", stderr="", timed_out=True
            )
        if raises is not None:
            raise raises
        return types.SimpleNamespace(
            returncode=returncode, stdout=stdout, stderr="", timed_out=False
        )
    monkeypatch.setattr(sc.shutil, "which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr(sc, "run_bounded", fake)


# --- the ways a broken scan must NOT read as clean ------------------------


def test_semgrep_absent_is_unavailable_not_a_perfect_score(tree, monkeypatch) -> None:
    monkeypatch.setattr(sc.shutil, "which", lambda _: None)
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.UNAVAILABLE
    assert result.score is None
    assert "workers" in result.reason


def test_non_json_output_is_a_failure_not_an_empty_finding_set(tree, monkeypatch) -> None:
    """semgrep exits non-zero with no JSON on a config error."""
    _fake_run(monkeypatch, "Configuration is invalid\n", returncode=2)
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.FAILED
    assert result.score is None
    assert "no JSON" in result.reason


def test_a_timeout_is_a_failure(tree, monkeypatch) -> None:
    _fake_run(monkeypatch, "", raises=subprocess.TimeoutExpired("semgrep", 300))
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.FAILED
    assert result.score is None
    assert "300s" in result.reason


def test_scanning_zero_files_with_source_present_is_a_failure(tree, monkeypatch) -> None:
    """The positive control, wired into the runner rather than left to a test.

    The inventory says there is Python here and semgrep opened nothing. Every
    mechanism that produces this — a repo-supplied ignore file, a bad target
    path, a default ignore list — produces the same confident zero.
    """
    _fake_run(monkeypatch, _payload([], scanned=()))
    result = sc.run_semgrep(tree, rules=RULES, inventory=_inventory(Language.PYTHON))
    assert result.status is sc.SemgrepStatus.FAILED
    assert result.score is None
    assert "scanned 0 files" in result.reason


def test_every_covered_file_pruned_as_minified_is_our_limit_not_an_accident(
    tmp_path, monkeypatch
) -> None:
    """ai.mcpanalytics/analytics, 2026-10-24 → 10-26: its only covered file was
    pruned as minified, semgrep read nothing, and the zero derived to
    ENVIRONMENT — refused every night, so the page froze stale. A deliberate
    prune repeats identically each run, which is what makes it PROJECT."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "index.js").write_text("!function(e){" + "var x=1;" * 200 + "}\n")
    inventory = enumerate_tree(tmp_path)  # taken before pruning, as the runner does
    _fake_run(monkeypatch, _payload([], scanned=()))
    result = sc.run_semgrep(tmp_path, rules=RULES, inventory=inventory)
    assert result.status is sc.SemgrepStatus.UNAVAILABLE
    assert result.score is None
    assert result.fault is Fault.PROJECT and result.fault.publishable
    # The site derives its PROJECT disclosure from this phrase.
    assert "judged machine-generated" in result.reason
    assert result.pruned == 1


def test_zero_files_with_an_unpruned_covered_file_is_still_our_accident(
    tmp_path, monkeypatch
) -> None:
    """The negative control: one covered file SURVIVED the prune and semgrep
    still read nothing — that is the scanner failing, never our limit."""
    (tmp_path / "bundle.js").write_text("!function(e){" + "var x=1;" * 200 + "}\n")
    (tmp_path / "server.py").write_text("print('hi')\n")
    inventory = enumerate_tree(tmp_path)
    _fake_run(monkeypatch, _payload([], scanned=()))
    result = sc.run_semgrep(tmp_path, rules=RULES, inventory=inventory)
    assert result.status is sc.SemgrepStatus.FAILED
    assert result.fault is Fault.ENVIRONMENT and not result.fault.publishable
    assert "scanned 0 files" in result.reason


def test_scanning_zero_files_with_no_covered_source_is_fine(tree, monkeypatch) -> None:
    """The negative control for the test above: an empty scan can be honest."""
    _fake_run(monkeypatch, _payload([], scanned=()))
    result = sc.run_semgrep(tree, rules=RULES, inventory=_inventory(Language.RUST))
    assert result.status is sc.SemgrepStatus.OK
    assert result.score == 100


def test_a_server_with_no_covered_language_is_unavailable_not_100() -> None:
    result = sc.assess_code_safety(Path("/nonexistent"), _inventory(Language.RUBY))
    assert result.status is sc.SemgrepStatus.UNAVAILABLE
    assert result.score is None
    assert "ruleset covers" in result.reason


def test_an_unmapped_rule_id_raises_rather_than_guessing(tree, monkeypatch) -> None:
    _fake_run(monkeypatch, _payload([_result("mcp-python-rule-that-does-not-exist")]))
    with pytest.raises(sc.RulesetError, match="no defined deduction"):
        sc.run_semgrep(tree, rules=RULES)


# --- scoring and evidence -------------------------------------------------


def test_findings_are_scored_through_the_code_safety_table(tree, monkeypatch) -> None:
    """Two critical findings, clamped to medium: 20 + 15 deducted."""
    _fake_run(monkeypatch, _payload([
        _result("mcp-python-pickle-loads", line=5),
        _result("mcp-python-tool-arg-to-shell", line=5),
    ]))
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.OK
    assert [f.severity for f in result.findings] == [Severity.CRITICAL] * 2
    assert [f.confidence for f in result.findings] == [Confidence.MEDIUM] * 2
    assert result.score == 65


def test_a_finding_in_test_code_is_listed_but_not_deducted(tree, monkeypatch) -> None:
    """`03` §3 grades the code a user runs; the inventory separates tests for
    exactly that reason, and until 2026-10-07 the score never read it (70 of
    1,099 published findings deducted from test paths). Operator ruling."""
    (tree / "tests").mkdir()
    (tree / "tests" / "test_server.py").write_text("import pickle\n")
    _fake_run(monkeypatch, _payload([
        _result("mcp-python-pickle-loads", line=5),
        _result("mcp-python-tool-arg-to-shell", path="tests/test_server.py", line=1),
    ], scanned=("server.py", "tests/test_server.py")))
    result = sc.run_semgrep(tree, rules=RULES, inventory=enumerate_tree(tree))
    assert [f.in_test for f in result.findings] == [False, True]
    assert result.score == 80  # one critical/medium: -20, the test finding nothing


def test_a_listed_rule_is_published_and_deducts_nothing(tree, monkeypatch) -> None:
    """A rule the mapping marks `listed: true` has unmeasured precision: its
    finding is evidence, never a deduction (the 2026-10-28 ruling — unratified
    evidence may narrow what we claim, never raise it)."""
    _fake_run(monkeypatch, _payload([
        _result("mcp-python-pickle-loads", line=5),
        _result("mcp-python-tool-description-injection", line=5),
        _result("mcp-python-ssrf-metadata-endpoint", line=5),
    ]))
    result = sc.run_semgrep(tree, rules=RULES)
    by_rule = {f.rule_id: f for f in result.findings}
    assert by_rule["mcp-python-tool-description-injection"].listed
    assert by_rule["mcp-python-ssrf-metadata-endpoint"].listed
    assert not by_rule["mcp-python-tool-description-injection"].deducts
    assert by_rule["mcp-python-pickle-loads"].deducts
    assert result.score == 80  # the pickle finding alone: -20


def test_a_listed_flag_that_is_not_a_boolean_is_refused(tmp_path) -> None:
    import shutil

    rules = tmp_path / "rules"
    shutil.copytree(RULES, rules)
    mapping = rules / "_meta" / "severity-mapping.yaml"
    mapping.write_text(mapping.read_text().replace(", listed: true}", ', listed: "yes"}', 1))
    with pytest.raises(sc.RulesetError, match="listed"):
        sc.load_severity_mapping(rules)


def test_a_test_file_semgrep_cannot_parse_is_not_a_coverage_gap(tree, monkeypatch) -> None:
    """Test code is not graded, so an unparseable fixture must not lower the
    served code's coverage (Codex leg, 2026-10-07)."""
    (tree / "tests").mkdir()
    (tree / "tests" / "test_x.py").write_text("def (:\n")
    payload = json.loads(_payload([], scanned=("server.py", "tests/test_x.py")))
    payload["errors"] = [{"type": "Syntax error", "path": "tests/test_x.py"}]
    _fake_run(monkeypatch, json.dumps(payload))
    result = sc.run_semgrep(tree, rules=RULES, inventory=enumerate_tree(tree))
    assert result.status is sc.SemgrepStatus.OK
    assert result.assessed_weight == "1"


def test_confidence_is_clamped_and_says_so(tree, monkeypatch) -> None:
    """A clamp that did not render would be indistinguishable from a low rule."""
    _fake_run(monkeypatch, _payload([_result("mcp-python-pickle-loads", line=5)]))
    monkeypatch.setattr(sc, "confidence_ceiling", lambda *_a, **_k: "low")
    result = sc.run_semgrep(tree, rules=RULES)
    finding = result.findings[0]
    assert finding.confidence is Confidence.LOW
    assert finding.declared_confidence is Confidence.MEDIUM
    assert finding.clamped


def test_an_unclamped_finding_records_no_declared_confidence(tree, monkeypatch) -> None:
    _fake_run(monkeypatch, _payload([_result("mcp-python-ssrf-nonliteral-url", line=5)]))
    finding = sc.run_semgrep(tree, rules=RULES).findings[0]
    assert finding.confidence is Confidence.LOW
    assert finding.declared_confidence is None
    assert not finding.clamped


def test_the_excerpt_is_read_from_our_copy_not_from_semgrep(tree, monkeypatch) -> None:
    _fake_run(monkeypatch, _payload([_result("mcp-python-pickle-loads", line=5)]))
    finding = sc.run_semgrep(tree, rules=RULES).findings[0]
    assert "subprocess.run(cmd, shell=True)" in finding.excerpt
    assert "requires login" not in finding.excerpt
    # Context either side, bounded — not the whole file.
    assert "def run(cmd):" in finding.excerpt
    assert "print('tail')" not in finding.excerpt


def test_an_absolute_path_from_semgrep_is_made_relative(tree, monkeypatch) -> None:
    """Paths are published; an absolute one leaks the scratch layout."""
    _fake_run(monkeypatch, _payload([
        _result("mcp-python-pickle-loads", path=str(tree / "server.py"), line=5)
    ]))
    finding = sc.run_semgrep(tree, rules=RULES).findings[0]
    assert finding.path == "server.py"


def test_repo_supplied_scanner_config_is_deleted_before_the_scan(tree, monkeypatch) -> None:
    (tree / ".semgrepignore").write_text("server.py\n")
    (tree / "nested").mkdir()
    (tree / "nested" / ".semgrepignore").write_text("*\n")
    _fake_run(monkeypatch, _payload([]))
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.neutralised == (".semgrepignore", "nested/.semgrepignore")
    assert not (tree / ".semgrepignore").exists()
    assert not (tree / "nested" / ".semgrepignore").exists()


# --- the ruleset loader ---------------------------------------------------


def test_rules_root_raises_when_there_is_no_ruleset(tmp_path: Path) -> None:
    with pytest.raises(sc.RulesetError, match="cannot run without its ruleset"):
        sc.rules_root(tmp_path / "deep" / "nested" / "file.py")


def test_a_malformed_mapping_entry_is_caught_at_load(tmp_path: Path) -> None:
    root = tmp_path / "rules"
    (root / "python").mkdir(parents=True)
    (root / "python" / "r.yaml").write_text(
        "rules:\n  - id: x\n    languages: [python]\n    severity: ERROR\n"
        "    message: m\n    pattern: eval($X)\n"
    )
    (root / "_meta").mkdir()
    meta = root / "_meta" / "severity-mapping.yaml"
    meta.write_text("rules:\n  x: {severity: catastrophic, confidence: medium}\n")
    with pytest.raises(sc.RulesetError, match="unknown severity"):
        sc.load_severity_mapping(root)

    meta.write_text("rules:\n  x: {severity: critical, confidence: certain}\n")
    with pytest.raises(sc.RulesetError, match="unknown confidence"):
        sc.load_severity_mapping(root)


def test_a_rule_id_containing_a_dot_is_rejected(tmp_path: Path) -> None:
    """semgrep namespaces check_id by dots; we recover the bare id by splitting."""
    root = tmp_path / "rules"
    (root / "python").mkdir(parents=True)
    (root / "python" / "r.yaml").write_text(
        "rules:\n  - id: has.a.dot\n    languages: [python]\n    severity: ERROR\n"
        "    message: m\n    pattern: eval($X)\n"
    )
    with pytest.raises(sc.RulesetError, match="must not contain"):
        sc.declared_rule_ids(root)


# --- what must not be scored ---------------------------------------------


def test_minified_bundles_are_not_scored(tmp_path: Path) -> None:
    """The live failure that forced this, reproduced.

    `ac.tandem/docs-mcp` scored **0** on Code Safety during the first real run
    because its built documentation site ships a minified highlight.js, and
    `guide/book/highlight-abc7f01d.js` matched the shell-exec rule four times on
    its single line 6. The server's own source was never the problem.
    """
    docs = tmp_path / "guide" / "book"
    docs.mkdir(parents=True)
    bundle = docs / "highlight-abc7f01d.js"
    bundle.write_text("!function(e){" + "var x=1;" * 200 + "require('child_process').exec(e)}\n")
    (docs / "app.min.js").write_text("const a=1;\n")
    (tmp_path / "server.js").write_text("const cp = require('child_process');\n")

    pruned, sample, minified = sc._prune_unscannable(tmp_path)
    assert pruned == 2
    assert not bundle.exists()
    assert not (docs / "app.min.js").exists()
    assert (tmp_path / "server.js").exists(), "authored source must survive"
    assert any("highlight-abc7f01d.js" in s for s in sample)
    # Keyed like `FileRecord.path`, which the zero-files control compares it to.
    assert minified == {"guide/book/highlight-abc7f01d.js", "guide/book/app.min.js"}


def test_vendored_trees_are_not_scored(tmp_path: Path) -> None:
    """`excluded.py` calls itself a CONTRACT with two consumers.

    semgrep was a silent third consumer honouring none of it, so a repository
    that vendors its dependencies was scored on its dependencies' code.
    """
    (tmp_path / "node_modules" / "left-pad").mkdir(parents=True)
    (tmp_path / "node_modules" / "left-pad" / "index.js").write_text("eval(x)\n")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "dep.py").write_text("eval(x)\n")
    (tmp_path / "server.py").write_text("print('hi')\n")

    pruned, _, _ = sc._prune_unscannable(tmp_path)
    assert pruned == 2
    assert not (tmp_path / "node_modules").exists()
    assert not (tmp_path / "vendor").exists()
    assert (tmp_path / "server.py").exists()


@pytest.mark.parametrize(("name", "body", "minified"), [
    ("highlight-abc7f01d.js", "x\n", True),      # bundler content hash
    ("app.min.js", "x\n", True),
    ("vendor.bundle.js", "x\n", True),
    ("server.js", "x" * 900 + "\n", True),       # no human wrote this line
    ("server.js", "const x = 1;\n", False),
    ("README.md", "x" * 900 + "\n", False),      # prose wraps long; not code
    # ⚠ WAS `True`, with the comment "hashed artifact, any suffix". That
    # any-suffix behaviour is exactly the defect: it let a hex tail prune
    # `tools-deadbeef.py`. Minification is a property of web assets.
    ("data-abc7f01d.json", "{}\n", False),
])
def test_minification_detection(tmp_path: Path, name, body, minified) -> None:
    path = tmp_path / name
    path.write_text(body)
    assert sc._is_minified(path) is minified


def test_one_long_line_does_not_make_authored_source_a_bundle(tmp_path: Path) -> None:
    """The shape that kept two published pages stale (2026-09-29).

    A hand-written 188-line `index.ts` whose tool description is one
    1,183-character string was pruned as minified — the server's only source
    file — so semgrep read nothing and the zero was attributed to us.
    """
    lines = [f"export const t{i} = {i};" for i in range(187)]
    lines.insert(107, '  description: "' + "Push enriched rows. " * 60 + '",')
    path = tmp_path / "index.ts"
    path.write_text("\n".join(lines) + "\n")
    assert max(len(line) for line in lines) > sc.MINIFIED_LINE_CHARS
    assert sc._is_minified(path) is False


def test_a_bundle_behind_a_licence_header_is_still_minified(tmp_path: Path) -> None:
    """The negative control: few long LINES, but nearly all the BYTES."""
    header = ["/*!", " * somelib v1.2.3", " * (c) Someone", " * MIT License", " */"]
    path = tmp_path / "vendor.js"
    path.write_text("\n".join(header + ["!function(e){" + "var x=1;" * 600 + "}"]) + "\n")
    assert sc._is_minified(path) is True


def test_scanning_nothing_is_a_failure_even_when_paths_were_pruned(
    tmp_path, monkeypatch
) -> None:
    """⚠ REPLACES a test that asserted the control's own weakening as intended.

    The old version subtracted the prune count from the inventory's source
    count, and built an inventory claiming a Python file while the only file
    lived in `node_modules/` — a state `enumerate_tree` cannot produce, since it
    skips EXCLUDED_DIRS outright. So it locked in a comparison between two
    disjoint sets, and because every git clone prunes `.git`, the control
    silently stopped firing for any small server. Seven of forty published
    servers were in that state.

    The genuinely-all-vendored case needs no subtraction: `assess_code_safety`
    returns UNAVAILABLE before semgrep runs at all.
    """
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "a.py").write_text("eval(x)\n")
    (tmp_path / "server.py").write_text("print('hi')\n")
    _fake_run(monkeypatch, _payload([], scanned=()))
    result = sc.run_semgrep(tmp_path, rules=RULES, inventory=_inventory(Language.PYTHON))
    assert result.status is sc.SemgrepStatus.FAILED, (
        "semgrep opened nothing while the inventory held covered source"
    )
    assert result.score is None
    assert result.pruned == 1


def test_a_server_with_only_vendored_code_never_reaches_semgrep() -> None:
    """The other half: the all-vendored case is caught upstream, not by the control."""
    result = sc.assess_code_safety(Path("/nonexistent"), _inventory())
    assert result.status is sc.SemgrepStatus.UNAVAILABLE
    assert result.score is None


# --- what a scanned repository can do to the prune step -------------------


def test_a_symlinked_vendor_tree_cannot_evade_the_prune(tmp_path: Path) -> None:
    """A scanned repo could switch the exclusion off by linking instead of nesting.

    `shutil.rmtree` REFUSES to act on a symlink, and with `ignore_errors=True`
    it refuses silently — so a repository shipping `node_modules` as a symlink
    was counted as excluded while staying fully present and fully scannable.
    """
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "vendored.js").write_text("eval(danger)\n")
    root = tmp_path / "scan"
    root.mkdir()
    (root / "node_modules").symlink_to(outside)
    (root / "server.py").write_text("print('hi')\n")

    pruned, sample, _ = _prune_unscannable(root)

    assert not (root / "node_modules").is_symlink(), "the link survived the prune"
    assert pruned == 1 and sample == ("node_modules/",)
    # We remove the LINK, never its target: deleting outside the scratch copy
    # on a stranger's instruction is the worse of the two bugs.
    assert (outside / "vendored.js").exists(), "the prune escaped the scan root"
    assert (root / "server.py").exists()


def test_the_prune_count_never_includes_something_it_failed_to_remove(
    tmp_path: Path, monkeypatch
) -> None:
    """The count is published verbatim on the server's page."""
    root = tmp_path / "scan"
    (root / "node_modules").mkdir(parents=True)
    (root / "node_modules" / "dep.js").write_text("eval(x)\n")

    monkeypatch.setattr(sc.shutil, "rmtree", lambda *a, **kw: None)  # a silent refusal
    pruned, sample, _ = _prune_unscannable(root)

    assert pruned == 0, "counted a removal that did not happen"
    assert sample == ()
    assert (root / "node_modules").is_dir()


def test_a_symlinked_file_is_never_read_while_hunting_for_minified_files(
    tmp_path: Path,
) -> None:
    """`_is_minified` OPENS what it is handed, and `is_file()` follows symlinks.

    The motivating hazard is a FIFO reached through a symlink — `open()` blocks
    the worker forever. A FIFO asserts by hanging, so the control here is the
    same property made deterministic: a link to a genuinely minified file
    outside the root, named so no NAME heuristic can answer without reading.

    ⚠ The first version named it `link.min.js`, which `_is_minified` answers
    from the name without opening anything, so it passed with and without the
    fix — green for the wrong reason, which `/qa` §3b exists to catch.
    """
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "real.js").write_text("!function(e){" + "var x=1;" * 200 + "}\n")
    root = tmp_path / "scan"
    root.mkdir()
    (root / "payload.js").symlink_to(outside / "real.js")
    (root / "server.py").write_text("print('hi')\n")

    pruned, sample, _ = _prune_unscannable(root)

    assert pruned == 0, "followed a symlink to decide whether to prune"
    assert sample == ()
    assert (root / "payload.js").is_symlink(), "acted on a symlink"
    assert (outside / "real.js").exists()


# --- evasions a scanned repository can attempt ----------------------------


@pytest.mark.skipif(
    __import__("shutil").which("semgrep") is None,
    reason="semgrep lives in the `workers` extra",
)
def test_an_inline_nosemgrep_comment_cannot_suppress_a_finding(tmp_path: Path) -> None:
    """The third door in the same room as `.semgrepignore`, and it was open.

    semgrep honours inline `nosem` / `# nosemgrep` comments BY DEFAULT, so a
    hostile server suppressed its own shell-injection finding with a comment,
    kept a non-empty `paths.scanned` so the positive control passed, and
    published Code Safety 100. A deleted config FILE cannot reach a comment
    inside a source line.

    Carries its own negative control: the identical code without the comment
    must be flagged, or this proves only that the rule is broken.
    """
    (tmp_path / "suppressed.py").write_text(
        "import subprocess\n"
        "def run(user_arg):\n"
        '    subprocess.run(f"cat {user_arg}", shell=True)  # nosemgrep\n'
    )
    (tmp_path / "honest.py").write_text(
        "import subprocess\n"
        "def run(user_arg):\n"
        '    subprocess.run(f"cat {user_arg}", shell=True)\n'
    )
    result = sc.run_semgrep(tmp_path, rules=RULES)
    assert result.status is sc.SemgrepStatus.OK, result.reason
    flagged = {f.path for f in result.findings}
    assert "honest.py" in flagged, "the rule itself does not fire — control failed"
    assert "suppressed.py" in flagged, "a comment suppressed a finding"


@pytest.mark.skipif(
    __import__("shutil").which("semgrep") is None,
    reason="semgrep lives in the `workers` extra",
)
def test_a_scanned_gitignore_cannot_hide_a_file_from_semgrep(tmp_path: Path) -> None:
    """osv-scanner honoured the scanned tree's `.gitignore` (fixed v0.45.1), so
    semgrep is held to the same question. `_prune_unscannable` removes `.git`
    before semgrep runs, so a plain tree is the only shape it ever sees, and
    there semgrep 1.181.0 reads past a root `.gitignore` and a nested `*` WITH
    OR WITHOUT `--no-git-ignore` (mutation-checked 2026-11-09). So this pins
    semgrep's behaviour, not our flag: osv-scanner honoured `.gitignore` with
    no `.git` at all, and a semgrep release that starts doing so turns this red.
    """
    shell = ("import subprocess\n"
             "def run(user_arg):\n"
             '    subprocess.run(f"cat {user_arg}", shell=True)\n')
    for d in ("kept", "listed", "starred"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "app.py").write_text(shell)
    (tmp_path / ".gitignore").write_text("listed/\n")
    (tmp_path / "starred" / ".gitignore").write_text("*\n")
    result = sc.run_semgrep(tmp_path, rules=RULES)
    assert result.status is sc.SemgrepStatus.OK, result.reason
    flagged = {f.path for f in result.findings}
    assert "kept/app.py" in flagged, "the rule itself does not fire — control failed"
    assert {"listed/app.py", "starred/app.py"} <= flagged, flagged


@pytest.mark.parametrize("name", [
    "tools-deadbeef.py",      # a hex tail is a bundler hash only on a web asset
    "handler-abcdef12.go",
    "settings.minimal.py",    # `.min` as a SUBSTRING caught an ordinary word
    "config.minimal.json",
    "history.mine.ts",
])
def test_source_is_not_pruned_by_a_name_rule_meant_for_web_assets(
    tmp_path: Path, name
) -> None:
    """A stranger could choose which of their own files we read.

    Both name heuristics ran BEFORE the extension gate, so they applied to
    every file in the tree: a server naming its shell-injection module
    `tools-deadbeef.py` had it deleted before semgrep ran, and an honest repo's
    `settings.minimal.py` was dropped and reported as a generated bundle.
    """
    path = tmp_path / name
    path.write_text("x = 1\n")
    assert sc._is_minified(path) is False


@pytest.mark.parametrize("name", ["app.min.js", "vendor.bundle.js", "book-a0b12cfe.js"])
def test_real_web_bundles_are_still_pruned(tmp_path: Path, name) -> None:
    """The negative control for the test above — the narrowing must not gut it."""
    path = tmp_path / name
    path.write_text("x=1\n")
    assert sc._is_minified(path) is True


def test_unparsed_files_reduce_coverage_rather_than_voiding_the_axis(
    tree, monkeypatch
) -> None:
    """⚠ REPLACES a check that failed the whole scan on ANY error.

    That over-fired: 47 of 48 files parsing meant no Code Safety score at all,
    and three of thirty-two published servers lost a weight-30 axis to a single
    unparseable file. semgrep's errors carry a per-error `path`, so
    parsed-vs-unparsed is countable — and this repo already renders exactly
    this shape on the dependency axis.
    """
    # ⚠ THE FIXTURE PREVIOUSLY PUT `bad.ts` OUTSIDE `paths.scanned` and asserted
    # 0.75, which codified an assumption rather than testing one. Measured
    # against real semgrep: a file that fails to parse is listed in
    # `paths.scanned` AND named in `errors[]`. So the denominator is `scanned`
    # and the bad file belongs in it — 2 of 3, not 3 of 4.
    payload = json.dumps({
        "results": [],
        "errors": [{"type": ["PartialParsing", [{"path": "bad.ts"}]]}],
        "paths": {"scanned": ["a.py", "b.py", "bad.ts"]},
    })
    _fake_run(monkeypatch, payload)
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.OK
    assert result.files_unparsed == 1
    assert result.assessed_weight == "0.66", "2 of 3 files parsed, not 3 of 4"
    assert result.score == 100


def test_errors_with_nothing_parsed_are_still_a_failure(tree, monkeypatch) -> None:
    """The negative control: a void is right when NOTHING was read."""
    payload = json.dumps({
        "results": [],
        "errors": [{"type": "Timeout"}],
        "paths": {"scanned": []},
    })
    _fake_run(monkeypatch, payload)
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.FAILED
    assert result.score is None
    assert "parsed nothing" in result.reason


def test_a_finding_outside_the_scan_root_is_dropped_not_published(
    tree, monkeypatch
) -> None:
    """The `else path` fallback passed an ABSOLUTE path through.

    `root / "/etc/passwd"` is `/etc/passwd`, so the excerpt reader would have
    published five lines of it while the evidence path carried a local
    filesystem path onto the page.
    """
    _fake_run(monkeypatch, _payload([
        _result("mcp-python-pickle-loads", path="/etc/passwd", line=1)
    ]))
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.OK
    assert result.findings == (), "published a finding from outside the scan root"


def test_the_ruleset_is_packaged_for_an_installed_worker() -> None:
    """`rules/` lives at the repo root and the wheel packages only `src/`.

    Without an explicit force-include the ruleset shipped nowhere, so every
    installed wheel and the worker image — whose Dockerfile copies `src` alone —
    raised RulesetError before semgrep ran. It worked from a checkout, which was
    the only place it had ever been run. Verified for real by building a wheel
    and resolving `rules_root()` inside a venv with no checkout above it; this
    test guards the config line that makes that possible.
    """
    import tomllib

    root = Path(__file__).resolve().parents[1]
    config = tomllib.loads((root / "pyproject.toml").read_text())
    include = config["tool"]["hatch"]["build"]["targets"]["wheel"].get("force-include", {})
    assert include.get("rules") == "mcpwatchman/rules", (
        "the ruleset is not packaged into the wheel"
    )


def test_a_structured_semgrep_error_does_not_leak_paths_into_the_reason(
    tree, monkeypatch
) -> None:
    """`errors[].type` is not always a string.

    For `PartialParsing` semgrep emits `["PartialParsing", [{"path": "/tmp/…"}]]`,
    so stringifying it published a Python repr of absolute scratch paths into a
    field rendered verbatim on the page. Caught by this repo's own leak gate on
    the regeneration immediately after the fix that introduced it.
    """
    payload = json.dumps({
        "results": [],
        "errors": [{"type": ["PartialParsing", [
            {"path": "/tmp/mcpw-scan-abc123/src/x.tsx",  # noqa: S108 - fixture data
             "start": {"line": 280}}
        ]]}],
        # `scanned: []` on purpose: the reason string is only BUILT on the
        # nothing-parsed branch. With files parsed the run is partial coverage
        # and carries no kinds string, so this fixture would exercise nothing.
        "paths": {"scanned": []},
    })
    _fake_run(monkeypatch, payload)
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.FAILED
    assert "PartialParsing" in result.reason, "the error kind was lost"
    assert "/tmp/" not in result.reason  # noqa: S108 - the literal is the needle
    assert "mcpw-scan" not in result.reason
    assert "{" not in result.reason, "a raw structure reached a published field"


def test_partial_coverage_never_rounds_up_to_fully_measured(tree, monkeypatch) -> None:
    """1276 of 1277 files parsed is not "all of them".

    Half-up quantization published `assessed_weight: "1.00"` for a scan that
    missed a file, and the site tests `Number(w) < 1` — so the server dropped
    out of the partly-measured tally and rendered as complete. Every other
    rounding decision here rounds the PUBLISHED value half-up; a coverage claim
    is the one that has to round down.
    """
    payload = json.dumps({
        "results": [],
        "errors": [{"type": ["PartialParsing", [{"path": "bad.ts"}]]}],
        "paths": {"scanned": [f"f{i}.py" for i in range(1276)]},
    })
    _fake_run(monkeypatch, payload)
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.files_unparsed == 1
    assert result.assessed_weight == "0.99", result.assessed_weight
    assert float(result.assessed_weight) < 1, "an incomplete scan read as complete"


@pytest.mark.parametrize(("scanned_n", "unparsed_n"), [(200, 199), (150, 149), (101, 100)])
def test_a_coverage_that_rounds_to_zero_is_a_failure(
    tree, monkeypatch, scanned_n, unparsed_n
) -> None:
    """⚠ The previous guard tested the RAW ratio against a half-up threshold.

    Coverage quantizes ROUND_DOWN, so anything under 0.01 floors to "0.00" —
    and 1 file parsed of 200, 150 or 101 all sailed past a `< 0.005` test and
    published a score on zero declared coverage. That is the defect the guard
    was added to prevent, off by the rounding mode. Judging the value actually
    published is also robust to the quantum ever changing.
    """
    bad = [{"path": f"bad{i}.ts"} for i in range(unparsed_n)]
    payload = json.dumps({
        "results": [],
        "errors": [{"type": ["PartialParsing", bad]}],
        "paths": {"scanned": [f"f{i}.py" for i in range(scanned_n)]},
    })
    _fake_run(monkeypatch, payload)
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.FAILED, (
        f"{scanned_n - unparsed_n} of {scanned_n} parsed was published as a score"
    )
    assert result.score is None
    assert "rounds to zero" in result.reason
    # ⚠ THEIRS, and the assertion is the point rather than the value. `FAILED`
    # derives to ENVIRONMENT, which `cohort.publication_errors` refuses — so
    # attributing this site by default made a DETERMINISTIC publisher-side
    # condition permanently unpublishable: a growth candidate re-drawn in the
    # same hash order and re-skipped every run, and a pinned server frozen
    # behind *"could not measure it for reasons on our side"*, which is false
    # about a named third party. The enum exists to prevent that sentence.
    assert result.fault is Fault.PUBLISHER, (
        f"attributed {result.fault.value}, which publication refuses"
    )
    assert result.fault.publishable


def test_a_coverage_that_survives_rounding_still_scores(tree, monkeypatch) -> None:
    """The negative control — the guard must not swallow a real partial scan."""
    payload = json.dumps({
        "results": [],
        "errors": [{"type": ["PartialParsing", [{"path": "bad.ts"}]]}],
        "paths": {"scanned": ["a.py", "b.py", "bad.ts"]},
    })
    _fake_run(monkeypatch, payload)
    result = sc.run_semgrep(tree, rules=RULES)
    assert result.status is sc.SemgrepStatus.OK
    assert result.assessed_weight == "0.66"


# --- build output: whose gap is "no covered source"? -----------------------


def test_build_output_only_is_our_gap_not_the_publishers() -> None:
    """A package that ships only `dist/` shipped code — we declined to read it.

    Attributed PUBLISHER, this published "no source files in a language the
    ruleset covers" about 90 of 492 servers — npm packages whose
    compiled `dist/index.js` is exactly what a user installs.
    """
    inv = Inventory(build_output={"javascript": 2})
    result = sc.assess_code_safety(Path("/nonexistent"), inv)
    assert result.status is sc.SemgrepStatus.UNAVAILABLE
    assert result.score is None
    assert result.fault is Fault.PROJECT
    assert result.build_output_only is True
    assert "build output" in result.reason


def test_no_covered_code_anywhere_stays_the_publishers() -> None:
    """The negative control: build output in an UNCOVERED language (or none at
    all) changes nothing — the tree genuinely held nothing we could read."""
    for inv in (Inventory(), Inventory(build_output={"ruby": 3})):
        result = sc.assess_code_safety(Path("/nonexistent"), inv)
        assert result.fault is Fault.PUBLISHER
        assert result.build_output_only is False
        assert "ruleset covers" in result.reason


def test_git_metadata_is_pruned_but_never_counted(tmp_path: Path) -> None:
    """The count is published as "N vendored or minified paths were excluded".

    `.git` is our own clone's metadata, so counting it told every
    repository-scanned page's reader we had excluded vendored code — 131 of
    201 pages mentioning a prune said exactly "1", and that one was `.git`.
    """
    (tmp_path / ".git" / "objects").mkdir(parents=True)
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (tmp_path / "node_modules" / "dep").mkdir(parents=True)
    (tmp_path / "server.js").write_text("const x = 1;\n")

    pruned, sample, _ = sc._prune_unscannable(tmp_path)

    assert not (tmp_path / ".git").exists(), "semgrep must still not read it"
    assert (pruned, sample) == (1, ("node_modules/",))


def test_an_exhausted_build_output_probe_never_blames_the_publisher() -> None:
    """A bounded search may not assert an absence (CLAUDE.md): with the probe
    out of budget and nothing found, the gap is ours, and says why."""
    inv = Inventory(build_output={}, build_output_truncated=True)
    result = sc.assess_code_safety(Path("/nonexistent"), inv)
    assert result.fault is Fault.PROJECT
    assert "stopped before it finished" in result.reason
    assert result.build_output_only is False


def test_a_truncated_walk_asserts_neither_absence_nor_build_output_only() -> None:
    """The main walk stopped at MAX_FILES: "no covered source" and "code only
    as build output" are both claims about what the unread part holds."""
    for built in ({}, {"javascript": 4}):
        inv = Inventory(truncated=True, build_output=built)
        result = sc.assess_code_safety(Path("/nonexistent"), inv)
        assert result.fault is Fault.PROJECT, built
        assert "walk of the source tree stopped before it finished" in result.reason
        assert result.build_output_only is False


def test_semgrep_is_launched_on_the_posix_io_backend(tree, monkeypatch) -> None:
    """semgrep-core's default io_uring backend charges the user's shared
    locked-memory budget, which a box full of idle MCP servers exhausts — and
    then every server's Code Safety fails as our gap (measured 2026-09-30).
    The real reproduction, under a zero limit, is in `test_ruleset.py`; this
    pins the launch itself in every CI job, semgrep installed or not."""
    seen: dict = {}

    def fake(cmd, **kw):
        seen.update(kw.get("extra_env") or {})
        return types.SimpleNamespace(
            returncode=0, stdout='{"results": [], "errors": [], "paths": {"scanned": []}}',
            stderr="", timed_out=False,
        )

    monkeypatch.setattr(sc.shutil, "which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr(sc, "run_bounded", fake)
    monkeypatch.setenv("EIO_BACKEND", "io-uring")  # an inherited setting must not win
    sc.run_semgrep(tree, rules=RULES)
    assert seen.get("EIO_BACKEND") == "posix"
    assert seen.get("PATH") == os.environ["PATH"], "the rest of the environment is kept"


def _rec(path: str, language: str, role: str) -> FileRecord:
    return FileRecord(path=path, language=Language(language), role=Role(role),
                      size_bytes=10, sha256="0" * 64)


@pytest.mark.parametrize(("files", "fault", "says"), [
    # A Rust server is unscored because WE have no Rust rules — ours, named.
    ([("src/main.rs", "rust", "source"), ("README.md", "markdown", "docs")],
     Fault.PROJECT, "its source is in rust"),
    ([("Server.fs", "unknown", "other"), ("README.md", "markdown", "docs")],
     Fault.PROJECT, "a language this scanner does not read (.fs)"),
    ([("install.sh", "shell", "source"), ("README.md", "markdown", "docs")],
     Fault.PROJECT, "its only code is shell scripts"),
    # A README-and-manifest repository: nothing to scan, and saying "no source in
    # a COVERED language" implied code in another one.
    ([("README.md", "markdown", "docs"), ("server.json", "json", "mcp_manifest"),
      ("logo.png", "unknown", "other")],
     Fault.PUBLISHER, "the source this server declares holds no code"),
])
def test_no_covered_source_says_what_the_tree_holds_and_whose_gap_it_is(
    files: list[tuple[str, str, str]], fault: Fault, says: str,
) -> None:
    inv = Inventory(files=tuple(_rec(*f) for f in files))
    result = sc.assess_code_safety(Path("/nonexistent"), inv)
    assert result.status is sc.SemgrepStatus.UNAVAILABLE and result.score is None
    assert result.fault is fault
    assert says in result.reason
    assert "ruleset covers python, javascript, typescript and go" in result.reason


@pytest.mark.parametrize(("source", "manifest", "client"), [
    ("const el = document.getElementById('u'); fetch(el.value)", None, True),
    ("self.skipWaiting(); fetch(u)", None, True),
    ("fetch(u)", None, False),
    # A server that drives a browser names both, and is a server.
    ("const p = require('puppeteer'); p.evaluate(() => document.body); fetch(u)", None, False),
    ("import x from 'node:http'; fetch(u)", {"expo": "1"}, False),
    ("const h = require('http'); fetch(u)", {"react-dom": "1"}, False),
    ("import {S} from '@modelcontextprotocol/sdk/server/mcp.js'; fetch(u)", {"expo": "1"}, False),
    # An MCP Apps panel is a page.
    ("import {u} from '@modelcontextprotocol/ext-apps/react'; document.body; fetch(u)", None, True),
    ("fetch(process.env.EXPO_PUBLIC_API + p)", {"expo": "1"}, True),
    ("fetch(u)", {"react-dom": "1", "vite": "1"}, True),
    ("fetch(u)", {"react-dom": "1", "next": "1"}, False),
    # `usekaneo/kaneo`'s web app declares hono for its typed client.
    ("fetch(u)", {"react-dom": "1", "hono": "1"}, True),
    ("import {hc} from 'hono/client'; fetch(u)", {"react-dom": "1", "hono": "1"}, True),
    ("import {createFactory} from 'hono/factory'; fetch(u)", {"expo": "1", "hono": "1"}, False),
    ("fetch(u)", {"react-dom": "1", "wrangler": "1"}, True),
    ("import {Hono} from 'hono'; document.body; fetch(u)", None, False),
    ("import {Hono} from 'hono'; fetch(u)", {"react-dom": "1", "hono": "1"}, False),
    ("fetch(u)", {"zod": "1"}, False),
])
def test_a_clients_own_request_is_told_from_the_servers(
    tmp_path: Path, source: str, manifest: dict | None, client: bool
) -> None:
    app = tmp_path / "apps" / "x"
    app.mkdir(parents=True)
    (app / "a.ts").write_text(source)
    if manifest is not None:
        (app / "package.json").write_text(json.dumps({"dependencies": manifest}))
    assert _client_code(tmp_path).holds("apps/x/a.ts") is client


def _client_code(root: Path) -> sc._ClientCode:
    return sc._ClientCode(root, enumerate_tree(root))


@pytest.mark.parametrize("doc", ["[]", "{", '{"dependencies": ["expo"]}', "null"])
def test_a_malformed_client_manifest_reads_as_the_servers(tmp_path: Path, doc: str) -> None:
    (tmp_path / "package.json").write_text(doc)
    (tmp_path / "a.ts").write_text("fetch(u)")
    assert _client_code(tmp_path).holds("a.ts") is False


@pytest.mark.parametrize(("name", "text", "client"), [
    ("api.ts", "import { Hono } from 'hono'", False),
    ("api.ts", "import { hc } from 'hono/client'", True),
    ("api.ts", "import x from 'x'\nimport type {\n  InferRequestType,\n} from 'hono'", True),
    ("api.ts", "import type { A } from 'a'\nimport {\n  Hono,\n} from 'hono'", False),
    ("wrangler.toml", 'name = "x"\nmain = "src/worker.ts"\n', False),
    ("wrangler.json", '{"name": "x", "main": "w.ts"}', False),
    ("wrangler.jsonc", '{\n  "main": "src/worker.ts"\n}', False),
    ("wrangler.toml", 'pages_build_output_dir = "dist"\n[vars]\nmain = "blue"\n', True),
    ("wrangler.toml", '[env.prod]\nmain = "w.ts"\n', False),
    ("wrangler.jsonc", '{ // pages\n "name": "http://x", /* a */ "vars": {"a": 1,},}', True),
    ("wrangler.toml", "main = ", False),
    ("api/hello.ts", "export { default } from '../server/hello'", False),
    ("api/hello.ts", "export { run as default }", False),
    ("api.tsx", "import { useState } from 'hono/jsx'", True),
    ("wrangler.jsonc", '{ // worker\n "main": "w.ts", }', False),
    ("api/requests.ts", "export const load = () => fetch(u)", True),
    ("api/theme.css", "a {}", True),
    ("api/hello.ts", "export default function handler(req, res) {}", False),
    ("api/hello.ts", "export async function GET() {}", False),
    ("netlify/functions/a.js", "exports.handler = async () => {}", False),
    ("api.tsx", "import { jsxRenderer } from 'hono/jsx-renderer'", False),
    ("api.cjs", "const { hc } = require('hono/client')", True),
    ("wrangler.toml", 'env = 1\n', True),
    ("functions/hello.ts", "export const onRequest = () => fetch(u)", False),
    ("src/functions/hello.ts", "export const x = 1", True),
    ("api.ts", "import { type A, type B } from 'hono'", True),
    ("api.ts", "import type{ A } from 'hono'", True),
    ("api.ts", "import { type A, Hono } from 'hono'", False),
    ("api.ts", "import { render } from 'hono/jsx/dom'", True),
    ("api.cjs", "const { Hono } = require('hono')", False),
    # Neither a test nor another package speaks for this one.
    ("api.test.ts", "import { Hono } from 'hono'", True),
])
def test_a_project_that_serves_is_not_a_client(
    tmp_path: Path, name: str, text: str, client: bool
) -> None:
    """A request helper names no server itself; its project does."""
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react-dom": "1", "hono": "1", "wrangler": "1"}}')
    (tmp_path / "help.ts").write_text("fetch(u)")
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    assert _client_code(tmp_path).holds("help.ts") is client


@pytest.mark.parametrize("text", [
    "import" + " " * 400_000 + "x", "import a" + " " * 400_000 + "from 'x'",
    "import {" + "a, " * 150_000, "import a from" * 30_000, "require(" * 50_000,
    "export " * 60_000, "export" + " " * 400_000,
    "export {" * 60_000, "export {" + " " * 400_000,
])
def test_the_project_checks_stay_linear_on_hostile_source(text: str) -> None:
    """They run in our process, where semgrep's timeout does not reach."""
    started = time.process_time()
    sc._imports_hono_server(text)
    sc._HANDLER.search(text)
    sc._SERVER_IMPORT.search(text)
    assert time.process_time() - started < 2


def test_another_packages_server_does_not_speak_for_this_one(tmp_path: Path) -> None:
    for name, deps in ((".", {"expo": "1", "hono": "1"}), ("srv", {"hono": "1"})):
        (tmp_path / name).mkdir(exist_ok=True)
        (tmp_path / name / "package.json").write_text(json.dumps({"dependencies": deps}))
    (tmp_path / "srv/i.ts").write_text("import { Hono } from 'hono'")
    (tmp_path / "a.ts").write_text("fetch(u)")
    assert _client_code(tmp_path).holds("a.ts") is True


def test_client_code_is_told_without_an_inventory(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"expo": "1"}}')
    (tmp_path / "a.ts").write_text("fetch(u)")
    assert sc._ClientCode(tmp_path, None).holds("a.ts") is True


def test_a_hostile_tree_reads_each_client_manifest_once(tmp_path: Path, monkeypatch) -> None:
    """A manifest is parsed once, and is never looked for where none exists."""
    deep = tmp_path.joinpath("app", *("d" * 40))
    deep.mkdir(parents=True)
    (tmp_path / "app/package.json").write_text('{"dependencies": {"expo": "1"}}')
    names = [f"app/{'d/' * 40}{i}.ts" for i in range(5)]
    for name in names:
        (tmp_path / name).write_text("fetch(u)")
    code, read = _client_code(tmp_path), []
    real = sc.read_text
    monkeypatch.setattr(sc, "read_text", lambda r, p, **k: read.append(p) or real(r, p, **k))
    whole = sc.read_manifest
    monkeypatch.setattr(sc, "read_manifest", lambda r, p: read.append(p) or whole(r, p))
    assert all(code.holds(n) for n in [*names, *names])
    assert sorted(read) == sorted([*names, "app/package.json"])


def test_a_client_side_finding_is_listed_not_deducted() -> None:
    base = dict(rule_id="r", severity=sc.Severity.HIGH, confidence=sc.Confidence.MEDIUM,
                message="", path="a.ts", line=1, excerpt="")
    assert sc.CodeFinding(**base).deducts is True
    assert sc.CodeFinding(**base, client_side=True).deducts is False


def test_a_test_file_past_the_inventorys_bounds_is_still_test_code(
    tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """semgrep walks the tree itself, so it reaches files the inventory stopped
    short of; the inventory's own records cannot say what those are."""
    from mcpwatchman.workers.scanner import inventory

    monkeypatch.setattr(inventory, "MAX_DEPTH", 1)
    deep = "a/b/c/tests/test_server.py"
    (tree / deep).parent.mkdir(parents=True)
    (tree / deep).write_text("import pickle\n")
    inv = enumerate_tree(tree)
    assert inv.truncated and deep not in {f.path for f in inv.files}
    _fake_run(monkeypatch, _payload([
        _result("mcp-python-tool-arg-to-shell", path=deep, line=1),
    ], scanned=("server.py", deep)))
    result = sc.run_semgrep(tree, rules=RULES, inventory=inv)
    assert [f.in_test for f in result.findings] == [True]


def test_a_declared_entry_point_named_like_a_test_is_deducted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "package.json").write_text('{"main": "./speed-test.js"}')
    for name in ("speed-test.js", "other-test.js"):
        (tmp_path / name).write_text("run()\n")
    _fake_run(monkeypatch, _payload([
        _result("mcp-python-tool-arg-to-shell", path=n, line=1)
        for n in ("speed-test.js", "other-test.js")
    ], scanned=("speed-test.js", "other-test.js")))
    result = sc.run_semgrep(tmp_path, rules=RULES, inventory=enumerate_tree(tmp_path))
    assert {f.path: f.in_test for f in result.findings} == {
        "speed-test.js": False, "other-test.js": True,
    }


def test_a_module_typescript_file_in_a_web_app_is_client_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """And a manifest past the source-read bound still declares what it does."""
    (tmp_path / "package.json").write_text(
        json.dumps({"description": "x" * 600_000, "dependencies": {"react-dom": "19"}})
    )
    (tmp_path / "api.mts").write_text("export const get = (u: string) => fetch(u);\n")
    found = _result("mcp-python-ssrf-nonliteral-url", path="api.mts", line=1)
    found["extra"]["metadata"]["mcp_pattern"] = "value-to-fetch"
    _fake_run(monkeypatch, _payload([found], scanned=("api.mts",)))
    result = sc.run_semgrep(tmp_path, rules=RULES, inventory=enumerate_tree(tmp_path))
    assert [f.client_side for f in result.findings] == [True]


def test_a_finding_in_one_project_reads_no_other_projects_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for project, deps in (("api", {"express": "5"}), ("web", {"react-dom": "19", "hono": "4"})):
        (tmp_path / project).mkdir()
        (tmp_path / project / "package.json").write_text(json.dumps({"dependencies": deps}))
        (tmp_path / project / "a.js").write_text("run()\n")
    code = sc._ClientCode(tmp_path, enumerate_tree(tmp_path))
    read: list[str] = []
    real = sc.read_text
    monkeypatch.setattr(sc, "read_text", lambda r, p, **k: read.append(p) or real(r, p, **k))
    assert not code.holds("api/a.js")
    assert read == ["api/a.js"]


def test_a_padded_worker_config_does_not_hide_the_worker(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"react-dom": "19"}}')
    (tmp_path / "w.js").write_text("export default { fetch: (r) => fetch(r.url) }\n")
    assert _client_code(tmp_path).holds("w.js") is True
    for size in (600_000, 1_200_000):
        (tmp_path / "wrangler.toml").write_text('main = "w.js"\n#' + "x" * size)
        assert _client_code(tmp_path).holds("w.js") is False


@pytest.mark.parametrize("text", [
    'import { chromium } from "playwright";\nawait p.evaluate(() => document.body);\nfetch(u);\n',
    'export const f = (page, u) => { page.$eval("a", () => document.body); return fetch(u); };\n',
    'import { JSDOM } from "jsdom";\nwindow.document;\nfetch(u);\n',
    "// localStorage.x\nfetch(u);\n",
    "/* document.body */ fetch(u);\n",
])
def test_a_server_that_drives_or_mentions_a_browser_is_not_a_page(
    tmp_path: Path, text: str
) -> None:
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "a.ts").write_text(text)
    (tmp_path / "page.js").write_text("// a page\ndocument.body.append(1);\nfetch(u);\n")
    code = _client_code(tmp_path)
    assert code.holds("a.ts") is False
    assert code.holds("page.js") is True


def test_comment_stripping_is_linear_on_unclosed_comments() -> None:
    import time

    started = time.perf_counter()
    for text in ("/*" * 250_000, "/* " * 20_000,
                 "/* *" * 125_000, "/" * 500_000, "\"\\\\" * 170_000,
                 "`'\"" * 170_000, "\\" * 500_000, "page." * 100_000, "=/[" * 170_000,
                 "=/a[" * 125_000, "( " * 250_000, "=/\\" * 170_000, "return /" * 60_000,
                 "(" + " " * 500_000,
                 "`${" * 120_000, "`${a}" * 100_000, "' //" * 120_000, "*/ /*" * 100_000):
        sc._surely_code(text)
        sc._maybe_code(text)
        sc._maybe_code(text.replace(" ", "\n"))
        sc._NODE_GLOBAL.search(text)
    # Backtracking on one of these takes 14 s; all of them take 0.5.
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("text", [
    'fetch(u, {headers: {Accept: "*/*"}}); document.body.append(1);\n',
    'i.accept = "image/*"; document.body.append(i); fetch(u);\n',
    'fetch("https://api.x/" + q).then(r => document.body.append(r));\n',
    "chrome.scripting.executeScript({}); document.body.append(1); fetch(u);\n",
    "model.evaluate(x); document.body.append(1); fetch(u);\n",
    'document.body.append("playwright-mcp"); fetch(u);\n',
    '// import { chromium } from "playwright";\ndocument.body.append(1); fetch(u);\n',
    "const r = /[/*?]/; document.body.append(1); fetch(u);\n",
    'const u = "//cdn.example/"; document.body.append(1); fetch(u);\n',
    "fetch(u, {headers: {A: `Bearer ${localStorage.getItem('token')}`}});\n",
    "fetch(`/api?next=${window.location.pathname}`);\n",
    "s.split(/[/*]/); document.body.append(1); fetch(u); /* end */\n",
    "x => { return /\\/*/.test(x) }; document.body.append(1); fetch(u); /* end */\n",
])
def test_ordinary_page_code_is_still_read_as_a_page(tmp_path: Path, text: str) -> None:
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "a.js").write_text(text)
    assert _client_code(tmp_path).holds("a.js") is True


def test_a_web_project_still_owns_its_automation_and_aliased_sdk(tmp_path: Path) -> None:
    for folder, deps in (("w", {"react-dom": "1"}),
                         ("s", {"react-dom": "1", "sdk": "npm:@modelcontextprotocol/sdk@1"})):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "package.json").write_text(json.dumps({"dependencies": deps}))
        (tmp_path / folder / "a.ts").write_text("fetch(u);\n")
    (tmp_path / "w/drive.ts").write_text('import { chromium } from "playwright";\nfetch(u);\n')
    code = _client_code(tmp_path)
    assert code.holds("w/a.ts") is True
    assert code.holds("w/drive.ts") is False
    assert code.holds("s/a.ts") is False


def test_a_commented_out_server_import_does_not_make_a_project_a_server(tmp_path: Path) -> None:
    deps = {"dependencies": {"react-dom": "1", "hono": "4"}}
    (tmp_path / "package.json").write_text(json.dumps(deps))
    (tmp_path / "a.ts").write_text('// import { Hono } from "hono";\nfetch(u);\n')
    assert _client_code(tmp_path).holds("a.ts") is True
    (tmp_path / "b.ts").write_text('import { Hono } from "hono";\n')
    assert _client_code(tmp_path).holds("a.ts") is False


@pytest.mark.parametrize("text", [
    "const P = [\n  // path segment\n  /^[^/*]+$/,\n];\n{SERVER}\n/* end */\n{PAGE}\n",
    "if (x) /[/*]/.test(u);\n{SERVER}\n/* end */\n{PAGE}\n",
    "const a = <p>Match src/*.ts</p>;\n{SERVER}\n/* end */\n{PAGE}\n",
    "const a = `${b ? `src/*` : 1}`;\n{SERVER}\n/* end */\n{PAGE}\n",
    "if(a)/^https?:\\/\\//.test(u);{SERVER}\n{PAGE}\n",
    "const g = `\n/* ${b}`;\n{SERVER}\n/* end */\n{PAGE}\n",
    "{PAGE}\n// note\r{SERVER}\n",
    "/*\n// */ {SERVER}\n{PAGE}\n/* end */\n",
    "// note\u2028{SERVER}\n{PAGE}\n",
])
@pytest.mark.parametrize("server", [
    'const express = require("express");', 'import { chromium } from "playwright";',
])
def test_no_misread_comment_hides_a_server_import(
    tmp_path: Path, text: str, server: str
) -> None:
    page = "document.body.append(1); fetch(u);"
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "a.js").write_text(text.replace("{SERVER}", server).replace("{PAGE}", page))
    assert _client_code(tmp_path).holds("a.js") is False


@pytest.mark.parametrize("text", [
    "const a = <A b={c} />; // document.body\nfetch(u);\n", "{b}/2; // document.body\nfetch(u);\n",
    "const n = settings.return / 2; // document.body\nfetch(u);\n",
    "const a = <p>don't</p>; // document.body\nfetch(u);\n",
    "fetch(u);\n/* cut off here: document.body.append(1)",
    "const a = <p>Don't</p>, k = \"x\"//document.body\nfetch(u);\n",
    "const a = <p>Don't</p>, k = \"x \"// document.body\nfetch(u);\n",
    'const s = "//cdn.example/document.body.js";\nfetch(u);\n',
    'const s = "uses document.body";\nfetch(u);\n',
    "const s = `uses document.body ${x ? 'document.body' : 1 /* document.body */}`;\nfetch(u);\n",
    "const a = <p>Don't</p>; // it's in document.body\nfetch(u);\n",
    "const a = <p>Don't {/* it's document.body */}</p>;\nfetch(u);\n",
    "const a = `<b>${x ? `<p>don't</p>` : ''}\n</b>`;\n/** Uses `document.body`. */\nfetch(u);\n",
    "const a = <p>don't</p>; /* document.body */\nfetch(u);\n",
    "const a = <p>Path: /x {/* document.body */}</p>;\nfetch(u);\n",
    "const a = `<b>${x ? `<p>don't</p>` : ''}\n</b>`;\n/** Uses document.body. */\nfetch(u);\n",
])
def test_a_browser_global_in_a_trailing_comment_is_no_evidence(tmp_path: Path, text: str) -> None:
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "a.js").write_text(text)
    assert _client_code(tmp_path).holds("a.js") is False


@pytest.mark.parametrize("text", [
    'await import(\n  /* webpackIgnore: true */\n  "playwright");\n',
    'import x from\n/* c */\n"express";\n',
    'import {\n  /* the app\'s router */\n  Hono,\n} from "hono";\n',
    'import {\n  Hono, // the app\'s router\n} from "hono";\n',
    "const s = `\n// built by ${process.env.USER}\n`;\n",
])
def test_a_comment_inside_a_server_statement_does_not_hide_it(tmp_path: Path, text: str) -> None:
    deps = {"dependencies": {"react-dom": "1", "hono": "4"}}
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "a.js").write_text(text + "document.body.append(1); fetch(u);\n")
    assert _client_code(tmp_path).holds("a.js") is False
    if "hono" in text:  # and the whole project then runs a server
        (tmp_path / "package.json").write_text(json.dumps(deps))
        (tmp_path / "b.js").write_text("fetch(u);\n")
        assert _client_code(tmp_path).holds("b.js") is False


@pytest.mark.parametrize("text", [
    'import {\n  /* only the type */\n  type Context,\n} from "hono";\n',
    'import {\n  type Context, // only the type\n} from "hono";\n',
    'import /* c */ type { Context } from "hono";\n',
    'export { type Context } from "hono"; // Keep this a type-only import',
])
def test_a_commented_type_import_from_hono_runs_no_server(tmp_path: Path, text: str) -> None:
    deps = {"dependencies": {"react-dom": "1", "hono": "4"}}
    (tmp_path / "package.json").write_text(json.dumps(deps))
    (tmp_path / "a.ts").write_text(text)
    (tmp_path / "b.ts").write_text("fetch(u);\n")
    assert _client_code(tmp_path).holds("b.ts") is True


def test_no_server_pattern_matches_across_the_two_readings() -> None:
    for start, end in (("import", '"express"'), ("require(", '"hono"'), ("export {", "default }"),
                       ("export", "default"), ("import { Hono }", 'from "hono"')):
        text = sc._maybe_code(f"{end}\n{start}")
        assert not sc._SERVER_IMPORT.search(text)
        assert not sc._imports_hono_server(text)
        assert not sc._HANDLER.search(text)


@pytest.mark.parametrize(("clause", "runs"), [
    ("type { Context }", False), ("type Hono", False), ("type * as h", False),
    ("{ type Context, type Env }", False), ("{ type Context, Hono }", True),
    ("type", True), ("type, { Hono }", True), ("{ type as T }", True), ("typed", True),
    ("{ type/* alias */ as T }", True), ("{ type   as T }", True), ("type\ufeff{ Context }", False),
])
def test_a_type_import_is_told_from_an_import_named_type(clause: str, runs: bool) -> None:
    assert sc._imports_hono_server(f'import {clause} from "hono";') is runs
