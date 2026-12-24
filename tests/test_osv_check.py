"""Dependency Health scoring and the osv-scanner runner (`03` §6, `04` §5)."""

from __future__ import annotations

import json
import shutil
import subprocess
import types
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest

from mcpwatchman.workers.scanner import osv_check as oc
from mcpwatchman.workers.scanner.inventory import FileRecord, Inventory, Language, Role
from mcpwatchman.workers.scanner.reachability import Fault
from mcpwatchman.workers.scoring.composite import Severity, axis_score

needs_osv = pytest.mark.skipif(
    shutil.which("osv-scanner") is None,
    reason="osv-scanner is a Go binary installed in the worker image",
)


def _finding(severity, direct=True, osv_id="OSV-1", package="p") -> oc.DependencyFinding:
    return oc.DependencyFinding(
        package=package, ecosystem="PyPI", version="1.0", osv_id=osv_id,
        severity=severity, cvss=Decimal("9.5") if severity else None,
        direct=direct, lockfile="requirements.txt",
    )


def _inventory(*paths_roles) -> Inventory:
    return Inventory(files=tuple(
        FileRecord(path=p, language=Language.JSON, role=r, size_bytes=10, sha256="0" * 64)
        for p, r in paths_roles
    ))


# --- CVSS banding ---------------------------------------------------------


@pytest.mark.parametrize(("score", "expected"), [
    ("10.0", Severity.CRITICAL),
    ("9.0", Severity.CRITICAL),   # boundary: >= 9.0
    ("8.9", Severity.HIGH),
    ("7.0", Severity.HIGH),       # boundary: >= 7.0
    ("6.9", Severity.MEDIUM),
    ("4.0", Severity.MEDIUM),     # boundary: >= 4.0
    ("3.9", Severity.LOW),
    ("0", Severity.LOW),
])
def test_cvss_bands_match_the_methodology(score, expected) -> None:
    assert oc.severity_from_cvss(score) is expected


@pytest.mark.parametrize("score", [None, "", "not-a-number", "11.0", "-1"])
def test_an_unusable_cvss_abstains_rather_than_defaulting(score) -> None:
    """`03` §6 bands on a score. No score means no band, not a low one."""
    assert oc.severity_from_cvss(score) is None


def test_an_unscored_finding_refuses_to_produce_a_deduction() -> None:
    with pytest.raises(ValueError, match="no band"):
        _finding(None).deduction()


# --- the table, which is NOT Code Safety's -------------------------------


def test_the_deduction_table_is_03_section_6() -> None:
    assert oc.DEDUCTIONS == {
        Severity.CRITICAL: {"direct": 25, "transitive": 15},
        Severity.HIGH: {"direct": 15, "transitive": 8},
        Severity.MEDIUM: {"direct": 6, "transitive": 3},
        Severity.LOW: {"direct": 2, "transitive": 1},
    }


def test_dependency_scoring_is_not_code_safety_scoring() -> None:
    """The confusion this axis was most likely to ship with.

    One critical direct dependency deducts 25 here. Routed through
    `composite.axis_score` — which both axes structurally fit — the same finding
    would deduct 20 or 30 depending on a confidence field this axis does not
    have. That call compiles and returns a wrong number rather than an error.
    """
    findings = [_finding(Severity.CRITICAL, direct=True)]
    assert oc.dependency_axis_score(findings) == 75
    assert axis_score([]) == 100  # different function, different table


def test_direct_dependencies_are_penalised_harder_than_transitive() -> None:
    assert oc.dependency_axis_score([_finding(Severity.CRITICAL, direct=True)]) == 75
    assert oc.dependency_axis_score([_finding(Severity.CRITICAL, direct=False)]) == 85


def test_same_severity_findings_stack_with_diminishing_returns() -> None:
    """`03` §6 inherits §3's 75/50/25/10 ladder — one canonical implementation."""
    findings = [_finding(Severity.CRITICAL, osv_id=f"OSV-{i}") for i in range(3)]
    # 25 + 18.75 + 12.5 = 56.25 -> 100 - 56.25 = 43.75 -> 44
    assert oc.dependency_axis_score(findings) == 44


def test_stacking_takes_the_largest_deduction_first() -> None:
    """A direct and a transitive critical share one group; the direct leads."""
    findings = [
        _finding(Severity.CRITICAL, direct=False, osv_id="OSV-t"),
        _finding(Severity.CRITICAL, direct=True, osv_id="OSV-d"),
    ]
    # largest-first: 25 + 15*0.75 = 36.25 -> 63.75 -> 64 (smallest-first gives 66)
    assert oc.dependency_axis_score(findings) == 64


def test_the_axis_floors_at_zero() -> None:
    findings = [_finding(Severity.CRITICAL, osv_id=f"OSV-{i}") for i in range(40)]
    assert oc.dependency_axis_score(findings) == 0


def test_unscored_findings_are_excluded_from_the_arithmetic() -> None:
    scored = [_finding(Severity.HIGH, osv_id="a")]
    assert oc.dependency_axis_score([*scored, _finding(None, osv_id="b")]) == 85
    assert oc.dependency_axis_score(scored) == 85


# --- direct vs transitive from the manifests ------------------------------


def test_direct_dependencies_read_from_each_manifest_kind(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"express": "^4"}, "devDependencies": {"jest": "^29"}}))
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nversion = "1"\n'
        'dependencies = ["httpx>=0.27", "click"]\n'
        '[project.optional-dependencies]\ndev = ["pytest>=8"]\n')
    (tmp_path / "requirements.txt").write_text(
        "# comment\nrequests==2.19.1\nurllib3 >= 1.24\n-r other.txt\n")
    (tmp_path / "go.mod").write_text(
        "module example.com/x\n\ngo 1.22\n\nrequire (\n"
        "\tgithub.com/direct/pkg v1.0.0\n"
        "\tgithub.com/indirect/pkg v1.0.0 // indirect\n)\n")
    inv = _inventory(
        ("package.json", Role.PACKAGE_MANIFEST),
        ("pyproject.toml", Role.PACKAGE_MANIFEST),
        ("requirements.txt", Role.LOCKFILE),
        ("go.mod", Role.PACKAGE_MANIFEST),
    )
    names = oc.direct_dependencies(tmp_path, inv)
    assert {"express", "jest", "httpx", "click", "pytest",
            "requests", "urllib3", "github.com/direct/pkg"} <= names
    # go.mod says which are transitive; we must believe it.
    assert "github.com/indirect/pkg" not in names
    assert "other.txt" not in names


def test_a_malformed_manifest_does_not_abort_the_scan(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{not json")
    (tmp_path / "requirements.txt").write_text("requests==2.19.1\n")
    inv = _inventory(("package.json", Role.PACKAGE_MANIFEST),
                     ("requirements.txt", Role.LOCKFILE))
    assert oc.direct_dependencies(tmp_path, inv) == {"requests"}


# --- the runner's failure paths -------------------------------------------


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
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    monkeypatch.setattr(oc, "run_bounded", fake)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\n")
    return tmp_path


LOCK_INV = None


@pytest.fixture
def inv() -> Inventory:
    return _inventory(("requirements.txt", Role.LOCKFILE))


def _payload(root: Path, groups, package="jinja2", vulns=None):
    return json.dumps({"results": [{
        "source": {"path": str(root / "requirements.txt"), "type": "lockfile"},
        "packages": [{
            "package": {"name": package, "version": "2.10", "ecosystem": "PyPI"},
            "vulnerabilities": vulns or [],
            "groups": groups,
        }],
    }]})


def test_osv_absent_is_unavailable_not_a_perfect_score(tree, inv, monkeypatch) -> None:
    monkeypatch.setattr(oc.shutil, "which", lambda _: None)
    result = oc.run_osv(tree, inv)
    assert result.status is oc.OsvStatus.UNAVAILABLE
    assert result.score is None


def test_exit_code_one_means_it_found_something_not_that_it_failed(
    tree, inv, monkeypatch
) -> None:
    """Measured on osv-scanner 2.6.0: rc 1 = vulnerabilities, rc 0 = clean."""
    _fake_run(monkeypatch, _payload(tree, [{"ids": ["PYSEC-1"], "aliases": ["CVE-1"],
                                            "max_severity": "9.8"}]), returncode=1)
    result = oc.run_osv(tree, inv)
    assert result.status is oc.OsvStatus.OK
    assert len(result.findings) == 1
    assert result.score == 75


@pytest.mark.parametrize("rc", [127, 128, 2])
def test_a_real_error_code_is_a_failure(tree, inv, monkeypatch, rc) -> None:
    _fake_run(monkeypatch, "", returncode=rc)
    result = oc.run_osv(tree, inv)
    assert result.status is oc.OsvStatus.FAILED
    assert result.score is None


def test_empty_stdout_is_a_failure_not_a_clean_bill(tree, inv, monkeypatch) -> None:
    _fake_run(monkeypatch, "", returncode=0)
    result = oc.run_osv(tree, inv)
    assert result.status is oc.OsvStatus.FAILED
    assert result.score is None
    assert "no JSON" in result.reason


def test_a_timeout_is_a_failure(tree, inv, monkeypatch) -> None:
    _fake_run(monkeypatch, "", raises=subprocess.TimeoutExpired("osv-scanner", 180))
    assert oc.run_osv(tree, inv).status is oc.OsvStatus.FAILED


def test_no_lockfile_is_unassessed_not_a_hundred(tmp_path: Path, monkeypatch) -> None:
    """`04` §5's generation fallback would run a package manager on hostile input."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    inv = _inventory(("package.json", Role.PACKAGE_MANIFEST))
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.UNAVAILABLE
    assert result.score is None
    assert result.transitive_coverage is False
    assert "no lockfile" in result.reason


# --- a requirements file is a lockfile only when it pins ------------------


def test_an_unpinned_requirements_txt_is_not_a_lockfile(tmp_path: Path, monkeypatch) -> None:
    """glovebox-mcp published a vacuous 100 from a `requirements.txt` naming
    four packages with no version — osv-scanner drops a bare name and exits 0
    with no results, which read as a clean scan."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    (tmp_path / "requirements.txt").write_text("mcp[cli]\nmss\nPillow>=9\n")
    result = oc.run_osv(tmp_path, _inventory(("requirements.txt", Role.LOCKFILE)))
    assert result.status is oc.OsvStatus.UNAVAILABLE
    assert result.score is None
    assert result.fault is Fault.PUBLISHER
    assert "no lockfile" in result.reason
    assert "requirements.txt does not pin every requirement" in result.reason


def test_a_fully_pinned_requirements_txt_is_still_a_lockfile(tree, inv, monkeypatch) -> None:
    _fake_run(monkeypatch, _payload(tree, [{"ids": ["PYSEC-1"], "aliases": [],
                                            "max_severity": "9.8"}]), returncode=1)
    result = oc.run_osv(tree, inv)
    assert result.status is oc.OsvStatus.OK
    assert result.lockfiles == ("requirements.txt",)
    assert len(result.findings) == 1
    assert result.unattributed_findings == 0


def test_a_version_osv_resolved_from_a_range_is_not_attributed(
    tmp_path: Path, monkeypatch
) -> None:
    """emberverse published 0 from ~80 vulnerabilities at versions nobody
    pinned: osv-scanner 2.6.0 reads `pillow>=9` as pillow 9.5.0 and resolves a
    transitive closure under the same file. The pinned line keeps its finding;
    the resolved ones are withheld and counted. The file is one our inventory
    never classifies — osv-scanner extracts every `*.txt` as requirements."""
    (tmp_path / "package-lock.json").write_text("{}")
    (tmp_path / "requirements_local_models.txt").write_text(
        "requests==2.19.1\npillow>=9\n")
    # `other` is the role `enumerate_tree` gives it: listed, never classified.
    inv = _inventory(("package-lock.json", Role.LOCKFILE),
                     ("requirements_local_models.txt", Role.OTHER))
    src = str(tmp_path / "requirements_local_models.txt")
    payload = json.dumps({"results": [
        {"source": {"path": src, "type": "lockfile"}, "packages": [
            {"package": {"name": "pillow", "version": "9.5.0", "ecosystem": "PyPI"},
             "vulnerabilities": [], "groups": [
                 {"ids": ["PYSEC-A"], "aliases": [], "max_severity": "9.3"},
                 {"ids": ["PYSEC-B"], "aliases": [], "max_severity": "8.8"}]},
            {"package": {"name": "Requests", "version": "2.19.1", "ecosystem": "PyPI"},
             "vulnerabilities": [], "groups": [
                 {"ids": ["PYSEC-C"], "aliases": [], "max_severity": "7.5"}]}]},
        {"source": {"path": src, "type": "unknown"}, "packages": [
            {"package": {"name": "urllib3", "version": "1.23", "ecosystem": "PyPI"},
             "vulnerabilities": [], "groups": [
                 {"ids": ["PYSEC-D"], "aliases": [], "max_severity": "9.8"}]}]},
    ]})
    _fake_run(monkeypatch, payload, returncode=1)
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.OK
    assert [f.osv_id for f in result.findings] == ["PYSEC-C"]
    assert result.unattributed_findings == 3
    assert result.loose_requirements == ("requirements_local_models.txt",)


@pytest.mark.parametrize("text, pinned, every", [
    ("jinja2==2.10\n", {"jinja2"}, True),
    # `pip-compile --generate-hashes`: the hash is a continuation, not a line.
    ("Jinja2[i18n]==3.1.4 \\\n    --hash=sha256:abc\n-i https://x\n", {"jinja2"}, True),
    ('x==1.0 ; python_version<"3.9"\n', {"x"}, True),
    ("jinja2\n", set(), False),
    ("x>=1\n", set(), False),
    ("x==1.*\n", set(), False),
    ("-e .\n", set(), False),
    ("x @ https://a/b.whl\n", set(), False),
    ("-r base.txt\n", set(), False),
    ("", set(), False),
])
def test_what_counts_as_a_pin(text, pinned, every) -> None:
    assert oc.requirement_pins(text) == (frozenset(pinned), every)


@pytest.mark.parametrize("text", [
    # Written on Windows: the continuation is `\\\r\n`, not `\\\n`.
    "jinja2==3.1.4 \\\r\n    --hash=sha256:abc\r\nflask==2.0\r\n",
    "\ufeffjinja2==3.1.4\nflask==2.0\n",  # a BOM glued to the first name
])
def test_a_windows_written_lock_is_still_a_lock(text) -> None:
    assert oc.requirement_pins(text) == (frozenset({"jinja2", "flask"}), True)


def test_a_lock_too_large_to_read_is_our_gap_not_the_publishers(
    tmp_path: Path, monkeypatch
) -> None:
    """`read_manifest` returns "" over its bound, which read as "pins nothing"
    and billed OUR limit to the publisher with a false reason."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    (tmp_path / "requirements.txt").write_text("x==1\n")
    inv = Inventory(files=(FileRecord(
        path="requirements.txt", language=Language.UNKNOWN, role=Role.LOCKFILE,
        size_bytes=oc.MANIFEST_MAX_BYTES + 1, sha256="0"),))
    monkeypatch.setattr(oc, "read_manifest", lambda *_: "")
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.UNAVAILABLE
    assert result.fault is Fault.PROJECT
    assert "larger than the 1 MB" in result.reason
    assert "does not pin" not in result.reason


def test_a_nested_requirements_file_too_large_to_read_is_not_a_lockfile(
    tmp_path: Path, monkeypatch
) -> None:
    """Over the read bound, no pin was established, so it is unreadable — our
    bound, named as such — and never "the only lockfile … inside a nested
    sub-project", a claim about a file nobody read (Codex leg, 2026-11-05)."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    monkeypatch.setattr(oc, "run_bounded",
                        lambda *a, **k: pytest.fail("osv-scanner should not run"))
    monkeypatch.setattr(oc, "read_manifest", lambda *_: "")
    big = oc.MANIFEST_MAX_BYTES + 1
    inv = Inventory(files=tuple(
        FileRecord(path=p, language=Language.UNKNOWN, role=r, size_bytes=n, sha256="0")
        for p, r, n in (
            ("pyproject.toml", Role.PACKAGE_MANIFEST, 10),
            ("examples/py/pyproject.toml", Role.PACKAGE_MANIFEST, 10),
            ("examples/py/requirements.txt", Role.LOCKFILE, big),
        )))
    result = oc.run_osv(tmp_path, inv)
    assert result.fault is Fault.PROJECT
    assert result.reason.startswith("examples/py/requirements.txt is larger than the 1 MB")
    assert result.unreadable_requirements == ("examples/py/requirements.txt",)
    assert result.nested_lockfiles == ()


def test_a_source_outside_the_root_never_names_a_scratch_path(
    tmp_path: Path, monkeypatch
) -> None:
    (tmp_path / "package-lock.json").write_text("{}")
    outside = str(tmp_path.parent / "elsewhere" / "requirements.txt")
    payload = json.dumps({"results": [{
        "source": {"path": outside, "type": "lockfile"},
        "packages": [{"package": {"name": "p", "version": "1", "ecosystem": "PyPI"},
                      "vulnerabilities": [], "groups": [
                          {"ids": ["X"], "aliases": [], "max_severity": "9"}]}]}]})
    _fake_run(monkeypatch, payload, returncode=1)
    result = oc.run_osv(tmp_path, _inventory(("package-lock.json", Role.LOCKFILE)))
    # Not the server's as far as anything here can tell: set aside, counted as
    # an unmeasured unit (the chokepoint), and named by what it is.
    assert not result.findings
    assert result.unrecognised_lockfiles == ("a file outside the scan root",)
    assert not any(str(tmp_path.parent) in p
                   for p in (result.withheld_from + result.loose_requirements
                             + result.unrecognised_lockfiles + result.set_aside))


# --- a nested sub-project's lockfile pins that project, not the server ----


def _vulnerable(root: Path, *rels: str) -> str:
    """An osv-scanner payload with one critical group per named lockfile."""
    return json.dumps({"results": [{
        "source": {"path": str(root / rel), "type": "lockfile"},
        "packages": [{"package": {"name": f"p{i}", "version": "1", "ecosystem": "npm"},
                      "vulnerabilities": [], "groups": [
                          {"ids": [f"GHSA-{i}"], "aliases": [], "max_severity": "9.8"}]}],
    } for i, rel in enumerate(rels)]})


# --- the default-closed chokepoint: only what this check counted is read ----


def test_only_the_servers_own_dependency_files_are_attributed(
    tmp_path: Path, monkeypatch
) -> None:
    """osv-scanner walks the tree itself, so it reads files nothing else here
    counted. A real inventory (`_tree`), one critical vulnerability per file:
    the counted lock, an own-tree `go.mod` and an own-tree `.txt` are read; a
    test tree's lock and a vendored lock are not the server's; a kind this
    check does not count is an unmeasured unit (2026-11-09)."""
    inv = _tree(tmp_path, {
        "package-lock.json": "{}", "go.mod": "module x\n", "go.sum": "",
        "requirements_local_models.txt": "p2==1\n",
        "tests/e2e/mcp/bun.lock": "", "vendor/x/package-lock.json": "{}",
        "composer.lock": "{}",
    })
    rels = ("package-lock.json", "go.mod", "requirements_local_models.txt",
            "tests/e2e/mcp/bun.lock", "vendor/x/package-lock.json", "composer.lock")
    _fake_run(monkeypatch, _vulnerable(tmp_path, *rels), returncode=1)
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.OK
    assert sorted(f.lockfile for f in result.findings) == sorted(
        ["package-lock.json", "go.mod", "requirements_local_models.txt"])
    assert result.set_aside == ("tests/e2e/mcp/bun.lock", "vendor/x/package-lock.json")
    assert result.unrecognised_lockfiles == ("composer.lock",)


def test_a_source_the_bounded_inventory_never_listed_is_unmeasured(
    tmp_path: Path, monkeypatch
) -> None:
    """Not under an excluded directory and not listed: past the inventory's
    bound, so possibly the server's own. A bounded read may not assert it is
    not; the file is an unmeasured unit, never a deduction or a silence."""
    (tmp_path / "package-lock.json").write_text("{}")
    inv = _inventory(("package-lock.json", Role.LOCKFILE))
    _fake_run(monkeypatch, _vulnerable(tmp_path, "package-lock.json", "deep/pnpm-lock.yaml"),
              returncode=1)
    result = oc.run_osv(tmp_path, inv)
    assert [f.lockfile for f in result.findings] == ["package-lock.json"]
    assert result.unrecognised_lockfiles == ("deep/pnpm-lock.yaml",)


def test_a_nested_projects_lock_alone_abstains_as_our_gap(tmp_path: Path, monkeypatch) -> None:
    """`io.github.KyaniteLabs/kinocut`: a Python package whose only lockfile is
    a bundled video template's, which published Dependency Health 50 at a full
    `assessed_weight`. It is not "no lockfile" (there is one) and not the
    publisher's gap (the tree cannot say whose it is)."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    # It abstains BEFORE osv-scanner runs; a regression fails here, never execs.
    monkeypatch.setattr(oc, "run_bounded",
                        lambda *a, **k: pytest.fail("osv-scanner should not run"))
    inv = _inventory(
        ("pyproject.toml", Role.PACKAGE_MANIFEST),
        ("kinocut/revideo_template/package.json", Role.PACKAGE_MANIFEST),
        ("kinocut/revideo_template/package-lock.json", Role.LOCKFILE),
    )
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.UNAVAILABLE
    assert result.score is None
    assert result.fault is Fault.PROJECT
    assert result.nested_lockfiles == ("kinocut/revideo_template/package-lock.json",)
    assert result.reason.startswith(
        "the only lockfile (kinocut/revideo_template/package-lock.json) sits inside "
        "a nested sub-project — a directory below this one with its own package "
        "manifest — and whether it also covers this server")
    assert "no lockfile in the fetched source" not in result.reason


def test_a_nested_requirements_file_that_pins_nothing_is_no_lockfile(
    tmp_path: Path, monkeypatch
) -> None:
    """A requirements file is a lockfile only when it pins, nested or not. A
    nested `mcp>=1.0` beside no lockfile at all once read as "the only lockfile
    sits inside a nested sub-project … it pins that project" — a false claim,
    and the publisher's gap (no lockfile anywhere) relabelled as ours."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    monkeypatch.setattr(oc, "run_bounded",
                        lambda *a, **k: pytest.fail("osv-scanner should not run"))
    (tmp_path / "examples" / "client").mkdir(parents=True)
    (tmp_path / "examples" / "client" / "requirements.txt").write_text("mcp>=1.0\n")
    inv = _inventory(
        ("pyproject.toml", Role.PACKAGE_MANIFEST),
        ("examples/client/pyproject.toml", Role.PACKAGE_MANIFEST),
        ("examples/client/requirements.txt", Role.LOCKFILE),
    )
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.UNAVAILABLE
    assert result.fault is Fault.PUBLISHER
    assert result.reason.startswith("no lockfile in the fetched source")
    assert result.loose_requirements == ("examples/client/requirements.txt",)
    assert result.nested_lockfiles == ()


def test_nested_lockfiles_sharing_a_project_and_loose_files_read_true(
    tmp_path: Path, monkeypatch
) -> None:
    """Two lockfiles can share ONE sub-project, so the plural says "each sit
    inside a nested sub-project", never "each pins its own project"; and a
    loose file that pins some requirements does not "pin no exact version"."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    monkeypatch.setattr(oc, "run_bounded",
                        lambda *a, **k: pytest.fail("osv-scanner should not run"))
    (tmp_path / "tools").mkdir()
    (tmp_path / "requirements.txt").write_text("requests==2.19.1\npillow>=9\n")
    (tmp_path / "tools" / "requirements.txt").write_text("rich\n")
    inv = _inventory(
        ("pyproject.toml", Role.PACKAGE_MANIFEST),
        ("requirements.txt", Role.LOCKFILE),
        ("tools/requirements.txt", Role.LOCKFILE),
        ("web/package.json", Role.PACKAGE_MANIFEST),
        ("web/package-lock.json", Role.LOCKFILE),
        ("web/yarn.lock", Role.LOCKFILE),
    )
    result = oc.run_osv(tmp_path, inv)
    assert result.fault is Fault.PROJECT
    assert result.reason.startswith(
        "the only lockfiles (web/package-lock.json, web/yarn.lock) each sit inside "
        "a nested sub-project")
    assert "whether any of them also covers this server" in result.reason
    assert result.reason.endswith(
        "; requirements.txt, tools/requirements.txt do not pin every requirement "
        "to one exact version")


def test_a_nested_projects_findings_are_not_the_servers(tmp_path: Path, monkeypatch) -> None:
    """`io.github.tlkc888-Jenkins/joy` scored 0 from research-tree locks under
    `docs/`; the root's own lock keeps its finding and the nested one is
    named, not scored."""
    inv = _inventory(
        ("package.json", Role.PACKAGE_MANIFEST),
        ("package-lock.json", Role.LOCKFILE),
        ("docs/research/frontend/package.json", Role.PACKAGE_MANIFEST),
        ("docs/research/frontend/pnpm-lock.yaml", Role.LOCKFILE),
    )
    _fake_run(monkeypatch, _vulnerable(
        tmp_path, "package-lock.json", "docs/research/frontend/pnpm-lock.yaml"), returncode=1)
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.OK
    assert [f.lockfile for f in result.findings] == ["package-lock.json"]
    assert result.lockfiles == ("package-lock.json",)
    assert result.nested_lockfiles == ("docs/research/frontend/pnpm-lock.yaml",)


def test_a_nested_projects_declaration_does_not_make_a_root_package_direct(
    tmp_path: Path, monkeypatch
) -> None:
    """Ruling 2026-11-06: a name a side package declares is that package's.

    Read as the server's, it made the root lock's same-named TRANSITIVE
    package deduct as direct — 25 for a critical where `03` §6 says 15.
    """
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "^4"}}))
    nested = tmp_path / "tools" / "demo"
    nested.mkdir(parents=True)
    (nested / "package.json").write_text(json.dumps({"dependencies": {"p0": "^1"}}))
    inv = _inventory(
        ("package.json", Role.PACKAGE_MANIFEST),
        ("package-lock.json", Role.LOCKFILE),
        ("tools/demo/package.json", Role.PACKAGE_MANIFEST),
    )
    assert oc.direct_dependencies(tmp_path, inv) == {"express"}
    _fake_run(monkeypatch, _vulnerable(tmp_path, "package-lock.json"), returncode=1)
    [finding] = oc.run_osv(tmp_path, inv).findings
    assert finding.package == "p0"
    assert finding.direct is False
    assert finding.deduction() == 15


def test_a_nested_projects_ecosystem_does_not_make_directness_known() -> None:
    """A `www/` demo's `package.json` must not make npm "parsed" for a Python
    server: a root npm lock no manifest of the server's describes stays of
    unknown directness, listed and not scored."""
    inv = _inventory(
        ("pyproject.toml", Role.PACKAGE_MANIFEST),
        ("www/package.json", Role.PACKAGE_MANIFEST),
    )
    assert oc.parsed_ecosystems(inv) == {"PyPI"}


def test_a_root_without_a_manifest_reads_every_manifest_for_directness(
    tmp_path: Path,
) -> None:
    """With no root manifest nothing is nested, so a server living in a
    subdirectory keeps its declarations."""
    server = tmp_path / "server"
    server.mkdir()
    (server / "package.json").write_text(json.dumps({"dependencies": {"zod": "^3"}}))
    inv = _inventory(("server/package.json", Role.PACKAGE_MANIFEST))
    assert oc.direct_dependencies(tmp_path, inv) == {"zod"}
    assert oc.parsed_ecosystems(inv) == {"npm"}


_MCP_PKG = '{"name": "s", "dependencies": {"@modelcontextprotocol/sdk": "1"}}'


def test_under_a_root_with_no_manifest_the_mcp_project_is_the_server(
    tmp_path: Path, monkeypatch
) -> None:
    """A root with no manifest names no server, and the server may live in a
    subdirectory: the project declaring an MCP dependency is read, and its
    neighbour is not. `ai.lumify/sports-intelligence` was charged with its n8n
    client's dependencies."""
    inv = _tree(tmp_path, {
        "server/package.json": _MCP_PKG, "server/package-lock.json": "{}",
        "clients/n8n/package.json":
            '{"name": "n", "keywords": ["mcp"], "dependencies": {"zod": "3"}}',
        "clients/n8n/package-lock.json": "{}",
    })
    both = json.loads(_vulnerable(tmp_path, "server/package-lock.json"))
    other = json.loads(_vulnerable(tmp_path, "clients/n8n/package-lock.json"))
    both["results"] += other["results"]
    _fake_run(monkeypatch, json.dumps(both), returncode=1)
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.OK
    assert {f.lockfile for f in result.findings} == {"server/package-lock.json"}
    assert result.nested_lockfiles == ("clients/n8n/package-lock.json",)


def test_one_advisory_under_two_names_is_still_one() -> None:
    """Two versions' groups can lead with different ids for one advisory."""
    found = oc.mark_repeats([
        replace(_finding(Severity.HIGH, osv_id="GHSA-a"), aliases=("CVE-1",)),
        replace(_finding(Severity.HIGH, osv_id="PYSEC-9"), aliases=("CVE-1",)),
        _finding(Severity.HIGH, osv_id="GHSA-a", package="other"),
    ])
    assert [f.repeat for f in found] == [False, True, False]


def test_a_workspace_manifest_does_not_hide_the_server_below_it(tmp_path: Path) -> None:
    others = oc.other_projects(tmp_path, _tree(tmp_path, {
        "work/package.json": '{"private": true}', "work/server/package.json": _MCP_PKG,
        "work/server/examples/x/package.json": "{}",
    }))
    assert not others.hold("work/server/package-lock.json")
    assert others.hold("work/package-lock.json")
    assert others.hold("work/server/examples/x/package-lock.json")


@pytest.mark.parametrize(("files", "is_server"), [
    ({"srv/Cargo.toml": '[dependencies]\nrmcp = "0.8"\n'}, True),
    ({"srv/setup.py": 'setup(install_requires=["fastmcp"])'}, True),
    ({"srv/setup.py": "setup()", "srv/requirements.txt": "mcp==1.2\n"}, True),
    ({"srv/pyproject.toml": '[project]\nkeywords = ["mcp"]\n'}, False),
    ({"srv/Cargo.toml": '[dependencies]\nserde = "1"\n'}, False),
])
def test_a_server_in_a_subdirectory_is_found_by_any_manifest(
    tmp_path: Path, files: dict[str, str], is_server: bool
) -> None:
    others = oc.other_projects(tmp_path, _tree(tmp_path, files))
    assert others.hold("srv/package-lock.json") is not is_server


def test_a_lone_project_that_is_not_an_mcp_server_is_our_gap(
    tmp_path: Path, monkeypatch
) -> None:
    """`io.github.ErikEJ/SqlServer.Rules` was scored on a VS Code extension."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    inv = _tree(tmp_path, {"vscode-extension/package.json": '{"name": "v"}',
                           "vscode-extension/package-lock.json": "{}"})
    result = oc.run_osv(tmp_path, inv)
    assert not result.assessed
    assert result.fault is Fault.PROJECT


@pytest.mark.parametrize(("name", "speaks"), [
    ("mcp", True), ("fastmcp", True), ("@modelcontextprotocol/sdk", True), ("rmcp", True),
    ("github.com/mark3labs/mcp-go", True), ("mcp-framework", True),
    ("zod", False), ("mcpherson", False), ("tcmcpx", False),
])
def test_what_counts_as_an_mcp_dependency(name: str, speaks: bool) -> None:
    assert bool(oc._MCP_DEPENDENCY.search(name)) is speaks


def test_one_advisory_in_two_installed_versions_deducts_once() -> None:
    """hivebank's lock holds two `ws` versions under GHSA-37g9-w4hg-h9qr. The
    direct one, the heavier deduction, is the one that counts."""
    found = oc.mark_repeats([
        _finding(Severity.HIGH, direct=False, osv_id="GHSA-a"),
        _finding(Severity.HIGH, direct=True, osv_id="GHSA-a"),
        _finding(Severity.HIGH, direct=False, osv_id="GHSA-b"),
        _finding(None, osv_id="GHSA-a"),
    ])
    assert [f.deducts for f in found] == [False, True, True, False]
    assert [f.repeat for f in found] == [True, False, False, True]
    # 15 + 8 * 0.75 = 21
    assert oc.dependency_axis_score(found) == 79


def test_a_nested_file_the_inventory_never_classified_is_still_set_aside(
    tmp_path: Path, monkeypatch
) -> None:
    """osv-scanner walks the tree itself, so it reads nested files our
    inventory has no role for; each nested directory is one unmeasured unit."""
    inv = _inventory(
        ("go.mod", Role.PACKAGE_MANIFEST),
        ("go.sum", Role.LOCKFILE),
        ("tools/gen/go.mod", Role.PACKAGE_MANIFEST),
        ("tools/gen/go.sum", Role.LOCKFILE),
        ("examples/py/pyproject.toml", Role.PACKAGE_MANIFEST),
    )
    (tmp_path / "examples" / "py").mkdir(parents=True)
    (tmp_path / "examples" / "py" / "requirements-dev.txt").write_text("pytest==8.0.0\n")
    # Pins nothing, so it is loose like any other — not a nested lockfile.
    (tmp_path / "examples" / "py" / "requirements-docs.txt").write_text("sphinx>=7\n")
    _fake_run(monkeypatch, _vulnerable(
        tmp_path, "go.mod", "tools/gen/go.mod", "examples/py/requirements-dev.txt",
        "examples/py/requirements-docs.txt"),
        returncode=1)
    result = oc.run_osv(tmp_path, inv)
    assert [f.lockfile for f in result.findings] == ["go.mod"]
    assert result.nested_lockfiles == (
        "examples/py/requirements-dev.txt", "tools/gen/go.sum")
    assert result.loose_requirements == ("examples/py/requirements-docs.txt",)


@needs_osv
def test_the_real_scanner_reaches_a_nested_lock_and_we_set_it_aside(tmp_path: Path) -> None:
    """Kept live against the real binary, with its control: the same nested
    lock IS read once the root stops being a project and the nested one
    declares an MCP dependency — so the absence of the
    finding is our filter, not osv-scanner failing to look."""
    from mcpwatchman.workers.scanner.inventory import enumerate_tree

    (tmp_path / "package-lock.json").write_text(
        '{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"}}}')
    research = tmp_path / "docs" / "research"
    research.mkdir(parents=True)
    (research / "pyproject.toml").write_text('[project]\nname = "r"\nversion = "0"\n')
    (research / "requirements.txt").write_text("jinja2==2.10\n")

    (tmp_path / "package.json").write_text('{"name": "x"}')
    result = oc.run_osv(tmp_path, enumerate_tree(tmp_path))
    assert result.status is oc.OsvStatus.OK, result.reason
    assert not any(f.package == "jinja2" for f in result.findings)
    assert result.nested_lockfiles == ("docs/research/requirements.txt",)

    (tmp_path / "package.json").unlink()
    (research / "pyproject.toml").write_text(
        '[project]\nname = "r"\nversion = "0"\ndependencies = ["mcp>=1"]\n')
    control = oc.run_osv(tmp_path, enumerate_tree(tmp_path))
    assert control.status is oc.OsvStatus.OK, control.reason
    assert any(f.package == "jinja2" for f in control.findings), (
        "osv-scanner no longer reads the nested lock, so the test above proves nothing"
    )


def test_a_pre_release_sorts_with_its_release_not_above_it() -> None:
    assert oc._version_key("1.0.0-rc1") == oc._version_key("1.0.0") == (1, 0, 0, 0)
    assert oc._version_key("v2.3") == (2, 3, 0, 0)


@needs_osv
def test_the_real_scanner_resolves_a_range_we_then_withhold(tmp_path: Path) -> None:
    """The measurement the rule rests on, kept live: if a future osv-scanner
    stops resolving ranges, this goes red rather than the rule going stale."""
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\npillow>=9\n")
    # A partly-pinned requirements.txt is not a lockfile, so give it one.
    (tmp_path / "package-lock.json").write_text(
        '{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"}}}')
    inv = _inventory(("requirements.txt", Role.LOCKFILE),
                     ("package-lock.json", Role.LOCKFILE))
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.OK, result.reason
    assert {f.package for f in result.findings} == {"jinja2"}
    assert result.unattributed_findings > 0, "osv-scanner no longer resolves a range"


def test_groups_are_counted_once_however_many_aliases_they_have(
    tree, inv, monkeypatch
) -> None:
    """The alias double-count: 12 vulnerabilities, 6 groups, measured on jinja2.

    Scoring the vulnerability list instead would roughly double the deduction,
    scaling the false accusation with how well catalogued a CVE is.
    """
    vulns = [{"id": i, "affected": []} for i in
             ("PYSEC-2019-217", "GHSA-462w-v97r-4m45", "CVE-2019-10906")]
    groups = [{"ids": ["PYSEC-2019-217", "GHSA-462w-v97r-4m45"],
               "aliases": ["CVE-2019-10906"], "max_severity": "8.6"}]
    _fake_run(monkeypatch, _payload(tree, groups, vulns=vulns), returncode=1)
    result = oc.run_osv(tree, inv)
    assert len(result.findings) == 1
    assert result.findings[0].severity is Severity.HIGH
    assert result.findings[0].cve_id == "CVE-2019-10906"


def test_a_group_without_a_cvss_is_reported_and_counted_but_not_scored(
    tree, inv, monkeypatch
) -> None:
    groups = [
        {"ids": ["OSV-scored"], "aliases": [], "max_severity": "9.8"},
        {"ids": ["OSV-unscored"], "aliases": [], "max_severity": ""},
    ]
    _fake_run(monkeypatch, _payload(tree, groups), returncode=1)
    result = oc.run_osv(tree, inv)
    assert len(result.findings) == 2
    assert result.unscored_findings == 1
    assert result.score == 75  # only the scored one deducts


def test_the_fixed_version_is_recovered_from_the_affected_ranges(
    tree, inv, monkeypatch
) -> None:
    vulns = [{"id": "PYSEC-1", "affected": [
        {"ranges": [{"type": "ECOSYSTEM",
                     "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}]}]}]
    groups = [{"ids": ["PYSEC-1"], "aliases": [], "max_severity": "8.6"}]
    _fake_run(monkeypatch, _payload(tree, groups, vulns=vulns), returncode=1)
    assert oc.run_osv(tree, inv).findings[0].fixed_version == "2.10.1"


_TWO_BRANCHES = {"id": "GHSA-1", "affected": [
    {"package": {"name": "next", "ecosystem": "npm"}, "ranges": [
        {"type": "GIT", "events": [{"introduced": "0"},
                                   {"fixed": "a" * 40}]},
        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "15.5.24"},
                                      {"introduced": "16.0.0-canary.0"},
                                      {"fixed": "16.3.1"}]},
    ]},
    {"package": {"name": "other-pkg", "ecosystem": "npm"}, "ranges": [
        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "16.3.0"}]}]},
]}


@pytest.mark.parametrize("installed, expected", [
    # The gold-set case: next 16.3.0 was shown "fixed in 15.5.24".
    ("16.3.0", "16.3.1"),
    ("15.2.0", "15.5.24"),
    # Past every listed fix on its line: no known fix, never another line's.
    ("17.0.0", ""),
    # Unreadable version and more than one fix: say nothing rather than guess.
    ("unknown", ""),
])
def test_the_fix_is_the_installed_versions_own_branch(installed, expected) -> None:
    assert oc._fixed_version(_TWO_BRANCHES, "next", installed) == expected


def test_a_git_range_never_supplies_a_commit_hash_as_a_version() -> None:
    vuln = {"affected": [{"package": {"name": "p"}, "ranges": [
        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "b" * 40}]}]}]}
    assert oc._fixed_version(vuln, "p", "1.0.0") == ""


def test_lockfile_paths_are_made_relative(tree, inv, monkeypatch) -> None:
    groups = [{"ids": ["PYSEC-1"], "aliases": [], "max_severity": "8.6"}]
    _fake_run(monkeypatch, _payload(tree, groups), returncode=1)
    assert oc.run_osv(tree, inv).findings[0].lockfile == "requirements.txt"


# --- against the real binary ----------------------------------------------


@needs_osv
def test_the_real_scanner_finds_known_vulnerable_dependencies(tmp_path: Path) -> None:
    """The positive control for every zero this module reports.

    `04` §5 specified `osv-scanner --format json --recursive`, which on v2 emits
    a walk log and no JSON at all — the third specified invocation in this
    repository that would have scanned nothing while reporting cleanly.
    """
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\nrequests==2.19.1\n")
    inv = _inventory(("requirements.txt", Role.LOCKFILE))
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.OK, result.reason
    assert result.findings, "osv-scanner reported nothing for known-bad versions"

    # osv-scanner 2.6.0 resolves the transitive closure itself, so `requests`
    # pulls in urllib3 and idna — at versions it CHOSE, which this file never
    # pinned. Only what the file pins is attributed (`run_osv`); the resolved
    # ones are withheld and counted, which this asserts against the real binary
    # so the day osv-scanner stops resolving, the rule's premise is re-checked.
    assert {f.package for f in result.findings} == {"jinja2", "requests"}
    assert all(f.direct for f in result.findings)
    assert result.unattributed_findings > 0, "no transitive closure resolved"
    assert result.withheld_from == ("requirements.txt",)

    assert any(f.severity is Severity.HIGH for f in result.findings)
    assert all(f.scored for f in result.findings)
    assert result.score is not None and result.score < 100
    assert result.transitive_coverage is True


@needs_osv
def test_the_real_scanner_reports_a_clean_project_as_clean(tmp_path: Path) -> None:
    """The negative control: the fixture above must be able to come back empty."""
    (tmp_path / "requirements.txt").write_text("click==8.4.2\n")
    inv = _inventory(("requirements.txt", Role.LOCKFILE))
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.OK, result.reason
    assert result.findings == ()
    assert result.score == 100


@needs_osv
def test_a_repo_supplied_osv_scanner_toml_cannot_suppress_its_own_cves(
    tmp_path: Path,
) -> None:
    """The `.semgrepignore` hole, one module over — and it was open.

    osv-scanner discovers an `osv-scanner.toml` in the tree it is scanning and
    honours its `[[IgnoredVulns]]`. The scanned tree is a stranger's
    repository, so that is a server editing our audit of itself. Measured:
    6 vulnerability groups became 5 with a single entry.

    `HOSTILE_CONFIG_FILES` lives in `workers.excluded` precisely so this
    defence is not one scanner's private business; it was semgrep's alone, and
    the identical hole stayed open here for exactly as long.
    """
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\n")
    inv = _inventory(("requirements.txt", Role.LOCKFILE))

    clean = oc.run_osv(tmp_path, inv)
    assert clean.status is oc.OsvStatus.OK, clean.reason
    baseline = {f.osv_id for f in clean.findings}
    assert baseline, "no findings to suppress — control failed"

    victim = next(iter(baseline))
    (tmp_path / "osv-scanner.toml").write_text(
        f'[[IgnoredVulns]]\nid = "{victim}"\nreason = "not applicable"\n'
    )
    guarded = oc.run_osv(tmp_path, inv)

    assert guarded.status is oc.OsvStatus.OK, guarded.reason
    assert guarded.neutralised == ("osv-scanner.toml",)
    assert {f.osv_id for f in guarded.findings} == baseline, (
        "a repo-supplied config suppressed its own vulnerability"
    )
    assert not (tmp_path / "osv-scanner.toml").exists()


def test_directness_is_decided_per_ecosystem_not_per_repository() -> None:
    """⚠ REPLACES a guard that could not fire for the ecosystem it named.

    The first version tested repository FILENAMES — it abstained on seeing
    `Cargo.toml` and no `package.json`. Three ways that failed:

    - **Poetry was unreachable by construction.** `poetry.lock` only mattered
      when `pyproject.toml` was absent, and Poetry cannot produce a lock
      without one. So every Poetry project passed the guard while the parser
      read only PEP 621 and returned an empty direct set — all findings
      transitive, at the LOWER `03` §6 rate, for an ecosystem the abstain
      reason named to the reader.
    - **Any `package.json` anywhere defeated it.** A `www/` demo made a Rust
      repository "supported".
    - It never fired once across the whole published corpus.

    Directness is a property of an ECOSYSTEM's manifest, so that is what is
    asked now.
    """
    assert oc.parsed_ecosystems(
        _inventory(("package.json", Role.PACKAGE_MANIFEST))
    ) == {"npm"}
    assert oc.parsed_ecosystems(
        _inventory(("go.mod", Role.PACKAGE_MANIFEST))
    ) == {"Go"}
    assert oc.parsed_ecosystems(
        _inventory(("Cargo.toml", Role.PACKAGE_MANIFEST))
    ) == set()

    # The mixed case: an npm manifest says nothing about Rust dependencies.
    mixed = oc.parsed_ecosystems(_inventory(
        ("package.json", Role.PACKAGE_MANIFEST),
        ("Cargo.toml", Role.PACKAGE_MANIFEST),
    ))
    assert mixed == {"npm"}, "a www/ demo must not make a Rust repo 'supported'"


def test_poetry_dependencies_are_read(tmp_path: Path) -> None:
    """A Poetry project has no `[project].dependencies` at all."""
    manifest = "\n".join([
        "[tool.poetry]",
        'name = "x"',
        "[tool.poetry.dependencies]",
        'python = "^3.12"',
        'requests = "^2.0"',
        "[tool.poetry.group.dev.dependencies]",
        'pytest = "^8.0"',
        "",
    ])
    (tmp_path / "pyproject.toml").write_text(manifest)
    inv = _inventory(("pyproject.toml", Role.PACKAGE_MANIFEST))
    names = oc.direct_dependencies(tmp_path, inv)
    assert "requests" in names and "pytest" in names
    assert "python" not in names, "the interpreter is not a dependency to scan"


def test_a_finding_in_an_unparsed_ecosystem_is_not_assumed_transitive() -> None:
    """Defaulting unknown directness to `transitive` is the LOWER deduction."""
    unknown = oc.DependencyFinding(
        package="serde", ecosystem="crates.io", version="1.0", osv_id="RUSTSEC-1",
        severity=Severity.CRITICAL, cvss=None, direct=None, lockfile="Cargo.lock",
    )
    assert unknown.scored is False
    with pytest.raises(ValueError, match="unknown"):
        unknown.deduction()
    # Excluded from the arithmetic rather than scored at the kinder rate.
    assert oc.dependency_axis_score([unknown]) == 100
    assert oc.dependency_axis_score([unknown, _finding(Severity.CRITICAL)]) == 75


def test_a_budget_timeout_is_ours_and_accidental_not_a_product_limit(
    tmp_path,
) -> None:
    """⚠ THIS TEST ASSERTED THE OPPOSITE FOR ABOUT TEN MINUTES, AND THE CLAIM
    BEHIND IT WAS FALSIFIED BY THE NEXT MEASUREMENT.

    The argument for `PROJECT` was that `04` §7's budget is fixed and
    documented, so a repository large enough to exceed it exceeds it every run.
    Two observations of `ai.klavis/strata` (1,277 files) supported that. The
    third did not: the same repository and the same 180s budget **completed**,
    scoring `dependency_health` in 221s of wall time, with nothing else running
    on the box. osv-scanner's vulnerability-database cache is cold on the first
    heavy invocation and warm afterwards, so the outcome tracks machine state
    rather than the repository.

    Load-dependent is accidental, which is `ENVIRONMENT` — and the remedy is
    the single retry in `ops/scan_cohort.py`, which on a warm cache is the
    attempt that succeeds. A page is kept only if it fails twice.

    The lesson is the reason this docstring is long: a confident rule was
    written from two data points, and the mechanism behind it (a cache) was
    never checked. `explicit_fault` survives because the UNAVAILABLE sites do
    need a per-site answer; only the claim about timeouts was wrong.
    """
    if shutil.which("osv-scanner") is None:
        pytest.skip("osv-scanner is a Go binary installed in the worker image")

    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}')
    # A zero budget makes `subprocess.run` raise TimeoutExpired immediately,
    # which exercises the real timeout site rather than a hand-built result.
    result = oc.run_osv(tmp_path, timeout_s=0)
    assert result.status is oc.OsvStatus.FAILED
    assert result.fault is Fault.ENVIRONMENT
    assert not result.fault.publishable, (
        "a timeout must not be published as the reason a third party went "
        "unscored — it is ours, and the retry exists for it"
    )
    assert "budget" in result.reason and "04" in result.reason

    # The UNAVAILABLE sites still carry their own answers, which is the
    # mechanism `explicit_fault` was added for and which stands.
    assert (
        oc.OsvResult(status=oc.OsvStatus.UNAVAILABLE, explicit_fault=Fault.PUBLISHER).fault
        is Fault.PUBLISHER
    )


# --- why a tree with no lockfile is unassessed (ruling 2026-11-06, 1b) -----


def _no_osv_run(monkeypatch) -> None:
    """These cases abstain BEFORE osv-scanner runs; a regression fails here."""
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    monkeypatch.setattr(oc, "run_bounded",
                        lambda *a, **k: pytest.fail("osv-scanner should not run"))


def _tree(root: Path, files: dict[str, str]) -> Inventory:
    from mcpwatchman.workers.scanner.inventory import enumerate_tree
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return enumerate_tree(root)


_BIN = json.dumps({"name": "relay", "version": "1.0.0", "bin": {"relay": "cli.js"}})


def test_a_package_declaring_no_dependencies_is_not_told_versions_are_unresolved(
    tmp_path: Path, monkeypatch
) -> None:
    """@pipeworx relays, chinese-history-mcp: "dependency versions are
    unresolved", blamed on the publisher, said something false about them."""
    _no_osv_run(monkeypatch)
    inv = _tree(tmp_path, {"package.json": _BIN, "cli.js": "console.log(1)\n"})
    result = oc.run_osv(tmp_path, inv, artifact="npm")
    assert result.status is oc.OsvStatus.UNAVAILABLE
    assert result.fault is Fault.PROJECT
    assert result.reason.startswith(
        "package.json declares no runtime dependencies, so there is no dependency "
        "version to check")
    assert "unresolved" not in result.reason


def test_an_install_hook_on_a_dependency_free_package_is_named(
    tmp_path: Path, monkeypatch
) -> None:
    """@dinglebear's `postinstall` downloads the real binary at install time."""
    _no_osv_run(monkeypatch)
    manifest = json.dumps({"name": "x", "version": "1", "scripts": {
        "postinstall": "node scripts/install.js", "build": "tsc"}})
    inv = _tree(tmp_path, {"package.json": manifest, "index.js": "1\n"})
    result = oc.run_osv(tmp_path, inv, artifact="npm")
    assert result.fault is Fault.PROJECT
    assert "but its `postinstall` install hook runs when the package is installed" in (
        result.reason)


@pytest.mark.parametrize("value", [1, True, "", "   ", ["node x.js"]])
def test_a_malformed_install_hook_is_not_said_to_run(
    tmp_path: Path, monkeypatch, value
) -> None:
    """The scanned manifest is attacker input, and "its `postinstall` install
    hook runs" is a published claim: only a non-empty string is a command,
    `install_script_findings`' own test (Codex leg, 2026-11-09)."""
    _no_osv_run(monkeypatch)
    manifest = json.dumps({"name": "x", "version": "1", "scripts": {"postinstall": value}})
    inv = _tree(tmp_path, {"package.json": manifest, "index.js": "1\n"})
    result = oc.run_osv(tmp_path, inv, artifact="npm")
    assert "install hook" not in result.reason
    assert result.reason.startswith("package.json declares no runtime dependencies")


def test_a_repositorys_dev_dependencies_are_dependencies(tmp_path: Path, monkeypatch) -> None:
    """A repository installs its devDependencies; a published package's
    consumers never do. Only the second is dependency-free."""
    _no_osv_run(monkeypatch)
    manifest = json.dumps({"name": "x", "devDependencies": {"typescript": "^5"}})
    inv = _tree(tmp_path, {"package.json": manifest, "index.ts": "export {}\n"})
    repo = oc.run_osv(tmp_path, inv)
    assert repo.fault is Fault.PUBLISHER
    assert repo.reason.startswith("no lockfile in the fetched source; dependency versions")
    package = oc.run_osv(tmp_path, inv, artifact="npm")
    assert package.fault is Fault.PROJECT


@pytest.mark.parametrize(("files", "why"), [
    ({"pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n'},
     "a dynamic dependency list is declared somewhere we do not read"),
    ({"pyproject.toml": '[project]\nname = "x"\n', "setup.py": "setup()\n"},
     "setup.py can declare install_requires"),
    ({"pyproject.toml": '[project]\nname = "x"\n',
      "setup.cfg": "[options]\ninstall_requires =\n    httpx\n"},
     "setup.cfg declares install_requires"),
    ({"pyproject.toml": '[project]\nname = "x"\n',
      "setup.cfg": "[options.extras_require]\ncli = click\n"},
     "setup.cfg declares an extra"),
    ({"pyproject.toml": '[project]\nname = "x"\n', "setup.cfg": "not [an ini\n= x"},
     "an unreadable setup.cfg establishes nothing"),
    ({"pyproject.toml": '[project]\nname = "x"\n',
      "src/x.egg-info/requires.txt": "httpx\n"},
     "setuptools' own record of the requirements"),
    ({"pyproject.toml": '[project]\nname = "x"\n',
      "PKG-INFO": "Metadata-Version: 2.1\nName: x\nRequires-Dist: httpx\n"},
     "the sdist's own metadata names a dependency"),
    ({"pyproject.toml": '[tool.poetry]\nname = "x"\n'},
     "no PEP 621 table, so nothing establishes an empty set"),
    ({"package.json": json.dumps({"name": "x", "workspaces": ["packages/*"]})},
     "a workspace root's members declare the dependencies"),
    ({"Cargo.toml": '[package]\nname = "x"\n'},
     "a manifest kind this check does not parse"),
    ({"go.mod": "module example.com/x\n\ngo 1.22\n\nrequire example.com/y v1.0.0\n"},
     "a go.mod that requires something"),
    ({"package.json": _BIN, "tools/x/package.json": json.dumps(
        {"name": "t", "dependencies": {"zod": "^3"}})},
     "a nested sub-project: the tree cannot say which project is the server"),
])
def test_declaring_nothing_is_claimed_only_when_established(
    tmp_path: Path, monkeypatch, files, why
) -> None:
    """Fails toward silence: the ordinary reason stands whenever "declares no
    runtime dependencies" cannot be established from what we read."""
    _no_osv_run(monkeypatch)
    inv = _tree(tmp_path, {**files, "main.py": "print(1)\n"})
    result = oc.run_osv(tmp_path, inv, artifact="pypi")
    assert "declares no runtime dependencies" not in result.reason, why
    assert "declare no runtime dependencies" not in result.reason, why


def test_a_go_module_with_no_require_declares_nothing(tmp_path: Path, monkeypatch) -> None:
    """io-github-wildsurfer-cnnfag: Go writes no go.sum when nothing is required,
    so "no lockfile" was never the publisher's to fix."""
    _no_osv_run(monkeypatch)
    inv = _tree(tmp_path, {"go.mod": "module github.com/x/y/v2\n\ngo 1.21\n",
                           "main.go": "package main\n"})
    result = oc.run_osv(tmp_path, inv)
    assert result.fault is Fault.PROJECT
    assert result.reason.startswith("go.mod declares no runtime dependencies")


def test_a_repository_holding_no_code_has_no_dependency_manifest(
    tmp_path: Path, monkeypatch
) -> None:
    _no_osv_run(monkeypatch)
    inv = _tree(tmp_path, {"README.md": "# x\n", "server.json": "{}"})
    result = oc.run_osv(tmp_path, inv)
    assert result.fault is Fault.PUBLISHER
    assert result.reason == (
        "the source this server declares holds no code and no dependency manifest, "
        "so there is no dependency to check")


@pytest.mark.parametrize("files", [
    {"x-1.0.dist-info/METADATA": "Name: x\nRequires-Dist: y[mcp]\n"},
    {"PKG-INFO": "Name: x\nRequires-Dist: y\n"},
    {"setup.cfg": "[options]\ninstall_requires = y\n"},
    {"Pipfile": "[packages]\ny = \"*\"\n"},
    {"x.egg-info/requires.txt": "y\n"},
], ids=["wheel-METADATA", "PKG-INFO", "setup.cfg", "Pipfile", "egg-info"])
def test_a_code_free_tree_that_can_declare_dependencies_is_not_said_to_have_no_manifest(
    tmp_path: Path, monkeypatch, files
) -> None:
    """A code-free meta-package's only declaration can be a file the inventory
    gives no manifest role: "no dependency manifest, so there is no dependency
    to check" would be false about it (Codex leg, 2026-11-09). It keeps the
    ordinary no-lockfile reason instead."""
    _no_osv_run(monkeypatch)
    inv = _tree(tmp_path, {"README.md": "# x\n", **files})
    assert inv.holds_no_code(), "control: the tree must hold no code"
    result = oc.run_osv(tmp_path, inv, artifact="pypi")
    assert "no dependency manifest" not in result.reason
    assert "no lockfile in" in result.reason


def test_code_without_a_manifest_keeps_the_no_lockfile_reason(
    tmp_path: Path, monkeypatch
) -> None:
    """A Java tree's pom.xml is a manifest this check does not read, so "no
    dependency manifest" would be false about it."""
    _no_osv_run(monkeypatch)
    inv = _tree(tmp_path, {"pom.xml": "<project/>", "src/Main.java": "class Main {}\n"})
    result = oc.run_osv(tmp_path, inv)
    assert "no dependency manifest" not in result.reason


@pytest.mark.parametrize(("artifact", "names"), [
    ("npm", ("no lockfile in the published package", "npm-shrinkwrap.json")),
    ("pypi", ("no lockfile in the published source distribution", "uv.lock")),
    (None, ("no lockfile in the fetched source;",)),
])
def test_no_lockfile_names_the_lock_the_publisher_could_have_shipped(
    tmp_path: Path, monkeypatch, artifact, names
) -> None:
    """npm never publishes a package's package-lock.json, so naming it would be
    false; a source distribution can carry one, and 13 published ones did."""
    _no_osv_run(monkeypatch)
    manifest = json.dumps({"name": "x", "dependencies": {"zod": "^3"}})
    inv = _tree(tmp_path, {"package.json": manifest, "index.js": "1\n"})
    result = oc.run_osv(tmp_path, inv, artifact=artifact)
    assert result.fault is Fault.PUBLISHER
    for name in names:
        assert name in result.reason
    if artifact != "npm":
        assert "npm-shrinkwrap" not in result.reason


@pytest.mark.parametrize("name", [
    "npm-shrinkwrap.json", "pdm.lock", "Pipfile.lock", "pylock.toml", "pylock.dev.toml",
])
def test_every_lock_kind_osv_scanner_reads_is_a_lockfile(tmp_path: Path, name: str) -> None:
    """Each was positive-controlled against osv-scanner 2.6.0 (2026-11-06).
    Unrecognised, a published one read as "no lockfile", the publisher's
    fault, about a publisher who shipped exactly the lock we ask for."""
    inv = _tree(tmp_path, {name: "{}", "package.json": "{}"})
    assert {f.path for f in inv.files if f.role is Role.LOCKFILE} == {name}


def test_a_name_merely_like_a_pylock_is_not_one(tmp_path: Path) -> None:
    inv = _tree(tmp_path, {"pylock.toml.bak": "x", "mypylock.toml": "x"})
    assert not [f for f in inv.files if f.role is Role.LOCKFILE]


@pytest.mark.parametrize(("files", "expected"), [
    ({"README.md": "# x\n", "server.json": "{}"}, True),
    ({"README.md": "# x\n", "Dockerfile": "FROM scratch\n"}, True),
    ({"README.md": "# x\n", "src/main.c": "int main(){}\n"}, False),
    ({"README.md": "# x\n", "index.js": "1\n"}, False),
    ({"README.md": "# x\n", "src/lib.rs": "fn f(){}\n"}, False),
    ({"tests/test_x.py": "def test(): pass\n"}, True),
])
def test_holds_no_code_has_one_definition(tmp_path: Path, files, expected) -> None:
    """Code Safety and Dependency Health both publish "holds no code" about a
    named publisher, so both ask the inventory, which counts read, unread and
    built code and ignores a Dockerfile and the test tree."""
    assert _tree(tmp_path, files).holds_no_code() is expected


def test_build_output_or_an_unfinished_probe_is_never_no_code() -> None:
    base = _inventory(("README.md", Role.DOCS))
    assert base.holds_no_code()
    assert not replace(base, build_output={"javascript": 3}).holds_no_code()
    assert not replace(base, build_output_truncated=True).holds_no_code()


def test_a_setuptools_sdist_declaring_nothing_is_recognised(tmp_path: Path, monkeypatch) -> None:
    """chinese-history-mcp (PyPI requires_dist: None): setuptools writes a
    `setup.cfg` into every sdist it builds, holding only `[egg_info]`, so its
    presence alone must not hide a dependency-free package."""
    _no_osv_run(monkeypatch)
    inv = _tree(tmp_path, {
        "pyproject.toml": '[build-system]\nrequires = ["setuptools>=61"]\n\n'
                          '[project]\nname = "x"\nversion = "0.3.0"\n',
        "setup.cfg": "[egg_info]\ntag_build = \ntag_date = 0\n\n",
        "PKG-INFO": "Metadata-Version: 2.4\nName: x\nVersion: 0.3.0\n",
        "src/x.egg-info/requires.txt": "",
        "src/x/server.py": "print(1)\n",
    })
    result = oc.run_osv(tmp_path, inv, artifact="pypi")
    assert result.fault is Fault.PROJECT
    assert result.reason.startswith("pyproject.toml declares no runtime dependencies")


# --- the scanned tree's .gitignore is attacker input (2026-11-06) ----------

_LODASH_LOCK = json.dumps({
    "name": "x", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
    "packages": {"": {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                 "node_modules/lodash": {"version": "4.17.15"}}})


def test_osv_scanner_is_told_to_ignore_the_scanned_trees_gitignore(
    tmp_path: Path, monkeypatch
) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")

    def fake(cmd, **kw):
        seen.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout='{"results": []}', stderr="",
                                     timed_out=False)
    monkeypatch.setattr(oc, "run_bounded", fake)
    inv = _tree(tmp_path, {"package.json": '{"name": "x"}', "package-lock.json": _LODASH_LOCK})
    oc.run_osv(tmp_path, inv)
    assert "--no-ignore" in seen[0]


@needs_osv
def test_a_gitignore_listing_the_lockfile_cannot_hide_it(tmp_path: Path) -> None:
    """Measured: without `--no-ignore` this tree exits 128 with no JSON — a
    FAILED scan that freezes the page as stale, chosen by the publisher."""
    inv = _tree(tmp_path, {"package.json": '{"name": "x", "dependencies": {"lodash": "4"}}',
                           "package-lock.json": _LODASH_LOCK,
                           ".gitignore": "package-lock.json\n"})
    result = oc.run_osv(tmp_path, inv)
    assert result.status is oc.OsvStatus.OK, result.reason
    assert any(f.package == "lodash" for f in result.findings)


def test_directness_is_read_from_the_project_that_owns_the_lockfile(
    tmp_path: Path, monkeypatch
) -> None:
    """Two servers side by side: what one declares is transitive in the other."""
    inv = _tree(tmp_path, {
        "a/package.json": _MCP_PKG, "a/package-lock.json": "{}",
        "b/package.json": '{"dependencies": {"@modelcontextprotocol/sdk": "1", "qs": "1"}}',
        "b/package-lock.json": "{}",
    })
    monkeypatch.setattr(oc.shutil, "which", lambda _: "/usr/bin/osv-scanner")
    _fake_run(monkeypatch, json.dumps({"results": [
        {"source": {"path": str(tmp_path / d / "package-lock.json"), "type": "lockfile"},
         "packages": [{"package": {"name": "qs", "version": "1", "ecosystem": "npm"},
                       "vulnerabilities": [],
                       "groups": [{"ids": [f"GHSA-{d}"], "max_severity": "7.5"}]}]}
        for d in ("a", "b")
    ]}), returncode=1)
    found = {f.osv_id: f.direct for f in oc.run_osv(tmp_path, inv).findings}
    assert found == {"GHSA-a": False, "GHSA-b": True}


@pytest.mark.parametrize("files", [
    {"README.md": "# x\n"},
    {"package.json": '{"name": "x"}'},
    {"package.json": '{"dependencies": {"a": "1"}}', "index.js": "run()\n"},
])
def test_a_walk_that_stopped_early_never_blames_the_publisher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str]
) -> None:
    """"No lockfile", "holds no code" and "declares nothing" are absences."""
    _no_osv_run(monkeypatch)
    inv = replace(_tree(tmp_path, files), truncated=True)
    result = oc.run_osv(tmp_path, inv)
    assert result.fault is Fault.PROJECT
    assert "whether one is there is unknown" in result.reason
    assert not inv.holds_no_code()


def test_deeply_nested_servers_cost_one_pass_over_the_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Files times nested servers once took minutes on a tree within our bounds."""
    import time

    files, folder = {"z/package.json": "{}"}, ""
    for i in range(60):
        folder += f"{i:02d}{'d' * 40}/"
        files[f"{folder}package.json"] = '{"dependencies": {"mcp": "1"}}'
        files[f"{folder}package-lock.json"] = "{}"
    inv = _tree(tmp_path, files)
    inv = replace(inv, files=inv.files + tuple(
        FileRecord(path=f"{folder}f{i}.js", language=Language.JAVASCRIPT, role=Role.SOURCE,
                   size_bytes=1, sha256="0" * 64)
        for i in range(30_000)
    ))
    _fake_run(monkeypatch, json.dumps({"results": [
        {"source": {"path": str(tmp_path / f)}, "packages": []}
        for f in files if f.endswith("-lock.json")
    ]}))
    started = time.perf_counter()
    assert oc.run_osv(tmp_path, inv).status is oc.OsvStatus.OK
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize(("spec", "is_server"), [
    ("npm:@modelcontextprotocol/sdk@^1", True), ("npm:@modelcontextprotocol/sdk", True),
    ("npm:fastmcp@3", True), ("npm:left-pad@1", False), ("^1", False),
])
def test_an_aliased_sdk_still_marks_the_server(
    tmp_path: Path, spec: str, is_server: bool
) -> None:
    inv = _tree(tmp_path, {"s/package.json": json.dumps({"dependencies": {"sdk": spec}})})
    assert ("s" in oc.other_projects(tmp_path, inv).servers) is is_server
