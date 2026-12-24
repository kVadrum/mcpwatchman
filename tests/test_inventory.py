"""File enumeration invariants (`04-scanner-design.md` §3).

The tree under test is **attacker-controlled** — freshly fetched from a public
registry — so most of these pin refusals rather than features: what the walk
must not follow, must not open, and must not silently omit.
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from pathlib import Path
from unittest import mock

import pytest

from mcpwatchman.workers.scanner import inventory
from mcpwatchman.workers.scanner.inventory import (
    LARGE_FILE_BYTES,
    Inventory,
    Language,
    Role,
    enumerate_tree,
    load_toml,
    read_text,
)


@pytest.fixture
def tree(tmp_path):
    """A small, realistic server tree."""
    (tmp_path / "index.js").write_text("console.log(1)")
    (tmp_path / "server.json").write_text('{"name":"x"}')
    (tmp_path / "README.md").write_text("# x")
    (tmp_path / "LICENSE").write_text("MIT")
    (tmp_path / "package.json").write_text('{"bin":{"srv":"index.js"},"main":"index.js"}')
    (tmp_path / "package-lock.json").write_text("{}")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text("assert 1")
    return tmp_path


# --- refusals: the tree is hostile ---------------------------------------


def test_symlinks_are_recorded_as_skipped_never_followed(tmp_path):
    """Following one reads the host filesystem. It is counted, not silently
    dropped — a silent skip is indistinguishable from an empty directory."""
    (tmp_path / "real.js").write_text("ok")
    (tmp_path / "escape").symlink_to("/etc/passwd")
    (tmp_path / "dir-escape").symlink_to("/etc")
    inv = enumerate_tree(tmp_path)
    assert [f.path for f in inv.files] == ["real.js"]
    assert inv.skipped.get("symlink") == 2


def test_non_regular_files_are_skipped_without_being_opened(tmp_path):
    """A FIFO blocks forever on open. `is_file()` is False for it, and that
    check must come before anything that reads."""
    (tmp_path / "real.js").write_text("ok")
    os.mkfifo(tmp_path / "pipe")
    inv = enumerate_tree(tmp_path)  # must return, not hang
    assert [f.path for f in inv.files] == ["real.js"]
    assert inv.skipped.get("not a regular file") == 1


def test_excluded_directories_are_omitted_but_not_counted_as_skipped(tmp_path):
    """Policy exclusion, not failure. Counting `node_modules` as 'skipped' would
    make a healthy tree look damaged in the report."""
    (tmp_path / "index.js").write_text("ok")
    for d in ("node_modules", ".git", "dist"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "junk.js").write_text("x" * 100)
    inv = enumerate_tree(tmp_path)
    assert [f.path for f in inv.files] == ["index.js"]
    assert inv.skipped == {}


def test_recorded_paths_are_relative_and_posix(tree):
    """An absolute path in the evidence trail leaks the worker's scratch layout
    and does not identify a file inside the artifact."""
    for f in enumerate_tree(tree).files:
        assert not f.path.startswith("/")
        assert "\\" not in f.path


def test_dotfiles_ARE_enumerated(tmp_path):
    """Pinned because it is the opposite of shell-glob behaviour and therefore
    easy to assume wrong: `Path.rglob('*')` includes hidden entries. Dotfiles
    are where CI workflows, `.npmrc` and the `.mcp.json` manifest live, so
    skipping them would blind several checks at once."""
    (tmp_path / ".mcp.json").write_text("{}")
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "workflows").mkdir()
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("on: push")
    inv = enumerate_tree(tmp_path)
    paths = {f.path for f in inv.files}
    assert ".mcp.json" in paths
    assert ".github/workflows/ci.yml" in paths


# --- the MCP manifest -----------------------------------------------------


@pytest.mark.parametrize("name", ["server.json", "mcp.json", ".mcp.json"])
def test_the_mcp_manifest_is_found_under_each_conventional_name(tmp_path, name):
    """`04` §3 — the file saying what the server CLAIMS to do. auth_check and
    transparency_check both consume it."""
    (tmp_path / name).write_text('{"tools":[]}')
    inv = enumerate_tree(tmp_path)
    assert inv.mcp_manifest is not None
    assert inv.mcp_manifest.path == name
    assert inv.mcp_manifest.role is Role.MCP_MANIFEST


def test_absent_manifest_is_None_not_an_empty_record(tmp_path):
    (tmp_path / "index.js").write_text("ok")
    assert enumerate_tree(tmp_path).mcp_manifest is None


# --- entry points ---------------------------------------------------------


def test_entry_points_come_from_package_json_and_pyproject(tmp_path):
    (tmp_path / "package.json").write_text('{"bin":{"srv":"cli.js"},"main":"index.js"}')
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="x"\nversion="1"\n[project.scripts]\nsrv="pkg.cli:main"\n'
    )
    eps = enumerate_tree(tmp_path).entry_points
    assert "cli.js" in eps and "index.js" in eps and "pkg.cli:main" in eps


@pytest.mark.parametrize(
    "content", ["not json at all", "[]", '{"bin": 42}', '{"bin": {"a": null}}', ""]
)
def test_a_malformed_package_json_yields_no_entry_points_and_does_not_raise(
    tmp_path, content
):
    """The manifest is attacker-controlled. Failing the scan over a malformed one
    would let any publisher stop themselves being scanned."""
    (tmp_path / "package.json").write_text(content)
    assert enumerate_tree(tmp_path).entry_points == ()


def test_a_malformed_pyproject_yields_no_entry_points_and_does_not_raise(tmp_path):
    (tmp_path / "pyproject.toml").write_text("this is not = valid toml [[[")
    assert enumerate_tree(tmp_path).entry_points == ()


def test_entry_points_are_deduplicated_in_declaration_order(tmp_path):
    (tmp_path / "package.json").write_text('{"bin":{"a":"x.js","b":"x.js"},"main":"x.js"}')
    assert enumerate_tree(tmp_path).entry_points == ("x.js",)


# --- language classification ---------------------------------------------


@pytest.mark.parametrize(
    "name,expected",
    [
        ("a.py", Language.PYTHON), ("a.ts", Language.TYPESCRIPT),
        ("a.mjs", Language.JAVASCRIPT), ("a.go", Language.GO),
        ("a.rs", Language.RUST), ("a.yml", Language.YAML),
        ("a.toml", Language.TOML), ("Dockerfile", Language.DOCKERFILE),
        ("a.bin", Language.UNKNOWN),
    ],
)
def test_language_from_extension(tmp_path, name, expected):
    (tmp_path / name).write_text("x")
    assert enumerate_tree(tmp_path).files[0].language is expected


@pytest.mark.parametrize(
    "shebang,expected",
    [
        ("#!/usr/bin/env python3\n", Language.PYTHON),
        ("#!/bin/bash\n", Language.SHELL),
        ("#!/usr/bin/env node\n", Language.JAVASCRIPT),
        ("no shebang here\n", Language.UNKNOWN),
    ],
)
def test_extensionless_files_fall_back_to_the_shebang(tmp_path, shebang, expected):
    """`bin/server` with no extension is a real and common shape."""
    (tmp_path / "server").write_text(shebang + "print(1)")
    assert enumerate_tree(tmp_path).files[0].language is expected


# --- role classification --------------------------------------------------


def test_roles_are_assigned_from_name_and_location(tree):
    by_path = {f.path: f.role for f in enumerate_tree(tree).files}
    assert by_path["server.json"] is Role.MCP_MANIFEST
    assert by_path["package.json"] is Role.PACKAGE_MANIFEST
    assert by_path["package-lock.json"] is Role.LOCKFILE
    assert by_path["LICENSE"] is Role.LICENSE
    assert by_path["README.md"] is Role.DOCS
    assert by_path["src/app.py"] is Role.SOURCE
    assert by_path["tests/test_app.py"] is Role.TEST


def test_tests_are_separated_from_served_source(tmp_path):
    """`03` §3 grades what runs. A deliberately-unsafe fixture is evidence of
    testing, not of risk, so a finding there must not score like one in the
    served code."""
    (tmp_path / "app.py").write_text("x")
    (tmp_path / "test_app.py").write_text("x")
    (tmp_path / "a.test.ts").write_text("x")
    (tmp_path / "spec").mkdir()
    (tmp_path / "spec" / "thing.js").write_text("x")
    roles = {f.path: f.role for f in enumerate_tree(tmp_path).files}
    assert roles["app.py"] is Role.SOURCE
    assert roles["test_app.py"] is Role.TEST
    assert roles["a.test.ts"] is Role.TEST
    assert roles["spec/thing.js"] is Role.TEST


# --- size handling --------------------------------------------------------


def test_oversized_files_are_flagged_and_prefix_hashed(tmp_path):
    """`04` §3: flagged, not deeply inspected. The hash is then over a prefix,
    which the record says so a caller cannot mistake it for a whole-file digest."""
    big = tmp_path / "big.py"
    big.write_bytes(b"x" * (LARGE_FILE_BYTES + 5000))
    rec = enumerate_tree(tmp_path).files[0]
    assert rec.oversized and rec.size_bytes == LARGE_FILE_BYTES + 5000
    assert len(rec.sha256) == 64


def test_scannable_excludes_oversized_and_unclassifiable(tmp_path):
    (tmp_path / "ok.py").write_text("x")
    (tmp_path / "blob.bin").write_text("x")
    (tmp_path / "big.py").write_bytes(b"x" * (LARGE_FILE_BYTES + 1))
    inv = enumerate_tree(tmp_path)
    assert {f.path for f in inv.scannable} == {"ok.py"}
    assert len(inv.files) == 3  # all three are still recorded


def test_total_bytes_counts_every_recorded_file(tmp_path):
    (tmp_path / "a.py").write_bytes(b"x" * 10)
    (tmp_path / "b.py").write_bytes(b"x" * 20)
    assert enumerate_tree(tmp_path).total_bytes == 30


# --- query helpers --------------------------------------------------------


def test_by_language_and_by_role(tree):
    inv = enumerate_tree(tree)
    assert {f.path for f in inv.by_language(Language.PYTHON)} == {
        "src/app.py", "tests/test_app.py"
    }
    assert {f.path for f in inv.by_role(Role.DOCS)} == {"README.md"}


def test_an_empty_tree_is_empty_not_an_error(tmp_path):
    inv = enumerate_tree(tmp_path)
    assert inv == Inventory()


# ── v0.9.1 QA: the walk's bounds, and the manifest read's ────────────────────


def test_walk_does_not_descend_into_a_symlinked_directory(tmp_path: Path) -> None:
    """A symlink to a directory outside the tree must not be walked THROUGH.

    The old `rglob` form got this right by interpreter behaviour rather than by
    contract, and the interpreter CI runs (3.12) is not installable on the box
    this was written on. `os.walk(followlinks=False)` is a documented guarantee,
    so this test pins the property rather than the version.

    ⚠ NEGATIVE CONTROL: INCONCLUSIVE, not passing. Reverting to `sorted(rglob)`
    leaves this test green, because 3.14's `rglob` does not descend through a
    symlinked directory either. That is the whole reason the fix exists — the
    behaviour is correct on the interpreter we can measure and unverifiable on
    the one CI runs — so this is a contract pin, not a regression test, and must
    not be counted as evidence that the defect was reachable.
    """
    outside = tmp_path / "outside"
    (outside / "nested").mkdir(parents=True)
    (outside / "nested" / "host_secret.py").write_text("SECRET = 1")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "real.py").write_text("x = 1")
    (repo / "escape").symlink_to(outside)

    inv = enumerate_tree(repo)
    paths = {f.path for f in inv.files}

    assert paths == {"real.py"}
    assert not any("host_secret" in p for p in paths)
    assert inv.skipped.get("symlink") == 1


@contextlib.contextmanager
def _count_scandir():
    """Count `os.scandir` CALLS and the directory ENTRIES pulled off its iterator.

    ⚠ Two different bounds need two different counters, and an earlier version of
    this helper had only the first — which is why the `os.walk` form passed the
    cap test while still materialising a whole directory:

    * CALLS separate a streaming traversal from `sorted(rglob("*"))`, which
      scandirs every directory in the tree before the first cap check (measured:
      82 calls vs 8 over a 40-directory tree).
    * ENTRIES separate entry-by-entry consumption from `os.walk`, which builds a
      directory's complete listing before yielding it. Call counts cannot see
      that difference — one wide directory is one call either way.
    """
    counts = {"calls": 0, "entries": 0}
    real = os.scandir

    def counting(path="."):  # type: ignore[no-untyped-def]
        counts["calls"] += 1
        inner = real(path)

        class _Counting:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return inner.__exit__(*exc)

            def __iter__(self):
                return self

            def __next__(self):
                entry = next(inner)
                counts["entries"] += 1
                return entry

        return _Counting()

    with mock.patch.object(os, "scandir", counting):
        yield counts


def test_cap_stops_the_traversal_between_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`MAX_FILES` must stop the TRAVERSAL, not only truncate the record list.

    Negative control for `sorted(root.rglob("*"))`, which enumerates the whole
    tree before the first cap check can run.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    for i in range(40):
        d = repo / f"d{i:02d}"
        d.mkdir()
        (d / "a.py").write_text("x = 1")

    monkeypatch.setattr(inventory, "MAX_FILES", 5)

    with _count_scandir() as counts:
        inv = enumerate_tree(repo)

    assert inv.truncated is True
    # Positive control: the instrument ran. Without it the assertion below also
    # passes on a probe that was never invoked — which is how the first version
    # of this test passed on the broken code.
    assert counts["calls"], "os.scandir was never called — the probe did not run"
    assert counts["calls"] < 20, (
        f"traversal did not stop at the cap: {counts['calls']} scandir calls over "
        f"a 40-directory tree (bounded is ~2, eager rglob is ~82)"
    )


def test_cap_stops_the_traversal_WITHIN_one_wide_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cap must bite mid-directory, not only between directories.

    Negative control for `os.walk`, which materialises a directory's complete
    `filenames` list before yielding it — so one hostile directory holding
    millions of entries exhausts memory before any cap check is reached. The
    between-directories test above cannot detect this: one wide directory is a
    single `scandir` call either way.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    for i in range(200):
        (repo / f"f{i:03d}.py").write_text("x = 1")

    monkeypatch.setattr(inventory, "MAX_FILES", 10)

    with _count_scandir() as counts:
        inv = enumerate_tree(repo)

    assert inv.truncated is True
    assert len(inv.files) == 10
    assert counts["entries"], "the scandir iterator was never advanced"
    assert counts["entries"] <= 15, (
        f"consumed {counts['entries']} of 200 entries at a cap of 10 — the "
        f"directory was materialised rather than streamed"
    )


def test_skipped_entries_advance_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Entries the walk REJECTS still cost work, so they must count.

    Negative control for a cap keyed on `len(records)`: a repository of more
    than `MAX_FILES` symlinks or device nodes was traversed in full and then
    reported `truncated=False` — the bound both absent and denied.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    for i in range(50):
        (repo / f"s{i:02d}.py").symlink_to("/nonexistent")
    (repo / "real.py").write_text("x = 1")

    monkeypatch.setattr(inventory, "MAX_FILES", 5)

    with _count_scandir() as counts:
        inv = enumerate_tree(repo)

    assert inv.truncated is True, "50 symlinks past a cap of 5 reported as complete"
    assert counts["entries"] <= 10, (
        f"walked {counts['entries']} entries at a cap of 5 — skipped entries did "
        f"not advance it"
    )


def test_excluded_directory_is_pruned_not_walked(tmp_path: Path) -> None:
    """An excluded directory must cost nothing, not be walked and then discarded."""
    repo = tmp_path / "repo"
    (repo / "node_modules" / "deep").mkdir(parents=True)
    for i in range(30):
        (repo / "node_modules" / "deep" / f"v{i}.js").write_text("x")
    (repo / "index.js").write_text("x")

    with _count_scandir() as counts:
        inv = enumerate_tree(repo)

    assert [f.path for f in inv.files] == ["index.js"]
    assert counts["calls"], "os.scandir was never called — the probe did not run"
    assert counts["calls"] == 1, (
        f"descended into an excluded directory: {counts['calls']} scandir calls"
    )


def test_ordering_is_by_path_component_not_by_string(tmp_path: Path) -> None:
    """`a/b.py` sorts before `a.py`, as path-component comparison gives.

    A plain string sort inverts this, because "/" (0x2f) > "." (0x2e). Pinned
    because the streaming walk has to restore an order the global `sorted()`
    used to provide for free.
    """
    repo = tmp_path / "repo"
    (repo / "a").mkdir(parents=True)
    (repo / "a" / "b.py").write_text("x = 1")
    (repo / "a.py").write_text("x = 1")

    inv = enumerate_tree(repo)
    assert [f.path for f in inv.files] == ["a/b.py", "a.py"]


def test_oversized_manifest_degrades_to_no_entry_points(tmp_path: Path) -> None:
    """A manifest past `MANIFEST_MAX_BYTES` is not read into memory.

    `source.py`'s archive caps allow a single member far larger than this, and
    these two files are the only ones parsed whole — so their size becomes
    resident memory where every other file's does not.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    padding = "A" * (inventory.MANIFEST_MAX_BYTES + 1024)
    (repo / "package.json").write_text(
        json.dumps({"bin": {"cli": "./cli.js"}, "_pad": padding})
    )

    inv = enumerate_tree(repo)
    assert inv.entry_points == ()

    # Positive control: the same manifest under the cap DOES yield the entry
    # point, so the test above is measuring the cap and not a broken parser.
    (repo / "package.json").write_text(json.dumps({"bin": {"cli": "./cli.js"}}))
    assert enumerate_tree(repo).entry_points == ("./cli.js",)


# ── Codex leg (v0.9.2): classification and manifest-parse defects ────────────


def test_malformed_pyproject_project_table_degrades(tmp_path: Path) -> None:
    """A syntactically VALID toml whose `project` is not a table must not crash.

    `data.get("project", {}).get("scripts", {})` raised AttributeError on
    `project = "invalid"` — an attacker-controlled manifest failing the whole
    scan, which is exactly what `_entry_points`' docstring promises cannot
    happen.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('project = "invalid"\n')

    inv = enumerate_tree(repo)  # must not raise
    assert inv.entry_points == ()

    # Positive control: a well-formed table still yields its scripts, so the
    # test above is measuring the guard and not a parser that stopped working.
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "x"\n[project.scripts]\nsrv = "pkg.mod:main"\n'
    )
    assert enumerate_tree(repo).entry_points == ("pkg.mod:main",)


def test_a_test_fixture_never_becomes_the_mcp_manifest(tmp_path: Path) -> None:
    """Location beats filename: `tests/fixtures/server.json` is TEST, not manifest.

    The filename roles used to be checked first, so a crafted fixture populated
    `Inventory.mcp_manifest` and the auth and transparency checks would have
    assessed it as the server's own declaration — inverting the separation
    `_role_of` exists to draw.
    """
    repo = tmp_path / "repo"
    (repo / "tests" / "fixtures").mkdir(parents=True)
    (repo / "tests" / "fixtures" / "server.json").write_text("{}")
    (repo / "app.py").write_text("x = 1")

    inv = enumerate_tree(repo)
    fixture = next(f for f in inv.files if f.path == "tests/fixtures/server.json")

    assert fixture.role is Role.TEST
    assert inv.mcp_manifest is None

    # Positive control: a REAL manifest at the root is still found.
    (repo / "server.json").write_text("{}")
    inv2 = enumerate_tree(repo)
    assert inv2.mcp_manifest is not None
    assert inv2.mcp_manifest.path == "server.json"


def test_a_lockfile_under_a_test_tree_is_test_not_lockfile(tmp_path: Path) -> None:
    """The same inversion reaches every filename role, not just the manifest."""
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "package-lock.json").write_text("{}")
    (repo / "tests" / "README.md").write_text("# fixtures")

    roles = {f.path: f.role for f in enumerate_tree(repo).files}
    assert roles["tests/package-lock.json"] is Role.TEST
    assert roles["tests/README.md"] is Role.TEST


@pytest.mark.parametrize(
    "name",
    [
        "component.test.tsx",
        "widget.spec.jsx",
        "hook.test.mjs",
        "util.spec.cts",
        "legacy.test.js",
        "legacy.spec.ts",
    ],
)
def test_test_suffixes_cover_every_supported_js_variant(tmp_path: Path, name: str) -> None:
    """JSX and TSX test files were classified as served source.

    `component.test.tsx` does not end in `.test.ts`, so the hand-written suffix
    tuple missed every JSX/TSX variant — and a finding in a React test file
    would have scored as production risk. The tuple is now derived from the
    extension list so it cannot drift from it again.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / name).write_text("x")
    assert enumerate_tree(repo).files[0].role is Role.TEST


# ── Codex leg 2: a documentation PREFIX on a SOURCE file ────────────────────

@pytest.mark.parametrize(
    "filename", ["history.py", "news.ts", "changes.go", "security.rb", "contributing.js"]
)
def test_a_source_file_with_a_doc_name_stays_source(tmp_path, filename) -> None:
    """Widening the doc prefixes past markdown swept up ordinary source files.

    The reproduction is the filename alone — these are names real servers use
    for real modules. Classifying them DOCS did double damage: a false
    changelog 100 from a Python module, and the file dropping out of the auth
    and transport source sweeps, which read `Role.SOURCE` and nothing else.
    """
    (tmp_path / filename).write_text("def handler(request):\n    return 1\n")
    record = next(f for f in enumerate_tree(tmp_path).files if f.path == filename)
    assert record.role is Role.SOURCE


def test_a_doc_named_source_file_is_still_swept_for_auth(tmp_path) -> None:
    """The knock-on, pinned separately because it is the expensive half.

    A server whose entry point is `history.py` lost authentication detection
    entirely — not a wrong score on one sub-check, a whole detector blinded by
    a filename.
    """
    (tmp_path / "history.py").write_text(
        "from fastapi import FastAPI\n"
        "auth = HTTPBearer()\n"
        "app = FastAPI()\n"
    )
    inv = enumerate_tree(tmp_path)
    assert "history.py" in {f.path for f in inv.by_role(Role.SOURCE)}


@pytest.mark.parametrize(
    "filename", ["CHANGES.rst", "HISTORY.txt", "NEWS", "CHANGELOG.md", "SECURITY.md"]
)
def test_real_documentation_is_still_documentation(tmp_path, filename) -> None:
    """Control for the guard above: the fix it narrows must still hold.

    `CHANGES.rst` is why the prefixes were widened in the first place — a
    Python project shipping one scored changelog 0 with the evidence "no
    CHANGELOG in the fetched source".
    """
    (tmp_path / filename).write_text("# 1.0.0\n\n- first release\n")
    record = next(f for f in enumerate_tree(tmp_path).files if f.path == filename)
    assert record.role is Role.DOCS


def test_an_extensionless_script_named_like_a_doc_is_not_a_doc(tmp_path) -> None:
    """The extension test alone would miss this: `changes` has no suffix."""
    script = tmp_path / "changes"
    script.write_text("#!/usr/bin/env python3\nprint('hi')\n")
    record = next(f for f in enumerate_tree(tmp_path).files if f.path == "changes")
    assert record.role is Role.SOURCE


# --- build output: excluded, but counted -----------------------------------


def test_build_output_is_counted_but_never_recorded(tmp_path):
    """The shape of a published npm package that ships only compiled code.

    `dist/` stays excluded — nothing in it becomes a record any check reads —
    but the inventory must say it was there, or "no covered source" cannot be
    told apart from "only build output we chose not to read".
    """
    (tmp_path / "package.json").write_text('{"main":"dist/index.js"}')
    (tmp_path / "README.md").write_text("# x")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("module.exports = 1")
    (tmp_path / "dist" / "tools.js").write_text("module.exports = 2")
    (tmp_path / "dist" / "index.d.ts").write_text("export {}")
    (tmp_path / "dist" / "styles.css").write_text("a{}")

    inv = enumerate_tree(tmp_path)

    assert not any(f.path.startswith("dist/") for f in inv.files)
    assert inv.build_output == {"javascript": 2, "typescript": 1}
    assert inv.skipped == {}
    assert inv.truncated is False


def test_build_output_probe_honours_the_other_exclusions_and_symlinks(tmp_path):
    """A `node_modules` inside `dist/` is someone else's code even to a count,
    and a symlink out of `dist/` is refused exactly as the main walk refuses
    one — without appearing in `skipped`, which describes recorded content."""
    (tmp_path / "dist" / "node_modules" / "dep").mkdir(parents=True)
    (tmp_path / "dist" / "node_modules" / "dep" / "index.js").write_text("x")
    (tmp_path / "dist" / "escape").symlink_to("/etc")
    (tmp_path / "dist" / "lib").mkdir()
    (tmp_path / "dist" / "lib" / "server.js").write_text("x")

    inv = enumerate_tree(tmp_path)

    assert inv.build_output == {"javascript": 1}
    assert "symlink" not in inv.skipped


def test_build_output_probe_is_bounded_by_its_own_budget(tmp_path, monkeypatch):
    """Bounds the WORK, and on a budget separate from MAX_FILES — a large
    `dist/` must neither run unbounded nor push the main walk into reporting
    `truncated` where it did not before."""
    monkeypatch.setattr(inventory, "BUILD_OUTPUT_MAX_VISITS", 3)
    (tmp_path / "src.py").write_text("x = 1")
    (tmp_path / "build").mkdir()
    for i in range(20):
        (tmp_path / "build" / f"m{i}.js").write_text("x")

    inv = enumerate_tree(tmp_path)

    assert sum(inv.build_output.values()) == 3
    assert inv.truncated is False
    assert inv.build_output_truncated is True
    assert [f.path for f in inv.files] == ["src.py"]


def test_an_exhausted_probe_says_so_even_when_it_found_nothing(tmp_path, monkeypatch):
    """The Codex leg's case: the budget spent on entries that are not covered
    code. An empty count must then read as "stopped looking", not "none"."""
    monkeypatch.setattr(inventory, "BUILD_OUTPUT_MAX_VISITS", 3)
    # The covered file sits one level down, behind six entries at the top of
    # dist/ — out of a three-visit budget whatever order the listing comes in.
    (tmp_path / "dist" / "sub").mkdir(parents=True)
    for i in range(5):
        (tmp_path / "dist" / f"img{i}.png").write_bytes(b"x")
    (tmp_path / "dist" / "sub" / "index.js").write_text("x")

    inv = enumerate_tree(tmp_path)

    assert inv.build_output == {}
    assert inv.build_output_truncated is True


def test_an_unreadable_build_directory_leaves_the_probe_unfinished(tmp_path):
    """Unread is unknown, not empty."""
    locked = tmp_path / "dist" / "locked"
    locked.mkdir(parents=True)
    (locked / "index.js").write_text("x")
    locked.chmod(0)
    try:
        inv = enumerate_tree(tmp_path)
    finally:
        locked.chmod(0o755)
    assert inv.build_output == {}
    assert inv.build_output_truncated is True


def test_a_main_walk_cut_short_leaves_the_probe_unfinished(tmp_path, monkeypatch):
    """Whether `dist/` was queued or never reached depends on listing order;
    either way MAX_FILES stopped the walk before the probe could finish."""
    monkeypatch.setattr(inventory, "MAX_FILES", 1)
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "a.js").write_text("x")
    (tmp_path / "zz.txt").write_text("x")
    (tmp_path / "zz2.txt").write_text("x")

    inv = enumerate_tree(tmp_path)

    assert inv.truncated is True
    assert inv.build_output == {}
    assert inv.build_output_truncated is True


def test_a_finished_probe_is_not_marked_truncated(tree):
    (tree / "dist").mkdir()
    (tree / "dist" / "a.js").write_text("x")
    inv = enumerate_tree(tree)
    assert inv.build_output_truncated is False


def test_a_repository_with_source_is_unchanged_by_its_build_output(tree):
    """The records a check reads are exactly what they were before the probe."""
    before = [f.path for f in enumerate_tree(tree).files]
    (tree / "dist").mkdir()
    (tree / "dist" / "bundle.js").write_text("x")
    inv = enumerate_tree(tree)
    assert [f.path for f in inv.files] == before
    assert inv.build_output == {"javascript": 1}


@pytest.mark.parametrize(("path", "is_test"), [
    ("bin/smoke/repair.ts", True), ("ext/pi.smoke.ts", True), ("src/smoke-detector.js", False),
    ("apps/seller-entry-test.js", True), ("scripts/contract-test.mjs", True),
    ("src/latest.js", False), ("src/speed-test.py", False),
    ("src/compose-smoke.js", True), ("scripts/proof.selftest.mjs", True),
    ("src/smokescreen.ts", False), ("src/smoke.ts", False),
])
def test_smoke_and_self_tests_are_test_code(path: str, is_test: bool) -> None:
    """`ai.cotal/cotal` was charged for 40 findings in its smoke tests."""
    from mcpwatchman.workers.scanner.inventory import is_test_path

    assert is_test_path(path) is is_test


def test_a_symlink_loop_reads_as_empty(tmp_path: Path) -> None:
    """Python 3.12 raises RuntimeError here, which escaped the whole scan."""
    (tmp_path / "package.json").symlink_to("package.json")
    assert read_text(tmp_path, "package.json") == ""


@pytest.mark.parametrize("text", [
    "a" + ".a" * 5000 + " = 1", '"a"' + '."a"' * 5000 + " = 1", "'a'" + " . 'a'" * 5000 + "=1",
    "[a" + ".a" * 5000 + "]", 'x = {a' + ".a" * 5000 + "=1}", r'"\""' + r'."\""' * 5000 + "=1",
])
def test_an_endless_dotted_key_is_refused_before_it_is_parsed(text: str) -> None:
    with pytest.raises(ValueError, match="too many parts"):
        load_toml(text)


def test_ordinary_toml_is_parsed_and_the_guard_is_linear() -> None:
    assert load_toml('a.b."c.d" = "' + "Two words. " * 500 + '"')["a"]["b"]["c.d"].startswith("Two")
    started = time.process_time()
    for text in ("a" * 500_000, '"' + '\\"' * 250_000, "a " * 250_000, "a.b " * 125_000,
                 "." * 500_000, '"a"' * 160_000, " " * 500_000, ("a." * 60 + "=") * 4_000):
        with contextlib.suppress(ValueError, RecursionError):
            load_toml(text)
    assert time.process_time() - started < 5


def test_nothing_but_the_guarded_loader_parses_a_publishers_toml() -> None:
    src = Path(__file__).parents[1] / "src/mcpwatchman/workers"
    users = {p.name for p in src.rglob("*.py") if "tomllib.load" in p.read_text()}
    assert users == {"inventory.py"}


def test_a_very_deep_tree_is_cut_off_and_says_so(tmp_path: Path) -> None:
    deep = tmp_path.joinpath(*"d" * 80)
    deep.mkdir(parents=True)
    (deep / "a.js").write_text("x")
    (tmp_path.joinpath(*"d" * 60) / "b.js").write_text("x")
    inv = enumerate_tree(tmp_path)
    assert [f.path[-4:] for f in inv.files] == ["b.js"]
    assert inv.truncated


@pytest.mark.parametrize(("manifest", "path"), [
    ('{"bin": {"x": "./speed-test.js"}}', "speed-test.js"),
    ('{"main": "tests/server.js"}', "tests/server.js"),
    ('{"bin": "bin/net-smoke"}', "bin/net-smoke.js"),
    ('{"bin": "/tests/server.js"}', "tests/server.js"),
    ('{"bin": "../tests/server.js"}', "tests/server.js"),
    (r'{"bin": "tests\\server.js"}', "tests/server.js"),
    ('{"bin": "tests:server.js"}', "tests/server.js"),
    ('{"main": "./tests"}', "tests/index.js"),
    ('{"main": "./tests/a:b.js"}', "tests/a:b.js"),
    ('{"exports": "./tests/server.js"}', "tests/server.js"),
    ('{"exports": {".": {"import": ["./tests/server.js"]}}}', "tests/server.js"),
    ('[project.scripts]\nx = "test_server:main"\n', "test_server.py"),
    ('[project.scripts]\nx = "spec.server:main"\n', "src/spec/server.py"),
    ('[project.scripts]\nx = "spec:main"\n', "spec/__init__.py"),
])
def test_a_declared_entry_point_is_never_test_code(
    tmp_path: Path, manifest: str, path: str
) -> None:
    from mcpwatchman.workers.scanner.inventory import entry_paths, is_test_path

    kind = "package.json" if manifest.startswith("{") else "pyproject.toml"
    (tmp_path / kind).write_text(manifest)
    for name in (path, "tests/other-test.js"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("run()\n")
    inv = enumerate_tree(tmp_path)
    roles = {f.path: f.role for f in inv.files}
    assert roles[path] is Role.SOURCE
    assert roles["tests/other-test.js"] is Role.TEST
    assert not is_test_path(path, entry_paths(inv.entry_points))


_DOTS = ".".join(["a"] * 80)


@pytest.mark.parametrize("text", [
    f"# {_DOTS}\nx = 1\n",
    f'x = "{_DOTS}"\n',
    f"x = '{_DOTS}'\n",
    f'x = """\n{_DOTS} = "1"\n"""\n',
    f"x = '''\n{_DOTS}\n'''\n",
])
def test_dots_in_a_comment_or_a_string_are_not_a_key(text: str) -> None:
    from mcpwatchman.workers.scanner.inventory import load_toml

    load_toml(text)


@pytest.mark.parametrize("before", [
    'x = """a""""', 'x = """a"""""', 'x = """"a"""', 'x = """\\""""""', "x = '''a'''''",
    'x = "\\""', 'x = "#"', "x = '\\'", 'x = "" # "',
])
@pytest.mark.parametrize("key", [_DOTS, ".".join(['"a"'] * 80), " . ".join(["'#'"] * 80)])
def test_no_string_before_a_long_key_hides_it(before: str, key: str) -> None:
    """Each prefix is valid TOML, so the parser would reach the key."""
    import tomllib

    from mcpwatchman.workers.scanner.inventory import load_toml

    tomllib.loads(before + "\n")
    for text in (f"{before}\n{key} = 1\n", f"t = {{ {before.split(' # ')[0]}, {key} = \"\" }}\n"):
        with pytest.raises(ValueError, match="too many parts"):
            load_toml(text)


@pytest.mark.parametrize("text", [
    '"""' + '\\"""' * 120_000, '"' + '\\"' * 250_000, '"""' + '""a' * 160_000,
    "'''" + "''a" * 160_000, "a " * 250_000, '""' * 250_000, "a." * 40 + " " * 400_000,
])
def test_the_key_guard_is_linear_on_unclosed_text(text: str) -> None:
    import time

    from mcpwatchman.workers.scanner.inventory import _ENDLESS_TOML_KEY, _TOML_TEXT

    started = time.perf_counter()
    _ENDLESS_TOML_KEY.search(_TOML_TEXT.sub('""', text))
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize("root_export", ['".": "./index.js", ', ""])
def test_an_exported_test_helper_is_still_test_code(tmp_path: Path, root_export: str) -> None:
    (tmp_path / "package.json").write_text(
        f'{{"exports": {{{root_export}"./testing": "./tests/helper.js"}}}}'
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/helper.js").write_text("run()\n")
    assert {f.role for f in enumerate_tree(tmp_path).files if "helper" in f.path} == {Role.TEST}


def test_a_nested_projects_entry_point_is_never_test_code(tmp_path: Path) -> None:
    files = {
        "package.json": "{}",
        "packages/server/package.json": '{"bin": "run-smoke.js"}',
        "packages/server/run-smoke.js": "run()",
        "packages/server/other-smoke.js": "run()",
        # A manifest inside a test tree declares a fixture.
        "tests/fixture/package.json": '{"main": "index.js"}',
        "tests/fixture/index.js": "run()",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    inv = enumerate_tree(tmp_path)
    roles = {f.path: f.role for f in inv.files}
    assert roles["packages/server/run-smoke.js"] is Role.SOURCE
    assert roles["packages/server/other-smoke.js"] is Role.TEST
    assert roles["tests/fixture/index.js"] is Role.TEST
    assert "packages/server/run-smoke.js" in inv.entry_files


def test_nested_manifests_share_one_reading_budget(tmp_path: Path, monkeypatch) -> None:
    for name in ("a", "b", "c"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "package.json").write_text('{"bin": "run-smoke.js"}')
        (tmp_path / name / "run-smoke.js").write_text("run()")
    (tmp_path / "0").mkdir()
    (tmp_path / "0/package.json").write_text('{"x": "' + "y" * 500 + '"}')
    monkeypatch.setattr(inventory, "NESTED_MANIFEST_BYTES", 60)
    assert enumerate_tree(tmp_path).entry_files == {"a/run-smoke.js", "b/run-smoke.js"}
    # A project with no test-named file is never read, so it costs nothing.
    monkeypatch.setattr(inventory, "NESTED_MANIFEST_BYTES", 80)
    assert len(enumerate_tree(tmp_path).entry_files) == 3


def test_a_manifest_too_large_to_parse_costs_the_others_nothing(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(inventory, "MANIFEST_MAX_BYTES", 100)
    monkeypatch.setattr(inventory, "NESTED_MANIFEST_BYTES", 150)
    for name, padding in (("a", 90), ("b", 60), ("c", 60), ("d", 1)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "package.json").write_text(
            '{"bin": "run-smoke.js", "x": "' + "y" * padding + '"}'
        )
        (tmp_path / name / "run-smoke.js").write_text("run()")
    # `a` is never parsed, `c` no longer fits, and neither stops the walk.
    assert enumerate_tree(tmp_path).entry_files == {"b/run-smoke.js", "d/run-smoke.js"}


@pytest.mark.parametrize(("small", "large", "entries"), [
    ("package.json", "pyproject.toml", {"a/run-smoke.js"}),
    ("pyproject.toml", "package.json", set()),
])
def test_only_the_manifests_charged_to_the_budget_are_read(
    tmp_path: Path, monkeypatch, small: str, large: str, entries: set[str]
) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / small).write_text('{"bin": "run-smoke.js"}')
    (tmp_path / "a/run-smoke.js").write_text("run()")
    (tmp_path / "a" / large).write_text("# " + "y" * 200)
    monkeypatch.setattr(inventory, "MANIFEST_MAX_BYTES", 100)
    read: list[str] = []
    real = inventory._read_manifest
    monkeypatch.setattr(
        inventory, "_read_manifest", lambda p: (read.append(p.name), real(p))[1]
    )
    assert enumerate_tree(tmp_path).entry_files == entries
    assert read == [small]
