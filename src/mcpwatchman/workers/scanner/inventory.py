"""Walk a fetched tree and classify what is in it (`04-scanner-design.md` §3).

The input every check consumes. `semgrep_check` needs to know which files are
source and in what language; `auth_check` and `transparency_check` need the MCP
manifest and the entry points rather than the whole tree; the evidence trail
needs a path and a hash per finding.

**The tree is attacker-controlled** — it was just fetched from a public registry
— so this module never follows a symlink, never opens a non-regular file, and
bounds both the file count and the bytes it will hash. The failure it exists to
avoid is a walk that wanders out of the workspace or blocks forever on a FIFO.

⚠ **Two deliberate deviations from `04` §3, flagged rather than silent:**

1. **`pygments` is not used.** §3 says "pygments plus extension heuristics".
   Extensions are the primary signal here and a shebang covers the extensionless
   case; pygments is an undeclared dependency whose `guess_lexer` is both slow
   at this file count and content-guessing on hostile input. The classification
   feeds filtering and reporting, not parsing — semgrep does its own language
   detection — so the accuracy pygments would add is not load-bearing. Revisit
   if a check ever needs a language we cannot name from the filename.
2. **The module is not in `02` §208's file map**, which lists the check modules
   and `runner.py` but names nothing for this phase. Folding it into `runner.py`
   would make the orchestrator a grab-bag; `04` §3 describes a distinct phase and
   this is it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import posixpath
import re
import tomllib
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any

from mcpwatchman.workers.excluded import BUILD_OUTPUT_DIRS, EXCLUDED_DIRS

# `04` §3: "Files larger than 1 MB are flagged but not deeply inspected (they're
# typically generated, vendored, or data files)." Flagged, not dropped — the size
# itself is a signal, and a check may still want to know the file is there.
LARGE_FILE_BYTES = 1024 * 1024

# Bounds on the walk itself. A fetched tree is attacker-controlled and the
# archive caps in `source.py` bound what lands on disk, but a git clone is not an
# archive — nothing upstream bounds a repository's file count.
MAX_FILES = 100_000
# Directories below this depth are not entered. Work done per file on its parent
# directories is multiplied by depth, and git allows a path thousands deep.
MAX_DEPTH = 64
# A SEPARATE budget for looking inside build-output directories, deliberately
# not shared with MAX_FILES: the probe only has to establish whether covered
# code is there at all, and charging it to the main cap would make a repository
# with a large `dist/` start reporting `truncated` where it did not before.
BUILD_OUTPUT_MAX_VISITS = 5_000

# Hashing is the only per-byte work here. Files over the large-file threshold are
# hashed to this prefix rather than in full: the hash exists to pin evidence to a
# specific artifact, and a prefix of a 40 MB vendored blob does that as well as
# the whole thing while keeping a pathological tree from dominating the scan's
# 15-minute budget (`04` §9).
HASH_PREFIX_BYTES = LARGE_FILE_BYTES

# `package.json` and `pyproject.toml` are parsed whole, so unlike every other
# file here their size becomes resident memory. Both are attacker-controlled and
# `source.py`'s archive caps permit a single member far larger than this, so the
# read is bounded and an oversized manifest degrades to "nothing declared" —
# truncating it instead would hand the parser a guaranteed-invalid document and
# reach the same place by a route that looks like a parse bug.
MANIFEST_MAX_BYTES = 1024 * 1024


class Language(StrEnum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    GO = "go"
    RUST = "rust"
    RUBY = "ruby"
    JAVA = "java"
    CSHARP = "csharp"
    SHELL = "shell"
    JSON = "json"
    YAML = "yaml"
    TOML = "toml"
    MARKDOWN = "markdown"
    DOCKERFILE = "dockerfile"
    UNKNOWN = "unknown"


class Role(StrEnum):
    """What a file is FOR, which decides which check reads it."""

    SOURCE = "source"
    ENTRY_POINT = "entry_point"
    MCP_MANIFEST = "mcp_manifest"
    PACKAGE_MANIFEST = "package_manifest"
    LOCKFILE = "lockfile"
    CONFIG = "config"
    DOCS = "docs"
    LICENSE = "license"
    TEST = "test"
    OTHER = "other"


_BY_EXTENSION: dict[str, Language] = {
    ".py": Language.PYTHON, ".pyi": Language.PYTHON,
    ".js": Language.JAVASCRIPT, ".mjs": Language.JAVASCRIPT, ".cjs": Language.JAVASCRIPT,
    ".jsx": Language.JAVASCRIPT,
    ".ts": Language.TYPESCRIPT, ".tsx": Language.TYPESCRIPT, ".mts": Language.TYPESCRIPT,
    ".cts": Language.TYPESCRIPT,
    ".go": Language.GO,
    ".rs": Language.RUST,
    ".rb": Language.RUBY,
    ".java": Language.JAVA,
    ".cs": Language.CSHARP,
    ".sh": Language.SHELL, ".bash": Language.SHELL, ".zsh": Language.SHELL,
    ".json": Language.JSON,
    ".yaml": Language.YAML, ".yml": Language.YAML,
    ".toml": Language.TOML,
    ".md": Language.MARKDOWN, ".markdown": Language.MARKDOWN,
}

# Interpreters seen in a shebang, for files with no extension. Deliberately a
# small map: this covers `bin/server` and `Makefile`-adjacent scripts, and is not
# trying to be a language database.
_BY_INTERPRETER: dict[str, Language] = {
    "python": Language.PYTHON, "python3": Language.PYTHON,
    "node": Language.JAVASCRIPT, "nodejs": Language.JAVASCRIPT,
    "bash": Language.SHELL, "sh": Language.SHELL, "zsh": Language.SHELL,
    "ruby": Language.RUBY,
}

# `04` §3 names server.json/mcp.json as the MCP manifest — the file that says
# what the server CLAIMS to do, which auth_check and transparency_check compare
# against what the code does.
_MCP_MANIFEST_NAMES = frozenset({"server.json", "mcp.json", ".mcp.json"})

_PACKAGE_MANIFESTS = frozenset(
    {"package.json", "pyproject.toml", "setup.py", "go.mod", "Cargo.toml", "Gemfile"}
)
# Every name here was positive-controlled against osv-scanner 2.6.0 the way
# `run_osv` invokes it (a lock pinning a version with known advisories, read
# from outside any git tree): a name osv-scanner does not read would be counted
# as scored with zero findings, a vacuous 100. `npm-shrinkwrap.json` is the lock
# an npm package can publish; `pdm.lock`, `Pipfile.lock` and PEP 751's
# `pylock.toml` / `pylock.<name>.toml` can ride in a source distribution
# (ruling 2026-11-06, 1b; measured the same day).
_LOCKFILES = frozenset(
    {
        "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock",
        "bun.lock", "bun.lockb", "poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock",
        "pylock.toml", "Cargo.lock", "go.sum", "Gemfile.lock", "requirements.txt",
    }
)
_PYLOCK_NAMED = re.compile(r"^pylock\.[A-Za-z0-9._-]+\.toml$")
# ⚠ `transparency_check._find` searches Role.DOCS for `CHANGELOG_PREFIXES`
# (below, now the one home for those names). "changes", "history" and "news"
# reached DOCS only when the file happened to be `.md` — so a Python project shipping
# `CHANGES.rst` scored changelog 0 with the evidence "no CHANGELOG in the
# fetched source", a false negative worth 15% of Transparency. Same shape as the
# `EXCLUDED_DIRS` split `CLAUDE.md` records: one rule, two enforcers, and when
# they disagreed the disagreement was silent.
# `03` §7: "CHANGELOG.md or release notes". `transparency_check` imports this
# rather than restating it, so the two enforcers cannot drift apart again.
CHANGELOG_PREFIXES = (
    "changelog", "changes", "history", "news",
    "release-notes", "release_notes", "releasenotes",
)
_DOC_PREFIXES = (
    "readme", *CHANGELOG_PREFIXES, "contributing", "security", "codeowners",
)

# ⚠ **A DOC PREFIX ONLY COUNTS ON A DOC-SHAPED FILE**, and this guard is the
# other half of the fix above rather than a refinement of it. Widening the
# prefixes past markdown to catch `CHANGES.rst` also caught `history.py`,
# `news.ts`, `changes.go` and `security.rb` — ordinary source files whose names
# happen to start with a documentation word — and the damage was double: a false
# changelog 100 from a Python module, AND the file dropping out of
# `auth_check`'s and `transport_check`'s source sweeps, so a server whose main
# module is `history.py` lost its authentication detection entirely.
#
# Two conditions, because either alone still misclassifies. The EXTENSION test
# keeps `security.json` (a config file) and `news.ts` out; the LANGUAGE test
# covers the extensionless case, where `_language_of` reads a shebang and a
# script named `changes` is a script, not a changelog.
_DOC_EXTENSIONS = frozenset(
    {"", ".md", ".markdown", ".rst", ".txt", ".adoc", ".asciidoc", ".org", ".textile"}
)
_CODE_LANGUAGES = frozenset(
    {
        Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT, Language.GO,
        Language.RUST, Language.RUBY, Language.JAVA, Language.CSHARP,
        Language.SHELL, Language.DOCKERFILE,
    }
)
_LICENSE_PREFIXES = ("license", "licence", "copying", "notice")
# Extensions of languages this inventory does not classify: present, they mean
# code nobody read, so "holds no code" would be a false statement about them.
# One home for Code Safety and Dependency Health, which both make that claim.
UNREAD_CODE_SUFFIXES = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".m", ".mm", ".swift", ".kt", ".kts",
    ".scala", ".php", ".fs", ".fsx", ".ex", ".exs", ".erl", ".hs", ".lua", ".dart",
    ".zig", ".nim", ".clj", ".jl", ".pl", ".pm", ".r", ".vb", ".cr", ".sol", ".groovy",
})


@dataclass(frozen=True, slots=True)
class FileRecord:
    """One file, as `04` §3 specifies: `(path, language, size_bytes, sha256)`."""

    path: str  # POSIX, relative to the scan root — never absolute
    language: Language
    role: Role
    size_bytes: int
    sha256: str
    # True when over `LARGE_FILE_BYTES`. `04` §3: flagged, not deeply inspected.
    # The hash is then over the first `HASH_PREFIX_BYTES` only, so it identifies
    # the artifact without pinning every byte — say so rather than let a caller
    # assume a whole-file digest.
    oversized: bool = False


@dataclass(frozen=True, slots=True)
class Inventory:
    """What the tree contains, and what was left out of it."""

    files: tuple[FileRecord, ...] = ()
    mcp_manifest: FileRecord | None = None
    entry_points: tuple[str, ...] = ()
    # Every path a declared entry point can resolve to: the root manifest's, and
    # those a nested project's manifest declares for files that exist. What a
    # user runs is never test code, whatever its name says.
    entry_files: frozenset[str] = frozenset()
    total_bytes: int = 0
    # Why files were not recorded, counted by reason. Surfaced rather than
    # logged: "we skipped 4,000 files" is a fact a per-server page may owe its
    # reader, and a silent skip is indistinguishable from an empty repository.
    skipped: dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    # Files found under BUILD_OUTPUT_DIRS, counted by language and never
    # recorded — they stay excluded from every check. What they answer is
    # narrower: when `files` holds no covered source, was there none at all
    # (the publisher's), or only build output we chose not to read (ours)?
    # A lower bound once `BUILD_OUTPUT_MAX_VISITS` is spent.
    build_output: dict[str, int] = field(default_factory=dict)
    # True when BUILD_OUTPUT_MAX_VISITS ran out before the probe finished. An
    # empty `build_output` then means "we stopped looking", never "none there"
    # — a bounded search may not assert an absence (CLAUDE.md).
    build_output_truncated: bool = False

    def by_language(self, language: Language) -> tuple[FileRecord, ...]:
        return tuple(f for f in self.files if f.language is language)

    def by_role(self, role: Role) -> tuple[FileRecord, ...]:
        return tuple(f for f in self.files if f.role is role)

    def holds_no_code(self) -> bool:
        """True when the tree carries no code at all — read, unread or built.

        The claim Code Safety and Dependency Health both publish about a named
        publisher ("holds no code"), so it has one definition. A Dockerfile is
        a build recipe, not the server's code; test files are not the served
        artifact. Build output counts as code, and a walk or a build-output
        probe that stopped early may not assert an absence (CLAUDE.md).
        """
        if not self.files or self.truncated or self.build_output or self.build_output_truncated:
            return False
        return not any(
            (f.role in (Role.SOURCE, Role.ENTRY_POINT) and f.language is not Language.DOCKERFILE)
            or (
                f.language is Language.UNKNOWN and f.role is not Role.TEST
                and PurePosixPath(f.path).suffix.lower() in UNREAD_CODE_SUFFIXES
            )
            for f in self.files
        )

    def sub_projects(self) -> frozenset[str]:
        """Directories below a root PROJECT that hold their own package manifest.

        Computed once per lookup and handed to `nested_project_of`: it walks
        every file, and calling it per candidate made a documentation lookup
        quadratic in a file count the scanned repository chooses (11.7 s at
        20,000 files, measured).
        """
        manifests = [f.path for f in self.files if f.role is Role.PACKAGE_MANIFEST]
        if not any("/" not in m for m in manifests):
            return frozenset()
        return frozenset(m.rsplit("/", 1)[0] for m in manifests if "/" in m)

    @staticmethod
    def nested_project_of(path: str, projects: frozenset[str]) -> str | None:
        """The nested sub-project directory `path` sits in, or None.

        ⚠ **A sub-project's LICENSE, CHANGELOG or SECURITY.md describes that
        sub-project.** When the scan root is itself a project (it holds a
        package manifest), a directory below it holding its OWN manifest is a
        different project — a vendored server in a monorepo, a side package in
        a research tree — and grading the server on its files credited Klavis
        with a vendored server's changelog and emberverse with a side package's
        licence (gold-set drafts, 2026-09-29). A root WITHOUT a manifest is not
        a project, so nothing below it is "nested": the server may simply live
        in a subdirectory. And the reverse is real too — a Cargo workspace's
        member crates ARE the server — so a caller that finds such a file only
        abstains; it neither credits nor zeroes (operator ruling 2026-10-07).
        """
        parts = path.split("/")[:-1]
        for depth in range(1, len(parts) + 1):
            candidate = "/".join(parts[:depth])
            if candidate in projects:
                return candidate
        return None

    @property
    def scannable(self) -> tuple[FileRecord, ...]:
        """Files a static-analysis rule should actually read.

        Excludes oversized files (`04` §3 flags them as not deeply inspected)
        and anything whose language we could not name — semgrep would have
        nothing to parse either.
        """
        return tuple(
            f for f in self.files if not f.oversized and f.language is not Language.UNKNOWN
        )


def _language_of(path: Path) -> Language:
    """Extension first, then a shebang for the extensionless case."""
    by_ext = _BY_EXTENSION.get(path.suffix.lower())
    if by_ext is not None:
        return by_ext
    if path.name.lower().startswith("dockerfile"):
        return Language.DOCKERFILE
    if path.suffix:
        return Language.UNKNOWN
    return _language_from_shebang(path)


def _language_from_shebang(path: Path) -> Language:
    """Read the first line only, and only for a file with no extension.

    Bounded deliberately: this opens an attacker-controlled file, so it reads a
    fixed small prefix rather than a line of unbounded length, and treats any
    read failure as unknown rather than propagating.
    """
    try:
        with path.open("rb") as fh:
            head = fh.read(128)
    except OSError:
        return Language.UNKNOWN
    if not head.startswith(b"#!"):
        return Language.UNKNOWN
    first = head.split(b"\n", 1)[0].decode("utf-8", "replace")
    # `#!/usr/bin/env python3` and `#!/bin/bash` both end in the interpreter.
    for token in reversed(first.replace("#!", "").split()):
        name = token.rsplit("/", 1)[-1]
        if name in _BY_INTERPRETER:
            return _BY_INTERPRETER[name]
    return Language.UNKNOWN


# ⚠ DERIVED, not hand-listed. The hand-written tuple omitted every JSX/TSX
# variant — `component.test.tsx` does not end in `.test.ts` — so common React
# test files classified as served source and their findings would have scored as
# production risk. An enumeration that has to be kept in sync with the language
# table by hand will drift again; this one cannot.
_TEST_SUFFIXES: tuple[str, ...] = tuple(
    f".{kind}.{ext}"
    for kind in ("test", "spec", "smoke", "selftest")
    for ext in ("js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts")
) + tuple(
    # Node's own runner collects `*-test.js` and its siblings as tests.
    f"-test.{ext}" for ext in ("js", "cjs", "mjs", "ts", "cts", "mts")
) + ("_test.go", "_test.py", "_test.rb", "_spec.rb")

_TEST_DIRS = {
    "test", "tests", "__tests__", "spec", "specs", "e2e", "fixtures", "testdata",
    "smoke", "smoke-tests", "smoke_tests",
}


def _is_test(rel: Path, lower: str, parts_lower: set[str]) -> bool:
    return bool(
        parts_lower & _TEST_DIRS
        or lower.startswith(("test_", "spec_"))
        or lower.endswith(_TEST_SUFFIXES)
        # A suffix only: `smoke-detector.js` names a product, not a test.
        or lower.split(".", 1)[0].endswith(("-smoke", "_smoke"))
    )


def is_test_path(path: str, declared: frozenset[str] = frozenset()) -> bool:
    """Whether a tree-relative path is test code, as the inventory classifies it.

    For a check whose tool walks the tree itself and names files the inventory
    may not list (detect-secrets, semgrep). `declared` is
    `Inventory.entry_files`: a declared entry point is what a user runs.
    """
    rel = Path(path)
    return _is_test(
        rel, rel.name.lower(), {p.lower() for p in rel.parts[:-1]}
    ) and rel.as_posix() not in declared


_PYTHON_SCRIPT = re.compile(r"\s*([\w.]+)\s*:\s*[\w.]+\s*(?:\[.*\]\s*)?")


def entry_paths(entry_points: Iterable[str]) -> frozenset[str]:
    """The files declared entry points name.

    Resolved the way npm and Node do: `bin` may use backslashes or colons and
    cannot climb out of the package, `x` also means `x.js`, and a directory
    means its `index.js`. A Python script names a module (`pkg.cli:main`),
    which may sit under `src/`.
    """
    paths: set[str] = set()
    for entry in entry_points:
        if script := _PYTHON_SCRIPT.fullmatch(entry):
            stem = script[1].replace(".", "/")
            for base in (stem, f"src/{stem}"):
                paths |= {f"{base}.py", f"{base}/__init__.py", f"{base}/__main__.py"}
        slashed = entry.replace("\\", "/")
        for form in {slashed, slashed.replace(":", "/")}:
            path = posixpath.normpath("/" + form).lstrip("/")
            paths |= {path, f"{path}.js", f"{path}/index.js".lstrip("/")}
    return frozenset(paths)


def _role_of(rel: Path, language: Language, declared: frozenset[str] = frozenset()) -> Role:
    name = rel.name
    lower = name.lower()
    parts_lower = {p.lower() for p in rel.parts[:-1]}

    # ⚠ LOCATION BEATS FILENAME, and this ordering is the whole point.
    # The filename roles used to run first, so `tests/fixtures/server.json`
    # returned `MCP_MANIFEST` and became `Inventory.mcp_manifest` — the auth and
    # transparency checks would then have assessed a deliberately-crafted test
    # fixture as the server's own declaration. That defeats the reason
    # tests are separated at all: `03` §3 grades what runs, and a fixture is
    # evidence of testing, not of risk. Same for a lockfile or a README under a
    # test tree — none of them is the served artifact.
    # A declared entry point is the exception: it is what runs, by the
    # publisher's own word.
    if _is_test(rel, lower, parts_lower) and rel.as_posix() not in declared:
        return Role.TEST

    if name in _MCP_MANIFEST_NAMES:
        return Role.MCP_MANIFEST
    if name in _LOCKFILES or _PYLOCK_NAMED.match(name):
        return Role.LOCKFILE
    if name in _PACKAGE_MANIFESTS:
        return Role.PACKAGE_MANIFEST
    if any(lower.startswith(p) for p in _LICENSE_PREFIXES):
        return Role.LICENSE
    if language is Language.MARKDOWN or (
        any(lower.startswith(p) for p in _DOC_PREFIXES)
        and rel.suffix.lower() in _DOC_EXTENSIONS
        and language not in _CODE_LANGUAGES
    ):
        return Role.DOCS
    if language in (Language.JSON, Language.YAML, Language.TOML):
        return Role.CONFIG
    if language is Language.UNKNOWN:
        return Role.OTHER
    return Role.SOURCE


def _sha256_of(path: Path, limit: int | None) -> tuple[str, int]:
    """Digest a file, optionally only its first `limit` bytes. Returns (hex, size)."""
    digest = hashlib.sha256()
    read = 0
    with path.open("rb") as fh:
        while chunk := fh.read(64 * 1024):
            if limit is not None and read + len(chunk) > limit:
                digest.update(chunk[: limit - read])
                read = limit
                break
            digest.update(chunk)
            read += len(chunk)
    return digest.hexdigest(), read


def _read_manifest(path: Path) -> str:
    """Read a manifest file, bounded by `MANIFEST_MAX_BYTES`.

    Returns "" for an oversized or unreadable file, which the callers' parse
    step turns into "nothing declared" — the same degradation a malformed
    manifest gets.
    """
    try:
        with path.open("rb") as fh:
            raw = fh.read(MANIFEST_MAX_BYTES + 1)
    except OSError:
        return ""
    if len(raw) > MANIFEST_MAX_BYTES:
        return ""
    return raw.decode("utf-8", "replace")


def _main_export(exports: object) -> list[str]:
    """What `import "<package>"` runs, under every condition. Subpaths are not
    entry points: a package may export its own test helpers."""
    if isinstance(exports, dict) and "." in exports:
        exports = exports["."]
    found: list[str] = []
    pending = [exports]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, dict):
            pending.extend(v for k, v in value.items() if not k.startswith("."))
        elif isinstance(value, list):
            pending.extend(value)
    return found


def _entry_points(
    root: Path, manifests: Collection[str] = ("package.json", "pyproject.toml")
) -> tuple[str, ...]:
    """Declared executables: `package.json` bin, `pyproject.toml` scripts.

    `04` §3 wants these so auth and transparency checks can start at the code
    that actually runs rather than at an arbitrary file. Both files are
    attacker-controlled, so every parse failure and every unexpected shape
    degrades to "no entry points declared" — never to an exception, which would
    fail the whole scan over a malformed manifest.
    """
    found: list[str] = []

    pkg = root / "package.json"
    if pkg.name in manifests and pkg.is_file() and not pkg.is_symlink():
        try:
            data = json.loads(_read_manifest(pkg))
        except (ValueError, OSError, RecursionError):
            data = {}
        if isinstance(data, dict):
            bin_field = data.get("bin")
            if isinstance(bin_field, str):
                found.append(bin_field)
            elif isinstance(bin_field, dict):
                found.extend(v for v in bin_field.values() if isinstance(v, str))
            main = data.get("main")
            if isinstance(main, str):
                found.append(main)
            found.extend(_main_export(data.get("exports")))

    pyproject = root / "pyproject.toml"
    if pyproject.name in manifests and pyproject.is_file() and not pyproject.is_symlink():
        try:
            data = load_toml(_read_manifest(pyproject))
        except (ValueError, OSError, RecursionError):
            data = {}
        # ⚠ Each level is checked separately. `data.get("project", {}).get(...)`
        # raises AttributeError on a syntactically VALID file whose `project` is
        # not a table (`project = "invalid"`), which this function's docstring
        # promises cannot happen — a malformed manifest must degrade to "nothing
        # declared", never fail the scan.
        project = data.get("project") if isinstance(data, dict) else None
        scripts = project.get("scripts") if isinstance(project, dict) else None
        if isinstance(scripts, dict):
            found.extend(v for v in scripts.values() if isinstance(v, str))

    # Deduplicate while preserving declaration order — the first-declared entry
    # point is the conventional one and checks may weight it.
    seen: set[str] = set()
    ordered: list[str] = []
    for entry in found:
        if entry not in seen:
            seen.add(entry)
            ordered.append(entry)
    return tuple(ordered)


def alias_targets(table: object) -> set[str]:
    """The packages npm aliases install: `"sdk": "npm:@scope/name@^1"`."""
    specs = (v for v in table.values() if isinstance(v, str)) if isinstance(table, dict) else ()
    return {
        name.lower() for s in specs if s.startswith("npm:")
        and (name := re.sub(r"(?<=.)@.*", "", s.removeprefix("npm:"), count=1, flags=re.DOTALL))
    }


# All nested manifests together. Parsing costs up to a second per MB, outside
# any tool's timeout; 500 ordinary manifests come to about 1 MB.
NESTED_MANIFEST_BYTES = 4 * 1024 * 1024


def _nested_entry_files(root: Path, records: list[FileRecord]) -> frozenset[str]:
    """Files classed as test code that a nested project declares it runs.

    A manifest that is itself in a test tree declares a fixture, not a program.
    Only files that exist are kept, so what this holds is bounded by the tree,
    and only projects holding a file named like a test are read. A project that
    does not fit in what is left of `NESTED_MANIFEST_BYTES` is passed over, and
    its files keep the role their names give.
    """
    tests = {r.path for r in records if r.role is Role.TEST}
    if not tests:
        return frozenset()
    found: set[str] = set()
    above = {str(p) for t in tests for p in PurePosixPath(t).parents}
    folders: dict[str, dict[str, int]] = {}
    for r in records:
        folder, _, name = r.path.rpartition("/")
        if (
            name in ("package.json", "pyproject.toml") and folder in above
            and r.path not in tests and r.size_bytes <= MANIFEST_MAX_BYTES  # else never parsed
        ):
            folders.setdefault(folder, {})[name] = r.size_bytes
    budget = NESTED_MANIFEST_BYTES
    for folder, manifests in folders.items():
        size = sum(manifests.values())
        if size > budget:
            continue
        budget -= size
        paths = entry_paths(_entry_points(root / folder, manifests))
        found.update(p for e in paths if (p := f"{folder}/{e}") in tests)
    return frozenset(found)


def enumerate_tree(root: Path) -> Inventory:
    """Walk `root` and classify every regular file under it (`04` §3).

    `root` is a fetched, attacker-controlled tree. The walk is bounded, never
    follows a symlink, and never opens anything that is not a regular file — a
    FIFO would block forever, and a symlink out of the tree would read the host.
    """
    root = root.resolve()
    records: list[FileRecord] = []
    entry_points = _entry_points(root)
    declared = entry_paths(entry_points)
    skipped: dict[str, int] = {}
    total = 0
    truncated = False

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    # ⚠ `os.scandir` directly, not `os.walk` and not `rglob`. Three bounds
    # failures sit behind this loop's shape, each defeating the SAME advertised
    # cap in a different way:
    #
    # 1. `sorted(root.rglob("*"))` materialises the ENTIRE tree before the first
    #    cap check can run. A repository is not an archive — `source.py`'s
    #    member-count cap covers the npm and PyPI paths, and nothing upstream
    #    bounds a clone's file count.
    # 2. `os.walk` streams BETWEEN directories but builds the complete `dirnames`
    #    and `filenames` lists for EACH one before yielding, so a single
    #    directory holding millions of entries exhausts memory before the loop
    #    ever reaches a cap check. Fixing (1) with `os.walk` narrowed the bound
    #    from the whole tree to the widest directory and left it unbounded.
    # 3. The cap counted ACCEPTED records, so skipped entries never advanced it:
    #    a repository of >MAX_FILES symlinks or device nodes was walked in full
    #    and then reported `truncated=False` — the bound both absent and denied.
    #
    # Scanning entry-by-entry off the iterator fixes all three: it can stop in
    # the middle of a directory, and `visited` counts what the walk TOUCHED
    # rather than what it kept.
    #
    # Symlinks are refused explicitly rather than inherited from a traversal
    # helper's defaults. `rglob`'s non-descent into symlinked directories is
    # interpreter behaviour this box cannot test — the venv here is 3.14 and CI
    # runs 3.12, the same split the `filter="data"` note in `source.py` records.
    # A tree containing a symlink to `/` would have the walk enumerate the host.
    visited = 0
    stopped = False
    # (directory, inside build output). Build-output directories ride the SAME
    # walk rather than a second one: every bounds defect this repo has had was a
    # guard in one walker omitted from its neighbour, so there is no neighbour.
    stack: list[tuple[Path, bool]] = [(root, False)]
    build_visits = 0
    build_output: dict[str, int] = {}
    build_truncated = False

    while stack and not stopped:
        current, in_build = stack.pop()
        if in_build and build_visits >= BUILD_OUTPUT_MAX_VISITS:
            build_truncated = True
            continue
        try:
            scanner = os.scandir(current)
        except OSError:
            if in_build:
                # Unread is unknown, not empty — the same claim as a spent budget.
                build_truncated = True
            else:
                skip("unreadable")
            continue

        with scanner:
            for entry in scanner:
                if in_build:
                    # Its own budget, and nothing inside is recorded or reported
                    # as skipped: the directory is still excluded, this only asks
                    # what kind of thing it holds. Symlink test first, as below.
                    if build_visits >= BUILD_OUTPUT_MAX_VISITS:
                        build_truncated = True
                        break
                    build_visits += 1
                    if entry.is_symlink() or entry.name in EXCLUDED_DIRS:
                        continue
                    with contextlib.suppress(OSError):
                        if entry.is_dir(follow_symlinks=False):
                            stack.append((Path(entry.path), True))
                        elif entry.is_file(follow_symlinks=False):
                            lang = _language_of(Path(entry.path))
                            if lang is not Language.UNKNOWN:
                                build_output[lang.value] = build_output.get(lang.value, 0) + 1
                    continue

                if visited >= MAX_FILES:
                    truncated = True
                    stopped = True
                    break
                visited += 1

                path = Path(entry.path)
                rel = path.relative_to(root)

                # Before any type test: a type test on a symlink follows it.
                if entry.is_symlink():
                    skip("symlink")
                    continue
                if entry.name in EXCLUDED_DIRS:
                    # Not "skipped" — excluded by policy, not by failure. Build
                    # output is still entered, but only to be counted.
                    if entry.name in BUILD_OUTPUT_DIRS:
                        with contextlib.suppress(OSError):
                            if entry.is_dir(follow_symlinks=False):
                                stack.append((path, True))
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if len(rel.parts) > MAX_DEPTH:
                            skip("too deep")
                            truncated = True
                            continue
                        stack.append((path, False))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        # FIFOs, sockets, devices. Opening one can block forever.
                        skip("not a regular file")
                        continue
                    size = entry.stat(follow_symlinks=False).st_size
                    oversized = size > LARGE_FILE_BYTES
                    language = _language_of(path)
                    digest, _ = _sha256_of(path, HASH_PREFIX_BYTES if oversized else None)
                except OSError:
                    skip("unreadable")
                    continue

                total += size
                records.append(
                    FileRecord(
                        path=rel.as_posix(),
                        language=language,
                        role=_role_of(rel, language, declared),
                        size_bytes=size,
                        sha256=digest,
                        oversized=oversized,
                    )
                )

    # A main walk stopped at its cap leaves the probe unfinished as well: build
    # directories may be queued, or not yet reached at all.
    if stopped:
        build_truncated = True

    # Sort by path COMPONENTS, which is how the original `sorted(rglob(...))`
    # ordered records — a plain string sort differs, because "/" (0x2f) sorts
    # after "." (0x2e) and so puts `a.py` before `a/b.py` where the component
    # comparison puts `a/b.py` first. Sorting after the walk rather than during
    # it is what lets the traversal stay unordered and therefore streaming; the
    # list is bounded by MAX_FILES, so this sort is too.
    records.sort(key=lambda r: r.path.split("/"))
    if nested := _nested_entry_files(root, records):
        declared |= nested
        records = [
            replace(r, role=_role_of(Path(r.path), r.language, declared))
            if r.path in nested else r
            for r in records
        ]

    manifest = next((f for f in records if f.role is Role.MCP_MANIFEST), None)
    return Inventory(
        files=tuple(records),
        mcp_manifest=manifest,
        entry_points=entry_points,
        entry_files=declared,
        total_bytes=total,
        skipped=skipped,
        truncated=truncated,
        build_output=build_output,
        build_output_truncated=build_truncated,
    )


# Per-file cap for the check modules' content reads. `enumerate_tree` hashes
# without holding a file resident; a check that greps source does hold it, so it
# gets its own bound. Generous enough that no realistic entry point is truncated
# and small enough that a hostile 2 GB "source file" cannot be read into memory.
SOURCE_READ_MAX_BYTES = 512 * 1024


# 16 parts of one dotted key. The parser keeps every prefix of a key, so its
# memory grows with the SQUARE of the parts: half a megabyte of `a.a.a…=1` asks
# for hundreds of gigabytes. A real key has under ten. Matched after
# `_TOML_TEXT` has emptied every string, so a quoted part reads as `""`.
_ENDLESS_TOML_KEY = re.compile(
    r"""(?<![\w"-])(?:(?:[\w-]++|"")[ \t]*+\.[ \t]*+){16}"""
)
# Comments and strings, whose dots separate nothing. ⚠ Every alternative also
# matches unterminated text (a later scan from each quote would be quadratic),
# and a multi-line string's close takes up to two extra quotes, as the parser's
# does: a stray one left behind would pair with the next and hide a key.
_TOML_TEXT = re.compile(
    r'''#[^\n]*+'''
    r'''|"""(?:[^"\\]|\\.|"{1,2}(?!"))*+(?:"{3,5})?'''
    r"""|'''(?:[^']|'{1,2}(?!'))*+(?:'{3,5})?"""
    r'''|"(?:[^"\\\n]|\\[^\n])*+"?'''
    r"""|'[^'\n]*+'?""",
    re.DOTALL,
)


def load_toml(text: str) -> dict[str, Any]:
    """Parse TOML a publisher wrote. The only door to `tomllib` for such text.

    Raises ValueError for a document it refuses, as for a malformed one.
    """
    bare = _TOML_TEXT.sub(lambda m: "" if m[0].startswith("#") else '""', text)
    if _ENDLESS_TOML_KEY.search(bare):
        raise ValueError("a dotted key has too many parts to parse safely")
    return tomllib.loads(text)


def read_text(
    root: Path,
    rel_path: str,
    limit: int = SOURCE_READ_MAX_BYTES,
    truncate: bool = True,
) -> str:
    """Read a file from a fetched tree as text, bounded and confined.

    ⚠ **This is the FIFTH path in this repo that reads attacker-controlled
    input**, after the tar and zip extractors, `_measure_all`, and the walk
    above — and `CLAUDE.md` records that every bounds defect here has been a
    guard written in one and omitted from its neighbour. So the check modules do
    not open files themselves; they come through here, and the bound lives in
    one place rather than in each of them.

    Three refusals, each for a failure the tree can actually cause:

    - **Escape.** `rel_path` comes from an `Inventory` record and is relative by
      construction, but a caller may also pass a name it composed itself
      (`entry_points` holds strings from an attacker's `package.json`). The
      resolved path must stay under the resolved root.
    - **Symlink.** Resolving first and comparing would follow a link to
      `/etc/shadow` and then confirm the link's own location is fine.
    - **Non-regular.** Opening a FIFO blocks forever.

    Returns "" for all three, and for an unreadable or oversized file. Every
    caller treats absent content as "nothing declared", so a failure degrades to
    a missing signal rather than to an exception that fails the whole scan.
    """
    root = root.resolve()
    try:
        candidate = (root / rel_path).resolve()
        candidate.relative_to(root)
    except (OSError, ValueError, RuntimeError):  # RuntimeError: a symlink loop, to 3.12
        return ""
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return ""
        with candidate.open("rb") as fh:
            raw = fh.read(limit + 1)
    except OSError:
        return ""
    if len(raw) > limit:
        # Truncate rather than refuse: unlike a manifest, source is grepped for
        # patterns and a 512 KB prefix answers "does this import an HTTP
        # framework?" as well as the whole file would. A manifest is parsed
        # whole-or-not-at-all, which is why `read_manifest` passes
        # `truncate=False` and `_read_manifest` refuses instead.
        if not truncate:
            return ""
        raw = raw[:limit]
    return raw.decode("utf-8", "replace")


def read_manifest(root: Path, rel_path: str) -> str:
    """Read a manifest from a fetched tree, whole or not at all.

    ⚠ **A parsed file must never be truncated, and the distinction is not
    cosmetic.** `license_check` read `package.json` and `Cargo.toml` through
    `read_text`'s 512 KB SOURCE bound, which truncates — so a large but
    perfectly valid manifest arrived at `json.loads` as a guaranteed-invalid
    document and degraded to "nothing declared", by a route that looks like the
    publisher shipped a malformed file. Source is grepped and tolerates a
    prefix; a manifest is parsed and does not.

    Same bound and same refusal as `_read_manifest`, which `enumerate_tree` uses
    for the two manifests it reads itself — one rule, and now one behaviour,
    rather than two readers disagreeing about the same file (`CLAUDE.md`
    records that every bounds defect in this repo has been a guard written in
    one place and omitted from its neighbour).
    """
    return read_text(root, rel_path, limit=MANIFEST_MAX_BYTES, truncate=False)
