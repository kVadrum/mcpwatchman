"""semgrep execution and Code Safety scoring (`04` §4, `03` §3).

Code Safety is the largest axis (weight 30) and the only one `03` describes as
the project's differentiating asset. It is deduction-scored from findings, so
this module's output feeds `composite.axis_score` — **not** `axes.score_axis`,
which scores the sub-check axes and cannot express a finding at all.

Three things here are load-bearing and none of them are obvious from `04` §4.4's
one-line invocation. Each was measured on semgrep 1.177.0 before being written.

**1. A scanned repository can switch our scanner off, and we let it until now.**
semgrep honours a `.semgrepignore` found in the tree it is scanning — which is
attacker-controlled input, because that tree is a stranger's repository. Planting
one line naming your own source file takes the scan from 43 findings to **0
findings, 0 files, exit 0**, which is indistinguishable from a clean repository.
Measured both directions in a throwaway tree: with the file, 0; without it, 16.
So we neutralise repo-supplied scanner configuration before scanning — we own
the scratch copy, and `scan_workspace` throws it away afterwards.
⚠ This is the same class as `04` §6's `detect-secrets` defect (a documented
invocation that silently scanned nothing), and the same tell: the failure is a
confident zero, not an error.

**2. `--no-git-ignore`, because otherwise semgrep scans only tracked files.**
Its default target selection is `git ls-files`. A fetched *archive* (npm tarball,
PyPI sdist) has no `.git`, so everything is scanned; a fetched *clone* has one,
so the repository's own `.gitignore` gets a vote on what we audit. Two fetch
kinds scoring by different rules — with no signal saying which you got — is not
a defensible methodology, so we take the same superset in both cases.
`_prune_unscannable` now removes `.git` before semgrep runs, so this flag is the
second layer, not the only one: with `.git` gone, semgrep 1.181.0 reads past a
`.gitignore` either way (mutation-checked 2026-11-09; pinned by
`test_a_scanned_gitignore_cannot_hide_a_file_from_semgrep`, since osv-scanner
honoured one with no `.git` at all).

**3. semgrep will not give us the evidence excerpt.** `extra.lines` comes back
as the literal string `requires login` for anonymous runs. `03` §3 commits us to
"matched code excerpt (~5 lines of context)" on every finding, so the excerpt is
read from our own copy of the file instead. That is the better answer anyway: no
vendor account in the scan path, and the bytes quoted are the bytes we scored.

**Unmapped rule ids raise.** `_meta/severity-mapping.yaml` is canonical for
(severity, confidence) and a finding whose rule is absent from it has no defined
deduction. Defaulting would either invent a severity or silently drop a real
finding; both are worse than a loud failure in a nightly batch that retries.
Same reasoning as `composite_published()` refusing to guess for an unknown
methodology version.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from decimal import ROUND_DOWN, Decimal
from enum import StrEnum
from functools import cache, cached_property
from pathlib import Path, PurePosixPath

import yaml

from mcpwatchman.workers.bounded import run_bounded, untrusted_env
from mcpwatchman.workers.excluded import EXCLUDED_DIRS, HOSTILE_CONFIG_FILES
from mcpwatchman.workers.scanner.inventory import (
    UNREAD_CODE_SUFFIXES,
    FileRecord,
    Inventory,
    Language,
    Role,
    alias_targets,
    enumerate_tree,
    is_test_path,
    load_toml,
    read_manifest,
    read_text,
)
from mcpwatchman.workers.scanner.reachability import Fault, redact_paths
from mcpwatchman.workers.scoring.composite import (
    AXIS_MAX,
    Confidence,
    Finding,
    Severity,
    axis_score,
    dec,
)
from mcpwatchman.workers.scoring.weights import (
    CURRENT_METHODOLOGY_VERSION,
    confidence_ceiling,
)

AXIS = "code_safety"

# `04` §4.4: "Timeout is 5 minutes per scan; OOM kill at 2 GB."
SEMGREP_TIMEOUT_S = 300
SEMGREP_MAX_MEMORY_MB = 2048

# ⚠ semgrep-core's I/O runtime (OCaml Eio) defaults to io_uring, and io_uring
# charges its rings to the USER's locked-memory budget — systemd's default
# 8 MB, shared with every process that user runs. Measured 2026-09-30 on this
# box: 13-16 idle Playwright MCP servers from open Claude sessions held 112-130
# rings, and semgrep-core died at `io_uring_queue_init` ("Cannot allocate
# memory") — intermittently, as sessions came and went. Every server's Code
# Safety then fails as OUR gap, the systemic-staleness guard trips, and the
# nightly publishes nothing. The posix backend needs no locked memory: same
# 82 findings on 56 files, same 1.8 s, and it still scans with the limit at 0.
# Every semgrep launch — the scanner's and the tests' — takes this environment.
SEMGREP_ENV_OVERRIDES = {"EIO_BACKEND": "posix"}


def semgrep_env() -> dict[str, str]:
    """The environment to launch semgrep with: the scrubbed child environment
    every scanner gets (`bounded.untrusted_env`), plus `SEMGREP_ENV_OVERRIDES`."""
    return untrusted_env(SEMGREP_ENV_OVERRIDES)

# Lines of context quoted with each finding (`03` §3: "~5 lines").
EVIDENCE_CONTEXT_LINES = 2

# A line this long in a web asset means the file is machine-generated: minified,
# bundled, or both. 500 is comfortably above hand-written code (this repository
# lints at 100) and far below a minified bundle, which routinely runs to tens of
# thousands of characters on one line.
MINIFIED_LINE_CHARS = 500
_SCRIPT_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
_MINIFIABLE_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".css"}
# Only the head is read: a bundle's first line is already over the threshold,
# and this runs per file on trees of a few hundred.
_MINIFIED_PROBE_BYTES = 64 * 1024

# Languages the ruleset covers, keyed to the directory holding their rules.
# Derived from what is on disk rather than listed, so adding rules/rust/ is a
# directory and not a code change.
_META_DIR = "_meta"

_SEVERITIES = {s.value for s in Severity}
_CONFIDENCES = {c.value for c in Confidence}


class SemgrepStatus(StrEnum):
    """`04` §4.4 records a per-check status; a failure is recoverable."""

    OK = "ok"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"


class RulesetError(RuntimeError):
    """The ruleset is missing, unreadable, or disagrees with its mapping.

    Distinct from a scan failure: this is OUR defect, and every server scanned
    while it holds is scored against a ruleset we cannot describe.
    """


# Only a page or a service worker has these.
_BROWSER = re.compile(
    r"\bdocument\.(?:getElementById|querySelector|createElement|addEventListener|body|cookie)\b"
    r"|\bwindow\.(?:location|addEventListener|localStorage|document)\b"
    r"|\b(?:localStorage|sessionStorage)\.\w"
    r"|\bself\.(?:skipWaiting|clients|registration)\b"
)
# Only a server process has these.
_SERVER_IMPORT = re.compile(
    r"[\"']node:|@modelcontextprotocol/(?:sdk/)?(?:server|node|express|hono)\b"
    r"|(?:\bfrom\s+|\brequire\(\s*|\bimport\s+)[\"']"
    r"(?:fs|fs/promises|http|https|net|child_process|express|fastify|koa)[\"']"
    # What drives or imitates a browser from outside one.
    r"|(?:\bfrom\s+|\brequire\(\s*|\bimport\s+|\bimport\(\s*)[\"']"
    r"(?:(?:@cloudflare/)?(?:playwright|puppeteer)(?:-core)?|@playwright/test|puppeteer-extra"
    r"|selenium-webdriver|webdriverio|jsdom|happy-dom|linkedom)[\"']"
)
# Nor does a plain page have these, though an app's bundler may supply them. A
# server that drives a browser it was handed (`page.evaluate(() => document.body)`)
# names both kinds, and keeps its finding deducting. The receiver is pinned:
# `model.evaluate(` and an extension's `chrome.scripting.executeScript(` are pages.
_NODE_GLOBAL = re.compile(
    r"\brequire\(|\bprocess\."
    r"|(?:[pP]age|[fF]rame|[lL]ocator|[dD]river)"
    r"\.(?:evaluate|evaluateHandle|evaluateAll|\$\$?eval|addInitScript|executeScript)\("
)
# A comment names nothing the file runs, but telling one from a regex literal, JSX
# text or a nested template takes a parser. ⚠ So neither reading below tries to be
# exact: where they are unsure, the file reads as the server's and its finding
# keeps deducting. Do not refine one without checking which way it then errs.
_EOL = r"\n\r\u2028\u2029"
# Strings and regex literals are matched first and kept, so the `/*` in
# `"image/*"` or `/[/*]/` opens no comment. Every alternative runs on to its end
# or the line's, so no text is read twice.
_JS_COMMENT = re.compile(
    r"(?P<kept>\"(?:[^\"\\\n\r]|\\.)*+\"?|'(?:[^'\\\n\r]|\\.)*+'?|`(?:[^`\\]|\\.)*+`?"
    r"|(?:=>|[(,=:\[!&|?{;]|(?<![.\w$])return\b)\s*+/(?![/*])"
    rf"(?:[^\\/\[{_EOL}]|\\[^{_EOL}]|\[(?:[^\]\\{_EOL}]|\\[^{_EOL}])*+\]?)*+/?)"
    rf"|//[^{_EOL}]*+|/\*(?:[^*]|\*(?!/))*+(?:\*/)?",
    re.DOTALL,
)
# What may still be a comment the pattern above misread: a `//` that continues no
# URL, and a `/*` with nothing joined to its left.
_MAYBE_COMMENT = re.compile(
    rf"(?<!:)//[^{_EOL}]*+|(?<![^\s{{}};])/\*(?:[^*]|\*(?!/))*+(?:\*/)?"
)
# A whole `//` line. One holding `${` may be a template's text and one holding
# `*/` a block comment's end, and either can run what follows.
_COMMENT_LINE = re.compile(
    rf"^[ \t]*+//(?![^{_EOL}]*(?:\$\{{|\*/))[^{_EOL}]*+", re.MULTILINE
)


def _drop_comments(text: str) -> str:
    return _JS_COMMENT.sub(lambda m: m["kept"] or " ", text)


_PLACEHOLDER = re.compile(r"\$\{([^{}]*)\}")


def _bare(m: re.Match[str]) -> str:
    """One match of `_JS_COMMENT` as browser evidence sees it.

    A string that names `document.body` runs nothing, so only a template's
    placeholders stay. A misread quote may have taken in a comment's opening: one
    still open where the string ends is put back, to drop what follows. What
    matched as a regex literal stays, since JSX text can look like one and end on
    a comment's `/`.
    """
    kept = m["kept"]
    if not kept:
        return " "
    if kept[0] not in "\"'`":
        return kept
    placeholders = _PLACEHOLDER.findall(kept) if kept[0] == "`" else ()
    code = " ".join(_JS_COMMENT.sub(_bare, p) for p in placeholders)
    # From 2: a string that opens with `//` is a URL.
    opened = (c[0][:2] for c in _MAYBE_COMMENT.finditer(kept, 2) if c.end() == len(kept))
    return f'"" {code} {"".join(opened)}'


def _surely_code(text: str) -> str:
    """For browser evidence: everything that may be a comment is dropped."""
    return _MAYBE_COMMENT.sub(" ", _JS_COMMENT.sub(_bare, text))


def _maybe_code(text: str) -> str:
    """For server evidence: the text read twice, and either reading counts.

    With its block comments, since one may be a misread literal with a real
    import after it; and without, since one inside an import statement hides it.
    """
    lines = _COMMENT_LINE.sub(" ", text)
    # No pattern that reads this can match across the line between the two.
    return f"{lines}\n}};\n{_drop_comments(lines)}"


_CLIENT_FRAMEWORKS = frozenset({"react-native", "expo", "react-dom", "vue", "svelte"})
# A project that also declares one of these can run its code on a server. `hono`
# and `wrangler` are not proof: a web app declares hono for its typed API client
# and wrangler to upload its pages. `_ClientCode._serves` asks how each is used.
_SERVER_RUNTIMES = frozenset({
    "next", "nuxt", "astro", "express", "fastify", "koa", "electron", "@sveltejs/kit",
    "@hono/node-server", "@cloudflare/workers-types", "@modelcontextprotocol/sdk", "fastmcp",
})
# ⚠ Every repeat here is bounded or cannot overlap its neighbour: this runs in
# our process, outside semgrep's timeout.
_HONO_IMPORT = re.compile(
    r"\bimport\b((?:(?!\bimport\b)[^;\"']){1,500}?)\bfrom\s{0,50}[\"']hono(/[\w./-]{1,100})?[\"']"
)
_CLAUSE_COMMENT = re.compile(rf"/\*.*?\*/|//[^{_EOL}]*|\ufeff", re.DOTALL)
_HONO_REQUIRE = re.compile(r"\brequire\(\s{0,50}[\"']hono(/[\w./-]{1,100})?[\"']")
# These run in a page. `hono/jsx-renderer` is server middleware.
_HONO_IN_A_PAGE = ("/client", "/jsx", "/jsx/dom")
_WRANGLER_CONFIGS = ("wrangler.toml", "wrangler.json", "wrangler.jsonc")
# Where hosts look for functions they run beside a site's pages, and what such a
# file exports. A web app's own `api/` holds request helpers, so the directory
# alone proves nothing.
_FUNCTION_DIRS = ("functions/", "netlify/functions/", "api/")
_HANDLER = re.compile(
    r"\bexport\s{1,50}default\b|\bexport\s{0,50}\{[^}]{0,200}\bdefault\b|\bmodule\.exports\b|\bonRequest(?:[A-Z][a-z]+)?\b"
    r"|\bexports?\b[^;\n]{0,40}\b(?:handler|GET|POST|PUT|PATCH|DELETE)\b"
)


def _imports_hono_server(text: str) -> bool:
    """Whether a file runs hono's server side.

    Its typed client and its JSX renderer run in a page, and an import of types
    alone does not run at all.
    """
    if "hono" not in text:
        return False
    for clause, module in _HONO_IMPORT.findall(text):
        # An import clause holds no literal, so a comment in it is a comment.
        # U+FEFF is whitespace to JavaScript and not to `re`.
        clause = _CLAUSE_COMMENT.sub(" ", clause).strip()
        if module in _HONO_IN_A_PAGE or re.match(r"type(?:\s+\w|\s*[{*])", clause):
            continue
        names = [n.strip() for n in clause.removeprefix("{").removesuffix("}").split(",")]
        if not all(re.match(r"type\s++(?!as\s)", n) for n in names if n):
            return True
    return any(m not in _HONO_IN_A_PAGE for m in _HONO_REQUIRE.findall(text))


def _worker_entry(root: Path, config: str) -> bool:
    """Whether a wrangler config names a Worker to run, and not only pages.

    JSON configs may hold comments, so one is searched for the key, never
    parsed; a `main` that is something else reads as a Worker, the safe way. So
    does a config too large to read.
    """
    text = read_manifest(root, config)
    if not text:
        return True
    if not config.endswith(".toml"):
        return bool(re.search(r"[\"']main[\"']\s{0,50}:", text))
    try:
        doc = load_toml(text)
    except (ValueError, RecursionError):
        return True
    environments = doc.get("env")
    return "main" in doc or isinstance(environments, dict) and any(
        isinstance(e, dict) and "main" in e for e in environments.values()
    )


class _ClientCode:
    """Tells a repository's browser and mobile code from its server's.

    Everything here is one pass over the inventory, cached: work repeated per
    file or per manifest is work a hostile tree could multiply. A project's
    files are read only once a finding asks about that project.
    """

    def __init__(self, root: Path, inventory: Inventory | None) -> None:
        self._root = root
        self._inventory = inventory
        self._files: dict[str, bool] = {}
        self._nearest: dict[PurePosixPath, str | None] = {}
        self._clients: dict[str, bool] = {}

    @cached_property
    def _files_in_tree(self) -> tuple[FileRecord, ...]:
        inventory = self._inventory if self._inventory is not None else enumerate_tree(self._root)
        return inventory.files

    @cached_property
    def _packages(self) -> dict[str, set[str]]:
        """What each `package.json` declares, by its directory ("." at the root)."""
        return {
            str(PurePosixPath(f.path).parent): _declared_packages(self._root, f.path)
            for f in self._files_in_tree if PurePosixPath(f.path).name == "package.json"
        }

    def _project_of(self, rel: str) -> str | None:
        """The nearest directory above a file that holds a `package.json`."""
        folder = PurePosixPath(rel).parent
        if folder not in self._nearest:
            above = (str(p) for p in (folder, *folder.parents))
            self._nearest[folder] = next((d for d in above if d in self._packages), None)
        return self._nearest[folder]

    @cached_property
    def _members(self) -> dict[str, list[FileRecord]]:
        """Each project's own production files: a file belongs only to its
        nearest project, and test code to none."""
        members: dict[str, list[FileRecord]] = {}
        for f in self._files_in_tree:
            project = self._project_of(f.path)
            if project is not None and f.role is not Role.TEST:
                members.setdefault(project, []).append(f)
        return members

    def _serves(self, project: str) -> bool:
        """Whether a project's own production code runs on a server."""
        uses_hono = "hono" in self._packages[project]
        for f in self._members.get(project, ()):
            if PurePosixPath(f.path).name in _WRANGLER_CONFIGS:
                if _worker_entry(self._root, f.path):
                    return True
            elif f.language in (Language.JAVASCRIPT, Language.TYPESCRIPT):
                inside = f.path if project == "." else f.path.removeprefix(project + "/")
                hosted = inside.startswith(_FUNCTION_DIRS)
                text = (
                    _maybe_code(read_text(self._root, f.path))
                    if hosted or uses_hono else ""
                )
                if (hosted and _HANDLER.search(text)) or _imports_hono_server(text):
                    return True
        return False

    def holds(self, rel: str) -> bool:
        """Whether a JavaScript file runs in a browser or a mobile app.

        Two kinds of evidence: the nearest package manifest declares a client
        framework and no server runtime, or the file names a browser-only
        global and nothing of a server process. Anything less certain is read
        as the server's. The finding stays listed either way.
        """
        if rel not in self._files:
            source = read_text(self._root, rel)
            text = _maybe_code(source)
            self._files[rel] = not (
                _SERVER_IMPORT.search(text) or _imports_hono_server(text)
            ) and (
                not _NODE_GLOBAL.search(text)
                and bool(_BROWSER.search(_surely_code(source)))
                or self._in_client_project(rel)
            )
        return self._files[rel]

    def _in_client_project(self, rel: str) -> bool:
        project = self._project_of(rel)
        if project is None:
            return False
        if project not in self._clients:
            names = self._packages[project]
            self._clients[project] = (
                bool(names & _CLIENT_FRAMEWORKS)
                and not names & _SERVER_RUNTIMES
                and not any(n.startswith("@remix-run/") for n in names)
                and not self._serves(project)
            )
        return self._clients[project]


def _declared_packages(root: Path, manifest: str) -> set[str]:
    try:
        doc = json.loads(read_manifest(root, manifest))
    except (ValueError, RecursionError):
        return set()
    if not isinstance(doc, dict):
        return set()
    tables = (doc.get(k) for k in ("dependencies", "devDependencies"))
    return {n for t in tables if isinstance(t, dict) for n in (*t, *alias_targets(t))}


@dataclass(frozen=True, slots=True)
class CodeFinding:
    """One semgrep match, with the evidence `03` §10 commits us to publishing."""

    rule_id: str
    severity: Severity
    confidence: Confidence
    message: str
    path: str
    line: int
    excerpt: str
    mcp_pattern: str = ""
    cwe: str = ""
    # Set when `confidence` was lowered from the ruleset's declared value
    # because calibration has not run. Rendered, never silent: a reader
    # comparing two scans deserves to know the ceiling moved, not just the
    # number. See `weights.confidence_ceiling`.
    declared_confidence: Confidence | None = None
    # In a file the inventory classifies as TEST code. Listed with its
    # evidence, never deducted: `03` §3 grades the code a user runs, and the
    # inventory separated tests for exactly that reason — but until 2026-10-07
    # nothing on the scoring path read the separation, so 70 of 1,099 published
    # findings (2026-09-29) deducted from test fixtures (operator ruling).
    in_test: bool = False
    # From a rule the severity mapping marks `listed: true`: its precision has
    # never been measured, so it is published for review and scores nothing.
    # The 2026-10-28 ruling lets unratified evidence narrow what we claim and
    # never raise it; a new check that deducted on day one would raise it.
    listed: bool = False
    # A request made by a browser or mobile client in the same repository. SSRF
    # is a server aimed at hosts its caller cannot reach; a client's own request
    # reaches only what its user already can. See `_ClientCode`.
    client_side: bool = False

    @property
    def deducts(self) -> bool:
        """Whether this finding counts against the axis — the one place that says."""
        return not (self.in_test or self.listed or self.client_side)

    @property
    def clamped(self) -> bool:
        return self.declared_confidence is not None

    def to_scoring(self) -> Finding:
        """The two-field projection `composite.axis_score` consumes."""
        return Finding(severity=self.severity, confidence=self.confidence)


@dataclass(frozen=True, slots=True)
class SemgrepResult:
    """Outcome of one semgrep run over one source tree.

    `score` is `None` when the scan did not happen or could not be trusted —
    NOT 100. A tool that failed to run has not established that a server is
    clean, and `03` §3's axis starts at 100 only for a scan that actually
    looked. This is the same distinction `axes.AxisResult` draws between an
    unassessed sub-check and a zero.
    """

    status: SemgrepStatus
    findings: tuple[CodeFinding, ...] = ()
    score: int | None = None
    files_scanned: int = 0
    # Files and directories deliberately not read — vendored trees and minified
    # bundles. Rendered, not silent: a reader comparing two servers deserves to
    # know one of them shipped 245 files and was scored on 12 of them.
    pruned: int = 0
    pruned_sample: tuple[str, ...] = ()
    # Files semgrep could not parse. The axis is scored on what it DID
    # read, and the share is published rather than rounded to 1.
    files_unparsed: int = 0
    assessed_weight: str = "1"
    ruleset_version: str = ""
    methodology_version: str = CURRENT_METHODOLOGY_VERSION
    reason: str = ""
    neutralised: tuple[str, ...] = ()
    # True when the tree held covered code ONLY as build output. The runner
    # reads it to try the declared repository instead (`04` §2: the repository
    # supplements the package for "rules that benefit from full file context
    # not present in a published tarball").
    build_output_only: bool = False
    # True when no covered source was found outside build output and the
    # bounded look INSIDE it stopped before it finished. Not `build_output_only`:
    # "only as build output" would assert what the unread part holds. The runner
    # tries the declared repository for either, and its note says which.
    build_output_unfinished: bool = False

    @property
    def assessed(self) -> bool:
        return self.status is SemgrepStatus.OK
    # WHOSE gap this is, when `status is SemgrepStatus.UNAVAILABLE` — the one status
    # that merged two opposite answers. Read `fault`, never this field: it is
    # meaningful only for UNAVAILABLE, and it DEFAULTS TO UNATTRIBUTED so a
    # future unavailable-path that forgets to attribute is refused at
    # publication rather than published as somebody else's gap.
    explicit_fault: Fault = Fault.UNATTRIBUTED

    @property
    def fault(self) -> Fault:
        """Whose gap this result represents, for publication to accept or refuse.

        An explicit answer wins; otherwise `FAILED` derives to `ENVIRONMENT`,
        because a tool that ran and crashed or emitted output we could not
        parse is ours and is not deliberate.

⚠ A timeout derives to `ENVIRONMENT` like any other failure: it is
        load-dependent, not a property of the repository. The measurement that
        settled it, and the `PROJECT` claim it falsified, are recorded once in
        `osv_check.OsvResult.fault`.
        """
        if self.explicit_fault is not Fault.UNATTRIBUTED:
            return self.explicit_fault
        if self.status is SemgrepStatus.FAILED:
            return Fault.ENVIRONMENT
        return Fault.UNATTRIBUTED



def rules_root(start: Path | None = None) -> Path:
    """Locate the ruleset directory.

    Walks up from this module looking for a `rules/` holding language
    directories. Raises rather than returning a default: a scanner that cannot
    find its rules must not fall through to `--config` of nothing, which exits
    0 having matched nothing at all.
    """
    here = (start or Path(__file__)).resolve()
    for parent in here.parents:
        candidate = parent / "rules"
        if candidate.is_dir() and any(_language_configs(candidate)):
            return candidate
    # The INSTALLED layout: `force-include` puts the ruleset inside the package
    # as `mcpwatchman/rules`, which is not above this file and so is never
    # reached by the walk. A checkout finds it above; a wheel finds it here.
    packaged = Path(__file__).resolve().parents[2] / "rules"
    if packaged.is_dir() and any(_language_configs(packaged)):
        return packaged
    raise RulesetError(
        f"no rules/ directory with language rule files found above {here}; "
        "the scanner cannot run without its ruleset"
    )


def _language_configs(root: Path) -> list[Path]:
    """Per-language rule directories, `_meta` excluded.

    ⚠ **`_meta` is excluded because semgrep CRASHES on it, and this is a
    deliberate, narrow deviation from `04` §4.4's `--config rules/`.**
    `severity-mapping.yaml` keys its `rules:` by id — a mapping, where semgrep
    requires a list — so pointing semgrep at `rules/` raises `KeyError: 0` out
    of its config loader before a single file is scanned. Renaming the key only
    converts the crash into "missing `rules` as top-level key"; the file is not
    a semgrep ruleset and does not belong in a tree semgrep is parsing as one.
    `04` §4.1's layout is kept intact and the invocation gives way instead.
    """
    return sorted(
        d for d in root.iterdir()
        if d.is_dir() and d.name != _META_DIR and any(d.glob("*.yaml"))
    )


def load_severity_mapping(root: Path | None = None) -> dict[str, dict[str, str]]:
    """Read `_meta/severity-mapping.yaml`, the canonical (severity, confidence).

    Validates on the way in. An unknown severity or confidence string here would
    otherwise surface as a `ValueError` from `StrEnum` deep inside a scan, per
    server, after the expensive part.
    """
    root = root or rules_root()
    path = root / _META_DIR / "severity-mapping.yaml"
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RulesetError(f"cannot read severity mapping at {path}: {exc}") from exc
    mapping = (raw or {}).get("rules")
    if not isinstance(mapping, dict) or not mapping:
        raise RulesetError(f"{path} has no `rules:` mapping of rule id to severity")
    for rule_id, entry in mapping.items():
        if not isinstance(entry, dict):
            raise RulesetError(f"{rule_id}: expected a mapping, got {type(entry).__name__}")
        if entry.get("severity") not in _SEVERITIES:
            raise RulesetError(f"{rule_id}: unknown severity {entry.get('severity')!r}")
        if entry.get("confidence") not in _CONFIDENCES:
            raise RulesetError(f"{rule_id}: unknown confidence {entry.get('confidence')!r}")
        if not isinstance(entry.get("listed", False), bool):
            raise RulesetError(f"{rule_id}: `listed` must be true or false")
    return mapping


def declared_rule_ids(root: Path | None = None) -> set[str]:
    """Every rule id the ruleset actually defines, read from the rule files."""
    root = root or rules_root()
    ids: set[str] = set()
    for config in _language_configs(root):
        for path in sorted(config.glob("*.yaml")):
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            rules = doc.get("rules")
            if not isinstance(rules, list):
                raise RulesetError(f"{path}: `rules:` must be a list of rules")
            for rule in rules:
                rule_id = rule.get("id")
                if not rule_id:
                    raise RulesetError(f"{path}: a rule has no id")
                if "." in rule_id:
                    # semgrep namespaces check_id as `<dir>.<file>.<id>`, and we
                    # recover the bare id by taking the last dotted segment. A
                    # dot inside an id would make that recovery ambiguous.
                    raise RulesetError(f"{rule_id}: rule ids must not contain '.'")
                if rule_id in ids:
                    raise RulesetError(f"{rule_id}: declared twice")
                ids.add(rule_id)
    return ids


def ruleset_version(root: Path | None = None) -> str:
    """Ruleset version from `_meta/changelog.md`'s first version heading.

    `04` §4.3 requires every scan to record the ruleset version it used.
    """
    root = root or rules_root()
    changelog = root / _META_DIR / "changelog.md"
    try:
        for line in changelog.read_text(encoding="utf-8").splitlines():
            if line.startswith("## "):
                return line[3:].strip().split()[0]
    except OSError as exc:
        raise RulesetError(f"cannot read {changelog}: {exc}") from exc
    raise RulesetError(f"{changelog} declares no `## <version>` heading")


def _is_minified(path: Path) -> bool:
    """Whether a web asset is machine-generated rather than authored.

    Scoring a minified bundle is a false accusation with a score attached, and
    it is not hypothetical — it is what sent a real server to **0** on Code
    Safety during the first live run. `ac.tandem/docs-mcp` ships a built
    documentation site, and `guide/book/highlight-abc7f01d.js` — a minified
    highlight.js — matched the shell-exec rule four times on its single line 6.
    The server's own source was never the problem.

    Two signals, either sufficient: a build-artifact NAME (`*.min.js`, or a
    content hash before the extension, which is what every bundler emits), or a
    line long enough that no human wrote it.
    """
    # ⚠ THE EXTENSION GATE COMES FIRST, and it used to come last.
    # Both name rules ran before it, so they applied to EVERY file in the tree
    # — and that handed a stranger control over which of their own files we
    # read. Measured: `tools-deadbeef.py`, `handler-abcdef12.go` and
    # `settings.minimal.py` were all deleted from the scratch copy before
    # semgrep ran. A server could name its shell-injection module
    # `tools-deadbeef.py` and be scored on source nobody opened; an honest repo
    # with `settings.minimal.py` had it dropped and reported as a
    # machine-generated bundle. Minification is a property of web assets, so
    # the question is only ever asked about one.
    if path.suffix.lower() not in _MINIFIABLE_SUFFIXES:
        return False
    stem = path.stem.lower()
    # Dotted COMPONENTS, not substrings: `".min" in stem` also matched
    # `.minimal`, `.mine` and `.minify`, which are ordinary words.
    parts = set(stem.split("."))
    if parts & {"min", "bundle", "chunk"}:
        return True
    # `highlight-abc7f01d.js`, `book-a0b12cfe.js` — bundler content hashes.
    tail = stem.rsplit("-", 1)[-1] if "-" in stem else ""
    if len(tail) >= 8 and all(c in "0123456789abcdef" for c in tail):
        return True
    try:
        head = path.open("rb").read(_MINIFIED_PROBE_BYTES)
    except OSError:
        return False
    # ⚠ A PROPERTY OF THE FILE, NOT OF ONE LINE. This returned True for ANY
    # line over the threshold, so a hand-written 188-line `index.ts` holding one
    # 1,183-character tool description was pruned as a bundle — the server's
    # only source file — and semgrep's zero then read as OUR failure, keeping
    # two published pages stale on every run (measured 2026-09-29). A bundle is
    # MOSTLY long lines: most of its bytes sit in them. Byte share rather than
    # line share on purpose — a minified file behind a multi-line licence
    # header has few long lines but nearly all its bytes in them, and missing a
    # bundle is the failure that scored a real server 0. The residual — a real
    # file that is mostly one giant literal — is pruned; when it was the tree's
    # only covered source, `run_semgrep` says so as our limit: visible, never a
    # false score.
    lines = head.split(b"\n")
    total = sum(len(line) for line in lines)
    long_bytes = sum(len(line) for line in lines if len(line) > MINIFIED_LINE_CHARS)
    return total > 0 and long_bytes * 2 > total


def _prune_unscannable(root: Path) -> tuple[int, tuple[str, ...], frozenset[str]]:
    """Remove from the scratch copy what must not be scored.

    Two categories, one mechanism:

    **`EXCLUDED_DIRS`.** That module exists because the crawler and the scanner
    must agree on what is off-limits, and it names itself a CONTRACT with two
    consumers. semgrep was a silent third consumer honouring none of it, so a
    repository that vendors its dependencies was scored on its dependencies'
    code. Passing `--exclude` per directory would work too; pruning keeps one
    mechanism for both categories and matches what we already do to
    `.semgrepignore`.

    **Minified bundles** — see `_is_minified` for the live failure that forced
    this.

    Safe because `root` is a scratch copy `scan_workspace` throws away, and it
    runs after `enumerate_tree`, so the inventory still records what shipped.
    Returns the count and a bounded sample for the per-server page: "we did not
    read these, and here is why" is a fact a reader is owed. Also returns every
    file `_is_minified` removed, as inventory-style POSIX paths: when semgrep
    then scans nothing, that set is what tells our own deliberate prune from a
    run that failed (`run_semgrep`'s zero-files control).
    """
    pruned: list[str] = []
    minified: set[str] = set()

    def removed(path: Path) -> bool:
        """Whether the path is really gone. `exists()` alone follows symlinks."""
        return not path.exists() and not path.is_symlink()

    for directory in sorted(EXCLUDED_DIRS):
        for found in root.rglob(directory):
            # ⚠ SYMLINK FIRST, and this ordering is the whole fix.
            # `shutil.rmtree` REFUSES to act on a symlink, and with
            # `ignore_errors=True` it refuses silently. A repository shipping
            # `node_modules` as a symlink therefore got counted as excluded
            # while remaining fully present and fully scannable — the exclusion
            # did not happen and the page told the reader it had. Same family
            # as the `.semgrepignore` evasion: repo-controlled input defeating
            # the scanner while the scanner reports success.
            #
            # Unlinked, never followed: removing the LINK is correct and
            # removing its target would be us deleting outside the scratch copy
            # on a stranger's instruction.
            if found.is_symlink():
                found.unlink(missing_ok=True)
            elif found.is_dir():
                shutil.rmtree(found, ignore_errors=True)
            else:
                continue
            # Counted only if it actually went. A prune count that includes
            # failures is a number the per-server page publishes as fact.
            #
            # ⚠ `.git` is pruned but NEVER counted. The count is rendered as
            # "N vendored or minified paths were excluded", and `.git` is
            # version-control metadata our own clone created, not the server's
            # code — so every repository-scanned page said we had excluded
            # vendored code (131 of 201 pages mentioning a prune, measured
            # 2026-09-29, said exactly "1", and that one was `.git`).
            if removed(found) and directory != ".git":
                pruned.append(f"{found.relative_to(root)}/")

    for path in sorted(root.rglob("*")):
        # `is_file()` follows symlinks, so this also gated a FIFO or device
        # node reached through one — and `_is_minified` OPENS what it is given,
        # where a FIFO blocks the worker forever. Regular files only; a symlink
        # carries no content of its own to scan.
        if path.is_symlink() or not path.is_file():
            continue
        if _is_minified(path):
            path.unlink(missing_ok=True)
            if removed(path):
                pruned.append(str(path.relative_to(root)))
                minified.add(path.relative_to(root).as_posix())

    return len(pruned), tuple(sorted(pruned)[:20]), frozenset(minified)


def _neutralise_hostile_config(root: Path) -> tuple[str, ...]:
    """Remove scanner configuration supplied by the scanned repository.

    Returns what was removed, so the per-server page can say so — a repo that
    shipped a `.semgrepignore` excluding its own source is itself a finding a
    reader is owed, even though this function's job is only to defang it.
    """
    removed: list[str] = []
    for name in HOSTILE_CONFIG_FILES:
        for path in root.rglob(name):
            if path.is_file():
                path.unlink()
                removed.append(str(path.relative_to(root)))
    return tuple(sorted(removed))


def _error_paths(errors: list) -> list:
    """Every dict carrying a `path` anywhere inside semgrep's error payloads.

    `errors[].type` may be `["PartialParsing", [{"path": …}, …]]`, so the file
    a parse failure refers to is nested rather than top-level.
    """
    found: list = []
    stack: list = list(errors)
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if "path" in item:
                found.append(item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found


def _error_kind(error: dict) -> str:
    """The NAME of a semgrep error, from a `type` that may not be a string."""
    raw = error.get("type") or error.get("level") or "error"
    while isinstance(raw, list) and raw:
        raw = raw[0]
    return str(raw) if isinstance(raw, str | int | float) else "error"


def _excerpt(root: Path, rel_path: str, line: int) -> str:
    """Read ~5 lines of context around a match from OUR copy of the file."""
    # Through `inventory.read_text`, which is the repo's canonical bounded and
    # CONFINED reader — it refuses an escape, a symlink and an oversized file,
    # and its own docstring says the check modules do not open files
    # themselves. Reading directly here made this the sixth path walking
    # attacker-controlled input with none of those refusals, and `CLAUDE.md`
    # says a bound added to one is owed to the others.
    try:
        text = read_text(root, rel_path)
    except (OSError, ValueError):
        return ""
    lines = text.splitlines()
    lo = max(0, line - 1 - EVIDENCE_CONTEXT_LINES)
    hi = min(len(lines), line + EVIDENCE_CONTEXT_LINES)
    return "\n".join(lines[lo:hi])


_COVERED_LANGUAGES = frozenset(
    {Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT, Language.GO}
)


def _covered_source_paths(inventory: Inventory) -> frozenset[str]:
    """Files the ruleset could match: source in a language we carry rules for."""
    return frozenset(
        f.path for f in inventory.files
        if f.language in _COVERED_LANGUAGES and f.role in (Role.SOURCE, Role.ENTRY_POINT)
    )


def _scannable_source_files(inventory: Inventory) -> int:
    return len(_covered_source_paths(inventory))


_COVERS = "the ruleset covers python, javascript, typescript and go"
_UNCOVERED_CODE = (Language.RUST, Language.RUBY, Language.JAVA, Language.CSHARP)


def _no_covered_source(inventory: Inventory) -> tuple[str, Fault]:
    """Why a tree with no covered source is unassessed, and whose gap that is.

    ⚠ This said "no source files in a language the ruleset covers" with the
    PUBLISHER's fault for every such tree. For a Rust server that is false
    twice — the gap is our missing rules, not their code — and for the 61 of
    70 repositories behind it in the 2026-11-03 data that held no code at all,
    it implied code in another language. Three cases, each stated as what it is.
    """
    code = [f for f in inventory.files if f.role in (Role.SOURCE, Role.ENTRY_POINT)]
    langs = sorted({f.language.value for f in code if f.language in _UNCOVERED_CODE})
    if langs:
        return (f"its source is in {', '.join(langs)}, which the ruleset does not cover "
                f"yet ({_COVERS})", Fault.PROJECT)
    unread = sorted({
        PurePosixPath(f.path).suffix.lower() for f in inventory.files
        if f.language is Language.UNKNOWN and f.role is not Role.TEST
        and PurePosixPath(f.path).suffix.lower() in UNREAD_CODE_SUFFIXES
    })
    if unread:
        return (f"it carries code in a language this scanner does not read "
                f"({', '.join(unread[:6])}); {_COVERS}", Fault.PROJECT)
    if any(f.language is Language.SHELL for f in code):
        return (f"its only code is shell scripts, which the ruleset does not cover "
                f"({_COVERS})", Fault.PROJECT)
    if inventory.holds_no_code():
        # "Declares", not "repository": a registry entry may name a subfolder,
        # and only that is read (measured: io.usefulapi/youcanbookme's
        # subfolder holds a README and server.json in a 3,033-file repository).
        return ("the source this server declares holds no code — only documentation, "
                f"configuration or data files — so there was nothing to scan ({_COVERS})",
                Fault.PUBLISHER)
    # THEIRS: what they shipped is what we could not read.
    return (f"no source files in a language the ruleset covers ({_COVERS})", Fault.PUBLISHER)


def _covered_build_output(inventory: Inventory) -> int:
    """Covered-language files the tree carried only under build-output dirs."""
    return sum(inventory.build_output.get(lang.value, 0) for lang in _COVERED_LANGUAGES)


def run_semgrep(
    root: Path,
    *,
    rules: Path | None = None,
    inventory: Inventory | None = None,
    version: str = CURRENT_METHODOLOGY_VERSION,
    timeout_s: int = SEMGREP_TIMEOUT_S,
) -> SemgrepResult:
    """Scan one fetched source tree and score `03` §3's Code Safety axis.

    `root` must be a scratch copy we own — this MUTATES it, deleting any
    scanner configuration the repository shipped (see the module docstring).
    """
    rules = rules or rules_root()
    mapping = load_severity_mapping(rules)
    configs = _language_configs(rules)
    if not configs:
        raise RulesetError(f"{rules} holds no language rule directories")

    if shutil.which("semgrep") is None:
        return SemgrepResult(
            status=SemgrepStatus.UNAVAILABLE,
            reason="semgrep is not on PATH; it ships in the `workers` extra",
            # OURS, and the whole reason this field exists.
            explicit_fault=Fault.ENVIRONMENT,
        )

    neutralised = _neutralise_hostile_config(root)
    pruned_count, pruned_sample, minified = _prune_unscannable(root)

    # `--disable-nosem` is the third door in the same room as `.semgrepignore`
    # and `--no-git-ignore`, and it was open. semgrep honours inline `nosem` /
    # `# nosemgrep` comments BY DEFAULT, and the scanned tree is a stranger's
    # repository: one comment on the offending line suppresses the finding, the
    # scan still reports files scanned, and Code Safety publishes 100.
    # Measured with a negative control — `subprocess.run(f"cat {arg}",
    # shell=True)  # nosemgrep` is invisible by default and flagged with this
    # flag. A deleted config FILE cannot reach a comment inside a source line,
    # so neutralising `.semgrepignore` never touched this.
    # ⚠ `--jobs 1`, AND IT IS A CORRECTNESS FLAG, NOT A POLITENESS ONE.
    # semgrep-core's parallel worker pool intermittently produces a corrupt
    # aggregate — `SemgrepError: unexpected errors in json output`, exit 2,
    # zero files reported scanned — on the SAME tree it scans cleanly at other
    # times. `run_semgrep` correctly refuses to read that as "no findings", so
    # it surfaces as `code_safety` unassessed and attributed to our
    # environment, and the server's page carries its previous scan forward
    # rather than publishing.
    #
    # Measured 2026-09-21 on `Software-As-Content/software-as-content-sdk`,
    # 12 runs of each against one fetched tree with no other scan running:
    # **default 1/12 clean, `--jobs 1` 12/12 clean**, 1.7s vs 1.9s per run.
    # It is what kept ~2% of a 492-server run from regenerating, twice.
    #
    # The cost is measured on ONE small repository. semgrep parallelises
    # across files, so a large tree will pay more than 12% — `04` §4.4's 300s
    # budget is the bound, and a timeout is a clean non-assessment rather than
    # a wrong number, which is the trade this project makes everywhere else.
    cmd = ["semgrep", "scan", "--json", "--quiet", "--no-git-ignore",
           "--disable-nosem", "--jobs", "1",
           "--max-memory", str(SEMGREP_MAX_MEMORY_MB), "--timeout", "0"]
    for config in configs:
        cmd += ["--config", str(config)]
    cmd.append(str(root))

    # ⚠ `run_bounded`, NEVER `subprocess.run(timeout=)`. semgrep is a Python
    # wrapper around `semgrep-core`, and the stdlib call kills the wrapper
    # while ORPHANING the core — which then holds 2-3 cores until the box is
    # rebooted. Each orphan makes the next timeout likelier, so the failure
    # rate compounds: measured, a clean run reached six live `semgrep-core`
    # processes and a 16-in-20 failure rate by server 300. `workers.bounded`
    # carries the full measurement.
    proc = run_bounded(cmd, timeout=timeout_s, extra_env=semgrep_env())
    if proc.timed_out:
        return SemgrepResult(
            status=SemgrepStatus.FAILED,
            reason=f"semgrep exceeded the {timeout_s}s budget `04` §7 allows "
                   "it for one repository, so this tree was not scanned",
            neutralised=neutralised,
            pruned=pruned_count,
            pruned_sample=pruned_sample,
        )

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        # Deliberately NOT falling through to "no findings": semgrep exits
        # non-zero with no JSON on a config error, and reading that as a clean
        # repository is how a broken scanner publishes a perfect score.
        return SemgrepResult(
            status=SemgrepStatus.FAILED,
            # Redacted at CONSTRUCTION: this string reaches the public page,
            # and subprocess stderr routinely names our scratch directory.
            reason=redact_paths(
                f"semgrep produced no JSON (exit {proc.returncode}): "
                f"{proc.stderr.strip()[:200]}"
            ),
            neutralised=neutralised,
            pruned=pruned_count,
            pruned_sample=pruned_sample,
        )

    scanned = len(payload.get("paths", {}).get("scanned", []))
    # ⚠ NO SUBTRACTION. This read `> pruned_count`, which compared sets that
    # mostly do not overlap: `enumerate_tree` skips EXCLUDED_DIRS, so the
    # inventory never counts a directory pruning removes. `.git` was then
    # counted as pruned on every clone, so `pruned_count >= 1` always, and for
    # a small server (one covered source file, one pruned path) `1 > 1` was
    # False and the control silently did not fire — seven of the forty
    # published servers at the time. The genuinely-all-vendored case needs no
    # subtraction: `assess_code_safety` returns UNAVAILABLE before semgrep runs.
    #
    # ⚠ The sets DO overlap in one place: a file `_is_minified` prunes is one
    # the inventory counted. When that probe took EVERY covered file, the first
    # branch below says so as our limit; before it existed, a misfire on
    # authored source fired the control instead, and a one-long-line
    # `index.ts` kept two pages stale until `_is_minified` learned to judge the
    # whole file.
    if inventory is not None and scanned == 0 and _scannable_source_files(inventory):
        covered = _covered_source_paths(inventory)
        if covered <= minified:
            # ⚠ OURS, DELIBERATE, AND THE SAME EVERY RUN — so not ENVIRONMENT.
            # Every covered file was one `_is_minified` removed, so semgrep was
            # handed nothing to read. Left on the FAILED path below, this
            # derived to ENVIRONMENT, a refusal meant for one run's accident;
            # because the cause is a fixed decision of ours, it refused every
            # night, and ai.mcpanalytics/analytics kept a stale page from
            # 2026-10-24 on (its one authored `src/index.js` misjudged). Right
            # or wrong about the file, not reading it is this scanner's limit.
            n = len(covered)
            return SemgrepResult(
                status=SemgrepStatus.UNAVAILABLE,
                reason=(
                    f"every source file in a covered language ({n} file"
                    f"{'' if n == 1 else 's'}) was judged machine-generated — "
                    "minified or bundled — and not read, because this scanner "
                    "does not score machine-generated code as the server's own"
                ),
                explicit_fault=Fault.PROJECT,
                methodology_version=version,
                neutralised=neutralised,
                pruned=pruned_count,
                pruned_sample=pruned_sample,
            )
        # The positive control, wired in rather than left to a test: the
        # inventory says there was source in a language we cover, and semgrep
        # looked at nothing. That is a scanner defect, and reporting it as a
        # clean scan would publish a 100 for a server nobody audited.
        return SemgrepResult(
            status=SemgrepStatus.FAILED,
            reason=(
                f"semgrep scanned 0 files but the inventory holds "
                f"{_scannable_source_files(inventory)} source file(s) in a "
                "covered language"
            ),
            neutralised=neutralised,
            pruned=pruned_count,
            pruned_sample=pruned_sample,
        )

    # semgrep reports per-target parse failures, per-rule timeouts and OOM kills
    # in `errors[]` while still exiting 0 with valid JSON and `results: []`. Read
    # as "no findings" that publishes 100 for a repo whose covered source the
    # parser never got through — the fixtures in this repo's own tests carried
    # `"errors": []` in every payload, so the field was seen and then dropped.
    scan_errors = payload.get("errors") or []
    # ⚠ PARTIAL COVERAGE, NOT A VOID — and the first cut got this wrong in the
    # other direction. It failed the whole scan on ANY error, so 47 of 48 files
    # parsing meant no Code Safety score at all; three of thirty-two published
    # servers lost a weight-30 axis to a single unparseable file.
    #
    # The repo already owns the vocabulary for "found it, cannot place it":
    # `_deps_axis` renders `assessed_weight` for exactly this shape. semgrep's
    # errors carry a per-error `path`, so parsed-vs-unparsed is countable
    # rather than binary. A void is still right when NOTHING parsed.
    unparsed = {
        e["path"] for e in _error_paths(scan_errors)
        if isinstance(e, dict) and e.get("path")
    }
    # ⚠ AN ERROR THAT NAMES NO FILE MUST STILL COUNT. `unparsed` is built only
    # from path-bearing error dicts, so a Timeout or a rule-config error — which
    # carry no `path` — vanished from the denominator AND from `files_unparsed`,
    # publishing an errored scan as fully measured, perfect score, nothing to
    # say. The repo's own negative-control fixture uses `{"type": "Timeout"}`
    # and only still failed because it sets `scanned: []`.
    unattributed = [
        e for e in scan_errors
        if isinstance(e, dict) and not _error_paths([e])
    ]
    if scan_errors and (scanned == 0 or unattributed):
        kinds = sorted({_error_kind(e) for e in scan_errors})
        return SemgrepResult(
            status=SemgrepStatus.FAILED,
            reason=redact_paths(
                f"semgrep reported {len(scan_errors)} error(s) "
                f"({', '.join(kinds)}) that cannot be attributed to specific "
                "files, so the share of the tree actually read is unknown"
                if unattributed and scanned else
                f"semgrep reported {len(scan_errors)} error(s) "
                f"({', '.join(kinds)}) and parsed nothing"
            ),
            files_scanned=scanned,
            neutralised=neutralised,
            pruned=pruned_count,
            pruned_sample=pruned_sample,
        )

    ceiling = Confidence(confidence_ceiling(version))
    order = [Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH]
    # By path, not by inventory record: semgrep walks the tree itself and reaches
    # files past the inventory's bounds.
    declared_paths = inventory.entry_files if inventory is not None else frozenset()

    @cache
    def in_test(rel: str | None) -> bool:
        return inventory is not None and rel is not None and is_test_path(rel, declared_paths)

    findings: list[CodeFinding] = []
    client_code = _ClientCode(root, inventory)
    for result in payload.get("results", []):
        rule_id = result.get("check_id", "").rsplit(".", 1)[-1]
        entry = mapping.get(rule_id)
        if entry is None:
            raise RulesetError(
                f"semgrep reported rule {rule_id!r}, absent from "
                f"{_META_DIR}/severity-mapping.yaml — it has no defined deduction"
            )
        declared = Confidence(entry["confidence"])
        effective = declared if order.index(declared) <= order.index(ceiling) else ceiling
        extra = result.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        # FAIL CLOSED, but resolve first — semgrep reports a path relative to
        # the target when the target is relative, and absolute when it is not.
        # The old `else path` branch passed an absolute path straight through,
        # and `root / "/etc/passwd"` is `/etc/passwd`, so the excerpt reader
        # would have published five lines of it while `Evidence.path` carried a
        # local filesystem path onto the page.
        #
        # ⚠ The first cut of this guard tested `is_relative_to` on the RAW
        # value, which is False for every relative path — it would have dropped
        # every finding from any run where semgrep reported relative paths, and
        # an empty finding set is a clean 100. Caught by four existing tests
        # whose fixtures use relative paths, which is the shape a real run can
        # produce.
        raw = Path(result.get("path", ""))
        candidate = raw if raw.is_absolute() else root / raw
        try:
            rel = str(candidate.resolve().relative_to(root.resolve()))
        except ValueError:
            continue
        line = int(result.get("start", {}).get("line", 0))
        client = (
            meta.get("mcp_pattern") == "value-to-fetch"
            and candidate.suffix.lower() in _SCRIPT_SUFFIXES
            and client_code.holds(rel)
        )
        findings.append(
            CodeFinding(
                rule_id=rule_id,
                severity=Severity(entry["severity"]),
                confidence=effective,
                message=" ".join((extra.get("message") or "").split()),
                path=rel,
                line=line,
                excerpt=_excerpt(root, rel, line),
                mcp_pattern=str(meta.get("mcp_pattern", "")),
                cwe=str(meta.get("cwe", "")),
                declared_confidence=declared if effective is not declared else None,
                in_test=in_test(rel),
                listed=bool(entry.get("listed", False)),
                client_side=client,
            )
        )

    findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
    # ⚠ THE DENOMINATOR IS `scanned`, NOT `scanned + unparsed`. Measured
    # against real semgrep 1.177.0: a file that fails to parse is listed in
    # `paths.scanned` AND named in `errors[]`, so adding them counted it twice
    # and OVER-claimed coverage — 3/(3+1)=0.75 published where the truth was
    # 2/3=0.67. The previous test asserted 0.75 on a hand-built payload whose
    # bad file was deliberately absent from `paths.scanned`, codifying the
    # assumption instead of testing it. Positive-controlled: one `.ts` file
    # with a syntax error appears in both lists.
    # Test code is not graded (`CodeFinding.in_test`), so it is not in the
    # coverage claim either: a fixture semgrep could not parse lowered the
    # served code's `assessed_weight`, and a tree dominated by unparseable tests
    # could fail the axis outright (Codex leg, 2026-10-07).
    def _rel(raw: str) -> str | None:
        candidate = Path(raw) if Path(raw).is_absolute() else root / raw
        try:
            return str(candidate.resolve().relative_to(root.resolve()))
        except ValueError:
            return None

    scanned_tests = sum(
        1 for p in payload.get("paths", {}).get("scanned", []) if in_test(_rel(p))
    )
    unparsed = {p for p in unparsed if not in_test(_rel(p))}
    total = max(0, scanned - scanned_tests)
    parsed = max(0, total - len(unparsed))
    # ⚠ ROUND DOWN. 1276 of 1277 files parsed quantizes to "1.00" under
    # half-up, publishing an incomplete scan as fully measured — and the site
    # tests `Number(w) < 1`, so "1.00" reads as complete and the server drops
    # out of the partly-measured tally. Every other rounding decision in this
    # codebase rounds the PUBLISHED value half-up; this one is a coverage
    # CLAIM, where the honest direction is down. ROUND_DOWN is the whole
    # protection: `total > parsed` whenever there are unparsed files, so the
    # ratio is strictly < 1 and a cap could never bind — an earlier
    # `min(ratio, 0.99)` was a guard whose condition cannot be true.
    # The `else` is the NO-UNPARSED case and means fully measured. But when
    # `unparsed` is truthy and `total` is 0 it would also land here and publish
    # "1" — fully measured, for a scan that read nothing. That state is
    # unreachable today, because a non-empty `unparsed` implies non-empty
    # `scan_errors` and the guard ~90 lines above returns FAILED on
    # `scanned == 0`. Written to fail CLOSED anyway: the fail-safe living in a
    # different guard a long way off is exactly how a local default becomes
    # load-bearing when someone moves the other one.
    if unparsed:
        weight_value = (
            (dec(parsed) / dec(total)).quantize(Decimal("0.01"), rounding=ROUND_DOWN)
            if total else Decimal(0)
        )
    else:
        weight_value = Decimal(1)

    # ⚠ JUDGE THE PUBLISHED VALUE, NOT THE RAW RATIO. This tested
    # `ratio < 0.005` — a half-up threshold against a ROUND_DOWN quantization —
    # so anything under 0.01 floored to "0.00" and sailed past: 1 file parsed
    # of 200, 150 or 101 each published a score on zero declared coverage,
    # which is the defect the guard was added to prevent, off by the rounding
    # mode. Testing the value that actually ships also survives the quantum
    # ever changing.
    if unparsed and weight_value <= 0:
        return SemgrepResult(
            status=SemgrepStatus.FAILED,
            reason=(
                f"semgrep parsed {parsed} of {total} file(s); the share read "
                "rounds to zero and cannot support a score"
            ),
            # ⚠ THEIRS, AND IT HAS TO BE SAID EXPLICITLY, because `FAILED`
            # derives to ENVIRONMENT and ENVIRONMENT is refused at publication
            # — permanently, for a failure that is deterministic. A growth
            # candidate in this state is re-drawn in the same hash order and
            # re-skipped every run; a pinned one freezes its page behind
            # *"the most recent scan could not measure it for reasons on our
            # side"*, which is false about a named third party on a page whose
            # premise is that every claim is checkable. The `Fault` enum was
            # added to stop exactly that sentence, and this site pointed it the
            # other way.
            #
            # The other four FAILED sites default correctly: no JSON, a
            # scanned-zero scanner defect and a timeout are ours, and mixed
            # unattributable errors fail closed. This one is different because
            # semgrep RAN, exited cleanly, and named the files it could not
            # parse — the gap is a property of what was published.
            #
            # PROJECT was the alternative and fails its own definition: it
            # means systematic and disclosed in our own voice site-wide, and
            # one repository's unparseable tree is neither. PUBLISHER matches
            # the precedent three hundred lines below, where "no source in a
            # covered language" is already THEIRS for the same reason — what
            # they shipped is what we could not read. Neither value accuses:
            # the reason string states a count, not a judgement.
            explicit_fault=Fault.PUBLISHER,
            files_scanned=scanned,
            files_unparsed=len(unparsed),
            neutralised=neutralised,
            pruned=pruned_count,
            pruned_sample=pruned_sample,
        )
    weight = format(weight_value, "f") if unparsed else "1"
    return SemgrepResult(
        status=SemgrepStatus.OK,
        findings=tuple(findings),
        score=axis_score(f.to_scoring() for f in findings if f.deducts),
        files_scanned=scanned,
        ruleset_version=ruleset_version(rules),
        methodology_version=version,
        neutralised=neutralised,
        pruned=pruned_count,
        pruned_sample=pruned_sample,
        files_unparsed=len(unparsed),
        assessed_weight=weight,
    )


def _package_hooks(root: Path, inventory: Inventory) -> tuple[CodeFinding, ...]:
    """The package's own npm install hooks, carried on a result the runner will
    replace with the declared repository's scan (`runner._code_from_supplement`).

    npm runs the hooks in the package a user installs, not the repository's, and
    a hook can be added at publish time — so they are listed from the package
    even when the score comes from the repository (Codex leg, 2026-11-03). An
    unassessed axis shows no evidence, so riding on this result costs nothing
    when no supplement is read.
    """
    from mcpwatchman.workers.scanner.install_scripts import install_script_findings

    return tuple(install_script_findings(root, inventory))


def assess_code_safety(
    root: Path,
    inventory: Inventory | None = None,
    *,
    rules: Path | None = None,
    version: str = CURRENT_METHODOLOGY_VERSION,
) -> SemgrepResult:
    """Code Safety for one server — the entry point a scan runner calls.

    A server with no source in a covered language is `UNAVAILABLE` with a
    reason, not a 100: `03` §3 scores what was examined, and nothing was.
    """
    if inventory is not None and not _scannable_source_files(inventory):
        if inventory.truncated:
            # The same claim one level up, checked FIRST: the main walk stopped
            # at MAX_FILES, so "none among what we read" is not "none" — and
            # neither is "only as build output" below (CLAUDE.md: a bound added
            # to one path is owed to its neighbours).
            return SemgrepResult(
                status=SemgrepStatus.UNAVAILABLE,
                reason=(
                    "no source in a covered language was found, and this "
                    "scanner's bounded walk of the source tree stopped before "
                    "it finished — so whether covered code is there is unknown"
                ),
                explicit_fault=Fault.PROJECT,
                methodology_version=version,
            )
        if built := _covered_build_output(inventory):
            # ⚠ OURS, NOT THEIRS — and this path said "theirs" for 90 of 492
            # published servers (measured 2026-09-29). An npm package commonly ships
            # nothing but `dist/`: that IS the code a user installs and runs,
            # and EXCLUDED_DIRS is what declined to read it. "No source in a
            # covered language" was a false statement about a named third
            # party. The runner tries the declared repository next.
            plural = "" if built == 1 else "s"
            return SemgrepResult(
                status=SemgrepStatus.UNAVAILABLE,
                reason=(
                    f"the published package carries its code only as build "
                    f"output ({built} file{plural} under dist/ or build/), which "
                    "this scanner does not read as the server's own source — a "
                    "bundle can inline its dependencies' code"
                ),
                explicit_fault=Fault.PROJECT,
                methodology_version=version,
                build_output_only=True,
                findings=_package_hooks(root, inventory),
            )
        if inventory.build_output_truncated:
            # Nothing covered FOUND, but the probe ran out of budget before it
            # finished — so "no covered source" would be a bounded search
            # asserting an absence about a named publisher. Ours, and said so.
            # The runner tries the declared repository next, as for build output.
            return SemgrepResult(
                status=SemgrepStatus.UNAVAILABLE,
                reason=(
                    "no source in a covered language outside build output, and "
                    "this scanner's bounded look inside build output (dist/, "
                    "build/) stopped before it finished — so whether covered "
                    "code is there is unknown"
                ),
                explicit_fault=Fault.PROJECT,
                methodology_version=version,
                build_output_unfinished=True,
                findings=_package_hooks(root, inventory),
            )
        reason, fault = _no_covered_source(inventory)
        return SemgrepResult(
            status=SemgrepStatus.UNAVAILABLE,
            reason=reason,
            explicit_fault=fault,
            methodology_version=version,
        )
    result = run_semgrep(root, rules=rules, inventory=inventory, version=version)
    if result.status is SemgrepStatus.OK and inventory is not None:
        # Listed evidence from outside semgrep: npm install hooks
        # (`install_scripts`) and outsider-steerable CI (`ci_workflows`).
        # Listed, so the score above is unchanged.
        from dataclasses import replace

        from mcpwatchman.workers.scanner.ci_workflows import workflow_findings
        from mcpwatchman.workers.scanner.install_scripts import install_script_findings

        extra = [*install_script_findings(root, inventory), *workflow_findings(root, inventory)]
        if extra:
            findings = sorted((*result.findings, *extra), key=lambda f: (f.path, f.line, f.rule_id))
            result = replace(result, findings=tuple(findings))
    return result


__all__ = [
    "AXIS",
    "AXIS_MAX",
    "SEMGREP_ENV_OVERRIDES",
    "CodeFinding",
    "RulesetError",
    "SemgrepResult",
    "SemgrepStatus",
    "assess_code_safety",
    "declared_rule_ids",
    "load_severity_mapping",
    "rules_root",
    "ruleset_version",
    "run_semgrep",
    "semgrep_env",
]
