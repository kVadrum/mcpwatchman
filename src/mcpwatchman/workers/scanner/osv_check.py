"""osv-scanner execution and Dependency Health scoring (`04` §5, `03` §6).

Dependency Health is the second deduction-scored axis (weight 20) and it does
**not** share Code Safety's table. `03` §6 keys its deductions on
(severity, direct-vs-transitive) where `03` §3 keys on (severity, confidence),
and the values differ in every row. Both axes are "findings with stacking", so
calling `composite.axis_score` here would compile, run, and return a confidently
wrong number — which is why this module owns `dependency_axis_score` and why
`composite.axis_score`'s docstring names this module as the other table's owner.
What IS shared is the stacking ladder, and that has one home:
`composite.stacked_deduction`.

**Four things measured against osv-scanner 2.6.0 (2026-09-17) before writing
this, three of which contradict `04` §5.**

**The specified invocation produces no JSON.** `osv-scanner --format json
--recursive <dir>` is the v1 CLI; on v2 it prints a filesystem-walk log to
stdout — beginning, alarmingly, `Starting filesystem walk for root: /` — and
emits no JSON at all. The v2 form is `osv-scanner scan source --format json -r`.
Third specified invocation in this repository to have been silently wrong (after
`detect-secrets` and semgrep's `--config rules/`), and the same tell each time:
the failure reads as an absence of findings rather than as an error.

**Exit code 1 is SUCCESS.** osv-scanner exits 1 when it finds vulnerabilities
and 0 when it finds none, so `check=True` would turn every vulnerable server
into a scan failure and every clean one into a pass. Errors are 127 (bad path)
and 128 (nothing scannable), both with empty stdout.

**Count GROUPS, not vulnerabilities.** A group is one distinct vulnerability;
its aliases (PYSEC-…, GHSA-…, CVE-…) each appear as a separate entry in
`vulnerabilities`. Measured: jinja2 2.10 reports 12 vulnerabilities and 6
groups. Scoring the vulnerability list double-counts aliases and roughly doubles
the deduction — a false accusation that scales with how well-catalogued a CVE is.

**The CVSS score lives on the group, not the vulnerability.** Each
`vulnerabilities[].severity` came back `null`; `groups[].max_severity` carries
the score `03` §6 bands on.

**A missing CVSS is ABSTAINED, not assumed.** `03` §6 bands on CVSS and says
nothing about a vulnerability that has no score. Scoring it Low invents a band
the methodology does not define; scoring it Critical accuses on no evidence. It
is reported as a finding, excluded from the arithmetic, and counted in
`unscored_findings` so a surface cannot render the score as if it covered
everything.
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Iterable
from dataclasses import dataclass, replace
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from pathlib import Path, PurePosixPath

from mcpwatchman.workers.bounded import run_bounded
from mcpwatchman.workers.excluded import EXCLUDED_DIRS, HOSTILE_CONFIG_FILES
from mcpwatchman.workers.scanner.install_scripts import INSTALL_HOOKS
from mcpwatchman.workers.scanner.inventory import (
    MANIFEST_MAX_BYTES,
    FileRecord,
    Inventory,
    Role,
    alias_targets,
    load_toml,
    read_manifest,
)
from mcpwatchman.workers.scanner.reachability import Fault, redact_paths
from mcpwatchman.workers.scoring.composite import (
    AXIS_MAX,
    Severity,
    dec,
    round_half_up,
    stacked_deduction,
)
from mcpwatchman.workers.scoring.weights import CURRENT_METHODOLOGY_VERSION

AXIS = "dependency_health"

# `04` §7: "osv-scanner gets 3" of the 15-minute per-scan budget.
OSV_TIMEOUT_S = 180

# osv-scanner exits 1 when it FINDS something. Only these two mean "it ran".
_OK_RETURNCODES = (0, 1)

# `03` §6. Keyed on (severity, direct?) — NOT on confidence. Direct dependencies
# are penalised harder because the maintainer can simply update them, and
# because transitive vulnerabilities more often sit in code paths a given
# consumer never reaches.
DEDUCTIONS: dict[Severity, dict[str, int]] = {
    Severity.CRITICAL: {"direct": 25, "transitive": 15},
    Severity.HIGH: {"direct": 15, "transitive": 8},
    Severity.MEDIUM: {"direct": 6, "transitive": 3},
    Severity.LOW: {"direct": 2, "transitive": 1},
}

# `03` §6's CVSS bands, ascending by floor.
_CVSS_BANDS: tuple[tuple[Decimal, Severity], ...] = (
    (Decimal("9.0"), Severity.CRITICAL),
    (Decimal("7.0"), Severity.HIGH),
    (Decimal("4.0"), Severity.MEDIUM),
    (Decimal("0"), Severity.LOW),
)


class OsvStatus(StrEnum):
    OK = "ok"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class DependencyFinding:
    """One vulnerable dependency (`03` §6's evidence list)."""

    package: str
    ecosystem: str
    version: str
    osv_id: str
    severity: Severity | None
    cvss: Decimal | None
    # None = the ecosystem's manifest is one we cannot parse, so directness
    # is UNKNOWN. Not a synonym for transitive — see `parsed_ecosystems`.
    direct: bool | None
    lockfile: str
    fixed_version: str = ""
    cve_id: str = ""
    aliases: tuple[str, ...] = ()
    # The same advisory in the same package as another finding here, at another
    # installed version or in another lockfile. Listed, never deducted again:
    # one advisory is one finding.
    repeat: bool = False

    @property
    def deducts(self) -> bool:
        """Whether this finding counts against the axis — the one place that says."""
        return self.scored and not self.repeat

    @property
    def scored(self) -> bool:
        """False when the finding cannot be placed in `03` §6's table.

        Two independent ways that happens: no CVSS was published, so no
        severity band applies; or the ecosystem's manifest is one we cannot
        parse, so we do not know whether the dependency is direct. Either
        leaves a cell of the table undetermined, and `03` §6 gives no value
        for an undetermined cell.
        """
        return self.severity is not None and self.direct is not None

    def deduction(self) -> int:
        if self.severity is None:
            raise ValueError(
                f"{self.osv_id} has no CVSS score and therefore no band in "
                "`03` §6; it must be excluded from scoring, not deducted"
            )
        if self.direct is None:
            raise ValueError(
                f"{self.osv_id} is in an ecosystem whose manifest we cannot "
                "parse, so direct-vs-transitive is unknown and `03` §6 has no "
                "row for it; exclude it rather than assuming transitive"
            )
        return DEDUCTIONS[self.severity]["direct" if self.direct else "transitive"]


@dataclass(frozen=True, slots=True)
class OsvResult:
    status: OsvStatus
    findings: tuple[DependencyFinding, ...] = ()
    score: int | None = None
    # `04` §5: without a lockfile we see declared direct dependencies at best
    # and no transitive closure at all. The per-server page must say so.
    transitive_coverage: bool = False
    lockfiles: tuple[str, ...] = ()
    unscored_findings: int = 0
    neutralised: tuple[str, ...] = ()
    # Requirements files that do not pin every requirement to one exact
    # version, and how many vulnerabilities osv-scanner reported at versions it
    # RESOLVED from them rather than read — withheld, and the page says so.
    loose_requirements: tuple[str, ...] = ()
    unattributed_findings: int = 0
    # The files the withheld findings came from (a subset of the two lists
    # here), so the page points at one that actually contributed.
    withheld_from: tuple[str, ...] = ()
    # Requirements files too large to read whole (`MANIFEST_MAX_BYTES`): their
    # pins could not be checked, which is OUR bound, never the publisher's.
    unreadable_requirements: tuple[str, ...] = ()
    # Lockfiles inside a nested sub-project (`Inventory.nested_project_of`):
    # not read as this server's, and counted as units the score did not
    # measure — OUR gap, since whether one also covers the server cannot be
    # told from the tree.
    nested_lockfiles: tuple[str, ...] = ()
    # Sources the default-closed chokepoint (`_set_aside`) did not read as this
    # server's. A test tree's or an excluded directory's are not the server's by
    # rulings that already stand (Code Safety's test code, `EXCLUDED_DIRS`), so
    # they cost no coverage. One of a kind this scanner does not count, or one
    # the inventory never listed, MAY be the server's: an unmeasured unit, OURS.
    set_aside: tuple[str, ...] = ()
    unrecognised_lockfiles: tuple[str, ...] = ()
    methodology_version: str = CURRENT_METHODOLOGY_VERSION
    reason: str = ""

    @property
    def assessed(self) -> bool:
        return self.status is OsvStatus.OK
    # WHOSE gap this is, when `status is OsvStatus.UNAVAILABLE` — the one status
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

        ⚠ **A TIMEOUT WAS BRIEFLY ATTRIBUTED `PROJECT` HERE, ON A CLAIM THAT
        DID NOT SURVIVE THE NEXT MEASUREMENT.** The argument was that `04` §7's
        budget is fixed and documented, so a repository large enough to exceed
        it exceeds it every run — deterministic, disclosed, therefore a product
        limit rather than one run's accident. It was asserted from two
        observations of `ai.klavis/strata` (1,277 files) timing out.

        The third observation contradicted it: the same repository, the same
        180s budget, **completed in the same run that this text was written
        for** — `dependency_health` scored, 221s wall for the whole server. The
        likely mechanism is osv-scanner's own vulnerability-database cache,
        cold on the first heavy invocation and warm afterwards, which makes the
        outcome depend on machine state rather than on the repository.

        Load-dependent is accidental, so a timeout derives to `ENVIRONMENT`
        like any other `FAILED`, and the remedy is the retry in
        `ops/scan_cohort.py` — which on a warm cache is exactly the second
        attempt that succeeds. `explicit_fault` stays, because the mechanism it
        adds is sound and the UNAVAILABLE sites need it; only this claim was
        wrong.
        """
        if self.explicit_fault is not Fault.UNATTRIBUTED:
            return self.explicit_fault
        if self.status is OsvStatus.FAILED:
            return Fault.ENVIRONMENT
        return Fault.UNATTRIBUTED



def severity_from_cvss(score: Decimal | float | str | None) -> Severity | None:
    """Band a CVSS base score per `03` §6, or `None` when there is no score.

    Returning `None` rather than a default is the whole point: `03` §6 defines
    bands for scores, and an unscored vulnerability has no band. See the module
    docstring.
    """
    if score is None or score == "":
        return None
    try:
        value = dec(score) if not isinstance(score, str) else Decimal(score)
    except (InvalidOperation, ArithmeticError, ValueError):
        return None
    if value < 0 or value > 10:
        return None
    for floor, severity in _CVSS_BANDS:
        if value >= floor:
            return severity
    return None


def mark_repeats(findings: list[DependencyFinding]) -> list[DependencyFinding]:
    """Mark all but one finding of each advisory in each package.

    Two installed versions of one package put its advisory in osv-scanner's
    output twice, and the two groups can lead with different names for it
    (GHSA, PYSEC, CVE), so occurrences are joined by ANY identifier they share.
    The heaviest scorable one is kept, else the first.
    """
    parent = list(range(len(findings)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    named: dict[tuple[str, str, str], int] = {}
    for i, f in enumerate(findings):
        for name in {f.osv_id, *f.aliases} - {""}:
            first = named.setdefault((f.ecosystem, f.package, name), i)
            parent[root(i)] = root(first)

    def weight(i: int) -> int:
        return findings[i].deduction() if findings[i].scored else -1

    kept: dict[int, int] = {}
    for i in range(len(findings)):
        r = root(i)
        if r not in kept or weight(i) > weight(kept[r]):
            kept[r] = i
    keep = set(kept.values())
    return [f if i in keep else replace(f, repeat=True) for i, f in enumerate(findings)]


def dependency_axis_score(findings: list[DependencyFinding] | tuple[DependencyFinding, ...]) -> int:
    """Score `03` §6's axis: starts at 100, floors at 0.

    ⚠ **Not `composite.axis_score`, and not interchangeable with it.** Different
    table, different second dimension. The stacking ladder they genuinely share
    comes from `composite.stacked_deduction`.

    Grouping is by SEVERITY, matching `03` §3's rule that the confidence (here,
    direct-vs-transitive) tiers within a severity row are the same finding class
    seen with more or less force — so a critical/direct and a critical/transitive
    share one group and the second is discounted.
    """
    by_severity: dict[Severity, list[int]] = {}
    for f in findings:
        # Narrowed on the FIELDS rather than on `f.deducts`, which says the same
        # thing but through a property a type checker cannot see through. The
        # guard is load-bearing — `deduction()` raises on either undetermined
        # cell — so it should be checkable rather than merely correct today.
        #
        # `direct is None` means the ecosystem's manifest is one we cannot
        # parse. Excluded, never defaulted: `transitive` is the LOWER deduction,
        # so defaulting would score the ecosystems we support least the kindest.
        if f.severity is None or f.direct is None or f.repeat:
            continue
        by_severity.setdefault(f.severity, []).append(f.deduction())
    total = stacked_deduction(by_severity.values())
    # Round the SCORE, never the deduction — `03` §6 inherits §3's rule, and
    # rounding a deduction turns half-up into half-down on the published value.
    return max(0, round_half_up(AXIS_MAX - total))


def _requirements_names(text: str) -> set[str]:
    names = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        for sep in ("==", ">=", "<=", "~=", "!=", ">", "<", "[", ";", " @ "):
            line = line.split(sep, 1)[0]
        if line.strip():
            names.add(line.strip().lower())
    return names


# ⚠ **A REQUIREMENTS FILE IS A LOCKFILE ONLY WHEN IT PINS.** osv-scanner
# 2.6.0 reads every `*.txt` it extracts as pip requirements and does two things
# with a line that names no exact version, both measured 2026-10-07: a bare
# name is dropped ("Filtered 1 local/unscannable package") and the scan exits 0
# with no results, and a range is RESOLVED — `pillow>=9` came back as pillow
# 9.5.0 with 19 vulnerability groups, plus a transitive closure under the same
# file. The first published a vacuous 100 for a server whose `requirements.txt`
# pins nothing (`io.github.segentic-lab/glovebox-mcp`); the second published 0
# from ~80 vulnerabilities at versions nobody pinned (`ai.emberverse/
# emberverse`). Neither is a fact about what the publisher ships, so a version
# the publisher did not pin is never attributed to them.
_EXACT_PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?"
    r"\s*==\s*[^\s*,;<>!=~]+$"
)


def _canonical(name: str) -> str:
    """PEP 503 normalisation, so `Pillow` in a file matches osv's `pillow`."""
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_pins(text: str) -> tuple[frozenset[str], bool]:
    """(names pinned to one exact version, whether EVERY requirement is).

    `--hash` continuations are joined first, so `pip-compile
    --generate-hashes` output reads as the lock it is. An editable install
    (`-e`) names a tree, not a version, so it unpins the file; other option
    lines (`-r`, `-i`, `--index-url`) are not requirements. A file with no
    requirement at all pins nothing.
    """
    pinned: set[str] = set()
    every, seen = True, 0
    # CRLF and a BOM are ordinary in a requirements file written on Windows;
    # unnormalised, a `\\\r\n` continuation never joined and a BOM glued itself
    # to the first name, so a fully pinned lock read as pinning nothing.
    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    for raw in text.replace("\\\n", " ").splitlines():
        line = re.sub(r"(?:^|\s)#.*", "", raw).strip()
        if not line:
            continue
        if line.startswith("-"):
            if line.startswith(("-e", "--editable")):
                seen, every = seen + 1, False
            continue
        seen += 1
        match = _EXACT_PIN_RE.match(line.split(";", 1)[0].split(" --", 1)[0].strip())
        if match:
            pinned.add(_canonical(match["name"]))
        else:
            every = False
    return frozenset(pinned), every and seen > 0


# Which OSV ecosystem each manifest lets us recover a DIRECT set for. The
# mapping is the point: directness is a fact about an ecosystem, not about a
# repository, and the first version of this guard tested repository filenames.
#
# ⚠ That version could not fire for Poetry — the ecosystem its own published
# reason named to the reader. `poetry.lock` only matters when `pyproject.toml`
# is absent, and Poetry cannot produce a lock without one, so the condition was
# unreachable by construction; meanwhile the parser read only PEP 621
# `[project].dependencies` and never `[tool.poetry.dependencies]`, so every
# Poetry project's findings were labelled transitive at the LOWER `03` §6 rate.
# It was also defeated by any `package.json` anywhere in the tree — a `www/`
# demo was enough to make a Rust repo "supported".
_MANIFEST_ECOSYSTEM: dict[str, str] = {
    "package.json": "npm",
    "pyproject.toml": "PyPI",
    "requirements.txt": "PyPI",
    "go.mod": "Go",
}


# A dependency that marks a project as speaking MCP: the official SDKs, FastMCP,
# mcp-go, rmcp and the frameworks built on them all carry the word.
_MCP_DEPENDENCY = re.compile(r"(?:^|[^a-z])(?:fast|r)?mcp(?:[^a-z]|$)|modelcontextprotocol")


@dataclass(frozen=True, slots=True)
class OtherProjects:
    """Project directories in the tree, split by whether each is the server's."""

    others: frozenset[str] = frozenset()
    servers: frozenset[str] = frozenset()

    def nearest(self, path: str) -> str | None:
        """The innermost project directory holding `path`, if any."""
        parts = path.split("/")[:-1]
        for depth in range(len(parts), 0, -1):
            candidate = "/".join(parts[:depth])
            if candidate in self.servers or candidate in self.others:
                return candidate
        return None

    def hold(self, path: str) -> bool:
        """Whether `path` belongs to a project not known to be the server.

        The NEAREST project directory decides: a workspace manifest that names
        no MCP dependency does not take the server below it out of the score.
        """
        return self.nearest(path) in self.others


def other_projects(root: Path, inventory: Inventory) -> OtherProjects:
    """Which directories hold a project that is not known to be the server.

    Under a root that is itself a project, every nested one
    (`Inventory.sub_projects`). A root with NO manifest names no server, and
    every project below it used to be read as the server's: a VS Code
    extension, an n8n client and a documentation site each had their
    dependencies charged to one. There, a project is the server's only when
    its own manifest declares an MCP dependency. A server written without one
    is left unmeasured, which is our gap and no accusation.
    """
    nested = inventory.sub_projects()
    manifests = [f for f in inventory.files if f.role is Role.PACKAGE_MANIFEST]
    if nested or any("/" not in f.path for f in manifests):
        return OtherProjects(others=nested)
    dirs = {f.path.rsplit("/", 1)[0] for f in manifests}
    servers = frozenset(
        d for f in inventory.files
        if "/" in f.path and (d := f.path.rsplit("/", 1)[0]) in dirs
        and f.role in (Role.PACKAGE_MANIFEST, Role.LOCKFILE) and _speaks_mcp(root, f)
    )
    return OtherProjects(others=frozenset(dirs) - servers, servers=servers)


# Manifests `_declared_by` does not parse, so their text is searched whole. A
# stray mention then keeps a project read as the server's, as it always was.
_UNPARSED_MANIFESTS = frozenset({"Cargo.toml", "setup.py", "Gemfile"})


def _speaks_mcp(root: Path, record: FileRecord) -> bool:
    if PurePosixPath(record.path).name in _UNPARSED_MANIFESTS:
        return bool(_MCP_DEPENDENCY.search(read_manifest(root, record.path).lower()))
    return any(_MCP_DEPENDENCY.search(n) for n in _declared_by(root, (record,)))


def _servers_own(
    inventory: Inventory, projects: OtherProjects | None = None
) -> tuple[FileRecord, ...]:
    """The inventory minus every file of a project not known to be the server's.

    ⚠ **A nested sub-project's manifest declares THAT project's dependencies**
    (`Inventory.nested_project_of`, operator rulings 2026-10-07 and
    2026-11-06). Read as the server's, a name a side package declares made the
    root lock's same-named TRANSITIVE package deduct at the direct rate, and a
    side package's ecosystem made directness "known" for a root lock no
    manifest of the server's describes — so unscored findings became scored
    ones. Both readers of the manifests take their records from here; in a
    workspace whose members are the server, excluding them errs toward the
    smaller deduction, the direction the ruling chose.
    """
    if projects is None:
        projects = OtherProjects(others=inventory.sub_projects())
    if not projects.others:
        return inventory.files
    return tuple(f for f in inventory.files if not projects.hold(f.path))


def parsed_ecosystems(
    inventory: Inventory, projects: OtherProjects | None = None
) -> set[str]:
    """OSV ecosystems whose direct-dependency set this module can recover."""
    names = {Path(f.path).name for f in _servers_own(inventory, projects)}
    return {eco for name, eco in _MANIFEST_ECOSYSTEM.items() if name in names}



# A manifest is attacker input: any field can be any JSON/TOML type. These read
# a wrong type as "nothing declared" — `doc.get` on a top-level array, or
# `.lower()` on a numeric key, raised and froze that server's page as stale.
def _mapping(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _keys(value: object) -> set[str]:
    return {k.lower() for k in value if isinstance(k, str)} if isinstance(value, dict) else set()



def direct_dependencies(
    root: Path, inventory: Inventory, projects: OtherProjects | None = None
) -> set[str]:
    """Dependency names the project DECLARES, lowercased.

    `03` §6 needs direct-vs-transitive and osv-scanner reports a flat package
    list, so the distinction is recovered by reading the manifests: a package
    the project names is direct, anything else came in underneath one.

    Deliberately name-only and ecosystem-blind. A name collision across
    ecosystems (`requests` on PyPI and npm) would misclassify a transitive as
    direct — which errs toward the HARSHER deduction, so it is stated here
    rather than left implicit. It needs a server declaring two ecosystems with
    a shared package name to bite.
    """
    return _declared_by(root, _servers_own(inventory, projects))


def _declared_by(root: Path, records: Iterable[FileRecord]) -> set[str]:
    """Dependency names these manifests declare, lowercased."""
    names: set[str] = set()
    for record in records:
        if record.role not in (Role.PACKAGE_MANIFEST, Role.LOCKFILE):
            continue
        name = Path(record.path).name
        if name not in _MANIFEST_ECOSYSTEM:
            continue
        # Through the inventory's bounded, confined reader. These are
        # attacker-controlled manifests, and a fetched tree may legally approach
        # the source cap — reading one whole and then parsing an expanded copy
        # of it is two allocations of a size the publisher chooses. Same rule
        # `_excerpt` was moved onto: a bound added to one hostile-input reader
        # is owed to the others.
        # `read_manifest` returns "" on refusal rather than raising, so an
        # over-cap or unreadable manifest arrives as "no dependencies" — the
        # kinder-score direction, silently. Skip it explicitly instead.
        text = read_manifest(root, record.path)
        if not text:
            continue
        if name == "package.json":
            try:
                doc = _mapping(json.loads(text))
            except (ValueError, RecursionError):
                continue
            for table in ("dependencies", "devDependencies",
                          "optionalDependencies", "peerDependencies"):
                names.update(_keys(doc.get(table)))
                names.update(alias_targets(doc.get(table)))
        elif name == "pyproject.toml":
            try:
                doc = load_toml(text)
            except (ValueError, RecursionError):
                continue
            project = _mapping(doc.get("project"))
            for spec in _strings(project.get("dependencies")):
                names.update(_requirements_names(spec))
            for group in _mapping(project.get("optional-dependencies")).values():
                for spec in _strings(group):
                    names.update(_requirements_names(spec))
            # Poetry keeps its dependencies somewhere else entirely, and a
            # Poetry project has no `[project].dependencies` at all — so
            # reading only PEP 621 returned an empty direct set for every one
            # of them and scored their vulnerabilities at the transitive rate.
            poetry = _mapping(_mapping(doc.get("tool")).get("poetry"))
            for table in ("dependencies", "dev-dependencies"):
                names.update(k for k in _keys(poetry.get(table)) if k != "python")
            for group in _mapping(poetry.get("group")).values():
                names.update(
                    k for k in _keys(_mapping(group).get("dependencies")) if k != "python"
                )
        elif name == "requirements.txt":
            names.update(_requirements_names(text))
        elif name == "go.mod":
            # go.mod marks transitives explicitly, which is the one ecosystem
            # that hands us the answer instead of making us infer it.
            for raw in text.splitlines():
                line = raw.strip()
                if line.startswith(("module", "go ", "require (", ")", "//")) or not line:
                    continue
                if "// indirect" in line:
                    continue
                token = line.removeprefix("require ").split()
                if token:
                    names.add(token[0].lower())
    return names


# What a publisher could have shipped, by what was fetched (ruling 2026-11-06,
# 1b): "no lockfile" stays THEIR fact only while the reason names a lock they
# could publish. npm never publishes a package's `package-lock.json`, so
# naming it would be false; a source distribution can carry a lock, and 13
# published PyPI servers' did (measured 2026-11-03).
_WHERE = {"npm": "the published package", "pypi": "the published source distribution"}
_PUBLISHABLE = {
    "npm": " (npm does not publish a package's package-lock.json; "
           "npm-shrinkwrap.json is the lockfile a published package can carry)",
    "pypi": " (a lockfile shipped in it, such as uv.lock or pdm.lock, would be read)",
}
# Workspace and build-config files that can declare what a manifest does not.
# Present, "declares no dependencies" cannot be established from the manifest.
_DECLARES_ELSEWHERE = frozenset({
    "setup.py", "Pipfile", "pnpm-workspace.yaml", "lerna.json", "go.work",
})


def _can_declare(rel: str) -> bool:
    """A file that can declare dependencies though the inventory gives it no
    manifest role. Presence only — whether it does is `_declares_nothing`'s
    question; this one only stops "no dependency manifest" being said."""
    path = PurePosixPath(rel)
    return (
        path.name in _DECLARES_ELSEWHERE
        or path.name in ("setup.cfg", "PKG-INFO")
        or (path.name == "METADATA" and path.parent.name.endswith(".dist-info"))
        or (path.name == "requires.txt" and path.parent.name.endswith(".egg-info"))
    )


def _setup_cfg_declares(text: str) -> bool:
    """Whether a `setup.cfg` declares requirements — True when it cannot be read.

    setuptools writes a `setup.cfg` into every sdist it builds (`[egg_info]`
    tags), so its mere presence says nothing; only `[options]`
    `install_requires` / `[options.extras_require]` declare anything. Read
    with no interpolation: this is attacker input, and `%(x)s` must stay text.
    """
    import configparser

    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except (configparser.Error, ValueError, RecursionError):
        return True
    if parser.has_option("options", "install_requires") and parser.get(
        "options", "install_requires"
    ).strip():
        return True
    return parser.has_section("options.extras_require") and any(
        v.strip() for v in parser["options.extras_require"].values()
    )


def _declares_nothing(
    root: Path, inventory: Inventory, artifact: str | None
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """(manifests, install hooks) when the server provably declares no runtime
    dependency — or None whenever that cannot be ESTABLISHED.

    ⚠ **A claim about a named publisher, so it fails toward silence.** Any
    manifest kind this does not parse, any parse failure, any workspace or
    nested sub-project, any file that can declare dependencies elsewhere
    (`setup.py`, a `dynamic` dependency list, an sdist's `Requires-Dist`)
    returns None and the ordinary no-lockfile reason stands. A detector that
    read only `pyproject.toml` would publish "declares no runtime dependencies"
    about every setuptools project (refuter, 2026-11-03). Development
    dependencies count for a repository, which installs them; a published
    package's consumers never do.
    """
    if inventory.sub_projects():
        return None
    files = inventory.files
    if any(f.role is Role.LOCKFILE for f in files):
        return None
    if any(PurePosixPath(f.path).name in _DECLARES_ELSEWHERE for f in files):
        return None
    manifests = [f.path for f in files if f.role is Role.PACKAGE_MANIFEST]
    if not manifests:
        return None
    repo = artifact is None
    hooks: list[str] = []
    for rel in manifests:
        name = PurePosixPath(rel).name
        text = read_manifest(root, rel)
        if not text:
            return None
        if name == "package.json":
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                return None
            if not isinstance(doc, dict) or "workspaces" in doc:
                return None
            tables = ["dependencies", "optionalDependencies", "peerDependencies",
                      "bundleDependencies", "bundledDependencies"]
            if repo:
                tables.append("devDependencies")
            if any(doc.get(t) for t in tables):
                return None
            scripts = doc.get("scripts")
            if isinstance(scripts, dict):
                # A published claim that a hook RUNS, so the value must be a
                # command: `install_script_findings`' own test, not truthiness
                # (`"postinstall": 1` is malformed, not a hook; Codex leg).
                hooks.extend(
                    h for h in INSTALL_HOOKS
                    if isinstance(scripts.get(h), str) and scripts[h].strip()
                )
        elif name == "pyproject.toml":
            try:
                doc = load_toml(text)
            except (ValueError, RecursionError):
                return None
            project = doc.get("project")
            if not isinstance(project, dict):
                return None
            dynamic = project.get("dynamic", [])
            if not isinstance(dynamic, list) or {
                "dependencies", "optional-dependencies"
            } & {d for d in dynamic if isinstance(d, str)}:
                return None
            if project.get("dependencies") or project.get("optional-dependencies"):
                return None
            tool = _mapping(doc.get("tool"))
            poetry = _mapping(tool.get("poetry"))
            if _keys(poetry.get("dependencies")) - {"python"}:
                return None
            if _mapping(tool.get("uv")).get("workspace"):
                return None
            if repo and (
                doc.get("dependency-groups")
                or poetry.get("group") or poetry.get("dev-dependencies")
                or _mapping(tool.get("uv")).get("dev-dependencies")
                or _mapping(tool.get("pdm")).get("dev-dependencies")
            ):
                return None
        elif name == "go.mod":
            if any(line.strip().startswith("require") for line in text.splitlines()):
                return None
        else:
            # setup.py, Cargo.toml, Gemfile: not parsed here, so not claimed.
            return None
    for f in files:
        path = PurePosixPath(f.path)
        if path.name == "PKG-INFO":
            meta = read_manifest(root, f.path)
            if not meta or any(
                line.startswith("Requires-Dist:") for line in meta.splitlines()
            ):
                return None
        elif path.name == "setup.cfg":
            cfg = read_manifest(root, f.path)
            if not cfg or _setup_cfg_declares(cfg):
                return None
        elif path.name == "requires.txt" and path.parent.name.endswith(".egg-info"):
            # setuptools' own record of what the package requires.
            if read_manifest(root, f.path).strip() or f.size_bytes:
                return None
    return tuple(manifests), tuple(dict.fromkeys(hooks))


def _no_lockfile(
    root: Path,
    inventory: Inventory,
    loose: tuple[str, ...],
    unreadable: tuple[str, ...],
    artifact: str | None,
    version: str,
) -> OsvResult:
    """Why a tree with no lockfile is unassessed — each case stated as what it is.

    `04` §5's lockfile-generation fallback is NOT implemented: it would mean
    running npm/pip against an untrusted manifest, which `04` §7 forbids
    outright ("no code execution from scanned source"). Measured: a bare
    package.json with no lockfile makes osv-scanner 2.6.0 exit 128 with empty
    stdout, so there is nothing to parse either.

    ⚠ "Dependency versions are unresolved" was the reason for EVERY such tree,
    with the publisher's fault — false for a package that declares no
    dependency at all (39 npm, 3 PyPI, a Go module with no `require`; measured
    2026-11-03) and vacuous for a repository holding no code (ruling
    2026-11-06, 1b).
    """
    def unassessed(reason: str, fault: Fault, loose_seen: tuple[str, ...] = ()) -> OsvResult:
        return OsvResult(
            status=OsvStatus.UNAVAILABLE, reason=reason, explicit_fault=fault,
            loose_requirements=loose_seen, lockfiles=(), transitive_coverage=False,
            methodology_version=version,
        )

    if inventory.truncated:
        # Every claim below is an absence, and the walk stopped early.
        return unassessed(
            "no lockfile was found, and this scanner's bounded walk of the source "
            "tree stopped before it finished — so whether one is there is unknown",
            Fault.PROJECT,
            loose,
        )
    # "No dependency manifest" is an absence claim about a named publisher, so
    # every file that can DECLARE dependencies counts, not only the roles the
    # inventory parses: a code-free wheel's METADATA, an sdist's PKG-INFO or
    # setup.cfg, a Pipfile (Codex leg, 2026-11-09). With one present the tree
    # falls through to the ordinary no-lockfile reason.
    any_manifest = any(
        f.role in (Role.PACKAGE_MANIFEST, Role.LOCKFILE) or _can_declare(f.path)
        for f in inventory.files
    )
    if not any_manifest and inventory.holds_no_code():
        # THEIRS, as Code Safety's "holds no code" is: what they published.
        return unassessed(
            "the source this server declares holds no code and no dependency "
            "manifest, so there is no dependency to check",
            Fault.PUBLISHER,
        )
    nothing = None if (loose or unreadable) else _declares_nothing(root, inventory, artifact)
    if nothing is not None:
        manifests, hooks = nothing
        named = ", ".join(manifests[:3])
        verb = "declares" if len(manifests) == 1 else "declare"
        if hooks:
            hook_names = ", ".join(f"`{h}`" for h in hooks)
            reason = (
                f"{named} {verb} no runtime dependencies, but its {hook_names} "
                f"install hook{'s run' if len(hooks) > 1 else ' runs'} when the "
                "package is installed, and whatever that fetches is outside the "
                "source that was scanned"
            )
        else:
            reason = (
                f"{named} {verb} no runtime dependencies, so there is no "
                "dependency version to check — the axis is left unscored rather "
                "than credited with a 100 for nothing measured"
            )
        # OURS: nothing about what they shipped is missing; the axis has no
        # measurement to make, and says so in our voice.
        return unassessed(reason, Fault.PROJECT)
    where = _WHERE.get(artifact or "", "the fetched source")
    could = _PUBLISHABLE.get(artifact or "", "")
    # THEIRS — the absence is a property of what they published, and the
    # reason names a lock they could have shipped. Our decision not to
    # GENERATE one is a safety stance (`04` §7), not a capability gap.
    return unassessed(
        f"no lockfile in {where}{could}; dependency versions are "
        "unresolved, so no vulnerability can be attributed"
        if not loose else
        f"no lockfile in {where}{could}: {', '.join(loose[:3])} "
        "does not pin every requirement to one exact version, so "
        "dependency versions are unresolved and no vulnerability can "
        "be attributed",
        Fault.PUBLISHER,
        loose,
    )


NOT_THE_SERVERS = "not the server's"   # a test tree or an excluded directory
UNMEASURED = "unmeasured"              # may be the server's; we cannot tell


def _set_aside(rel: str | None, roles: dict[str, Role], lockfiles: frozenset[str]) -> str | None:
    """Why an osv-scanner source is NOT read as this server's, or None to read it.

    ⚠ **DEFAULT-CLOSED.** osv-scanner walks the tree itself (`-r`), so it reads
    files no other part of this check ever counted: a test tree's lockfile
    (`Role.TEST` outranks `Role.LOCKFILE`, so `tests/e2e/mcp/bun.lock` was
    scored as com.nlqdb/nlqdb's while its reason counted only the root lock),
    lockfiles under `vendor/` or `node_modules/`, and whatever kind osv learns
    to parse next. An allowlist names what IS the server's; everything else is
    set aside and counted, so a new kind costs a disclosed gap, never a
    deduction nobody decided on.

    Read: a lockfile this check counted (`lockfiles`), and in the server's own
    tree a `go.mod` (Go's minimal version selection makes it the pinning file;
    `go.sum` holds checksums) or a `.txt` (pip requirements, held to their pins
    in the loop below). `rel` is None for a source outside the scan root.
    """
    if rel is None:
        return UNMEASURED
    if rel in lockfiles:
        return None
    path = PurePosixPath(rel)
    if any(part in EXCLUDED_DIRS for part in path.parts[:-1]):
        return NOT_THE_SERVERS
    role = roles.get(rel)
    if role is Role.TEST:
        return NOT_THE_SERVERS
    if role is None:
        # Not under an excluded directory, yet never listed: the inventory is
        # bounded, so this may be the server's own file past our bound.
        return UNMEASURED
    if path.name == "go.mod" or path.suffix == ".txt":
        return None
    return UNMEASURED


def run_osv(
    root: Path,
    inventory: Inventory | None = None,
    *,
    version: str = CURRENT_METHODOLOGY_VERSION,
    timeout_s: int = OSV_TIMEOUT_S,
    artifact: str | None = None,
) -> OsvResult:
    """Scan one fetched tree for vulnerable dependencies.

    `artifact` is what was fetched: `"npm"` or `"pypi"` for a published
    package, None for a repository. It changes only what a reason may say the
    publisher could have shipped, never a score.
    """
    binary = shutil.which("osv-scanner")
    if binary is None:
        return OsvResult(
            status=OsvStatus.UNAVAILABLE,
            reason="osv-scanner is not on PATH; it is a Go binary installed in "
                   "the worker image, not a Python dependency",
            # OURS.
            explicit_fault=Fault.ENVIRONMENT,
            methodology_version=version,
        )

    pins: dict[str, tuple[frozenset[str], bool] | None] = {}
    sizes = {f.path: f.size_bytes for f in inventory.files} if inventory is not None else {}

    def pins_of(rel: str) -> tuple[frozenset[str], bool] | None:
        """The file's pins, or None when it could not be READ whole.

        `read_manifest` returns "" for an empty file and for one over our
        bound alike; only the first is a fact about the publisher.
        """
        if rel not in pins:
            text = read_manifest(root, rel)
            # From the inventory's recorded size, never a `stat()` of the tree,
            # which would follow a planted symlink.
            unread = not text and sizes.get(rel, 0) > MANIFEST_MAX_BYTES
            pins[rel] = None if unread else requirement_pins(text)
        return pins[rel]

    # ⚠ **A NESTED SUB-PROJECT'S LOCKFILE PINS THAT PROJECT, NOT THIS SERVER.**
    # The licence and documentation checks have abstained on nested
    # sub-project files since the 2026-10-07 ruling; this check never applied
    # it, so osv-scanner's recursive walk attributed a research tree's locks
    # under `docs/` to the server (`io.github.tlkc888-Jenkins/joy`, Dependency
    # Health 0) and a bundled video template's to a Python package
    # (`io.github.KyaniteLabs/kinocut`, 50 at a full `assessed_weight`).
    # Abstain, as the ruling says — neither credit nor zero: such a file is a
    # unit the score did not measure (withholding its findings without
    # narrowing coverage would turn a false 0 into an over-claimed 100), and
    # the gap is OURS, because a workspace member can be the server.
    projects = other_projects(root, inventory) if inventory is not None else OtherProjects()

    every = sorted(
        f.path for f in inventory.files if f.role is Role.LOCKFILE
    ) if inventory is not None else []
    txt = {p: pins_of(p) for p in every if p.endswith(".txt")}
    # A requirements file is a lockfile only when it pins — NESTED OR NOT. One
    # that pins nothing is loose wherever it sits (the publisher's, as it was
    # before this rule), so it can never make the axis read "the only lockfile
    # is a nested project's": a nested `mcp>=1.0` beside no lockfile at all
    # would have flipped a no-lockfile server's fault to ours under a false
    # "pins" (review, 2026-11-05).
    loose = tuple(p for p, got in txt.items() if got is not None and not got[1])
    # Likewise one too large to read whole is unreadable wherever it sits — no
    # pin was established, so it is never named a nested "lockfile" (Codex leg).
    unreadable = tuple(p for p, got in txt.items() if got is None)
    # Sets, here and for `nested_dirs` below, never a scan of a tuple: the file
    # count is the scanned repository's choice (up to `MAX_FILES`), and with
    # per-path scans this function took 4.4 s at 10,000 nested projects and
    # grew with the square; 0.5 s with sets (measured, osv-scanner stubbed).
    not_locked = frozenset(loose) | frozenset(unreadable)
    nested_candidates = tuple(p for p in every if projects.hold(p) and p not in not_locked)
    candidates = [p for p in every if not projects.hold(p)]
    lockfiles = tuple(p for p in candidates if p not in not_locked)
    if inventory is not None and not lockfiles and unreadable:
        return OsvResult(
            status=OsvStatus.UNAVAILABLE,
            reason=(f"{', '.join(unreadable[:3])} is larger than the "
                    f"{MANIFEST_MAX_BYTES // (1024 * 1024)} MB this scanner reads "
                    "whole, so whether it pins its dependencies could not be "
                    "checked and no vulnerability can be attributed"),
            unreadable_requirements=unreadable,
            loose_requirements=loose,
            nested_lockfiles=nested_candidates,
            # OURS: the bound is a limit of this scanner, disclosed site-wide.
            explicit_fault=Fault.PROJECT,
            transitive_coverage=False,
            methodology_version=version,
        )
    if inventory is not None and not lockfiles and nested_candidates:
        n = len(nested_candidates)
        # "each sit": two lockfiles can share one sub-project, so the plural
        # never claims a project apiece.
        return OsvResult(
            status=OsvStatus.UNAVAILABLE,
            reason=(
                f"the only lockfile{'' if n == 1 else 's'} "
                f"{'found before the walk stopped ' if inventory.truncated else ''}"
                f"({', '.join(nested_candidates[:3])}) "
                + ("sits" if n == 1 else "each sit")
                + " inside a nested sub-project — a directory below this one "
                "with its own package manifest — and whether "
                + ("it" if n == 1 else "any of them")
                + " also covers this server cannot be told from the tree, so "
                "no vulnerability can be attributed"
                + (f"; {', '.join(loose[:3])} "
                   f"{'does' if len(loose) == 1 else 'do'} not pin every "
                   "requirement to one exact version" if loose else "")
            ),
            loose_requirements=loose,
            nested_lockfiles=nested_candidates,
            # OURS, like the licence and changelog abstentions on the same
            # ruling: the tree cannot tell us whose lockfile it is.
            explicit_fault=Fault.PROJECT,
            transitive_coverage=False,
            methodology_version=version,
        )
    if inventory is not None and not lockfiles:
        return _no_lockfile(root, inventory, loose, unreadable, artifact, version)

    # A scanned repository can suppress its own vulnerabilities: osv-scanner
    # discovers an `osv-scanner.toml` in the tree it is scanning and honours
    # its `[[IgnoredVulns]]`. Measured — 6 groups became 5 with one entry. The
    # same shape as semgrep's `.semgrepignore`, which is why the list is shared
    # rather than restated. `root` is a scratch copy we own.
    neutralised = _neutralise_hostile_config(root)

    # ⚠ `--no-ignore`, because osv-scanner honours the SCANNED tree's own
    # `.gitignore` — with or without a `.git` directory (measured 2026-11-06,
    # osv-scanner 2.6.0). A publisher listing their lockfile there made it
    # invisible: their only lock gave exit 128 and a FAILED scan (the page
    # frozen as stale), and one of several lost its findings while `lockfiles`
    # still counted it as read. The same class as the in-tree
    # `osv-scanner.toml` neutralised above: scanner configuration supplied by
    # the scanned repository is attacker input (CLAUDE.md).
    cmd = [binary, "scan", "source", "--no-ignore", "--format", "json", "-r", str(root)]
    # `run_bounded`, for the reason `semgrep_check` documents: the stdlib
    # timeout orphans grandchildren, and a leaked scanner starves every server
    # scanned after it.
    proc = run_bounded(cmd, timeout=timeout_s)
    if proc.timed_out:
        return OsvResult(
            status=OsvStatus.FAILED,
            reason=f"osv-scanner exceeded the {timeout_s}s budget `04` §7 allows "
                   "it for one repository, so its dependencies were not "
                   "resolved",
            lockfiles=lockfiles,
            methodology_version=version,
        )

    if proc.returncode not in _OK_RETURNCODES:
        return OsvResult(
            status=OsvStatus.FAILED,
            # Redacted at CONSTRUCTION: osv-scanner's own 127 message is
            # literally `open /tmp/mcpw-scan-…: no such file or directory`,
            # which is the exact string that produced v0.16.1.
            reason=redact_paths(
                f"osv-scanner exited {proc.returncode}: "
                f"{(proc.stderr or proc.stdout).strip()[:200]}"
            ),
            lockfiles=lockfiles,
            methodology_version=version,
        )

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        # NOT an empty finding set. osv-scanner emits nothing on stdout when it
        # has nothing to scan, and reading that as "no vulnerabilities" awards
        # a clean 100 to a server nobody examined.
        return OsvResult(
            status=OsvStatus.FAILED,
            reason=f"osv-scanner produced no JSON (exit {proc.returncode})",
            lockfiles=lockfiles,
            methodology_version=version,
        )

    declared: dict[str | None, tuple[set[str], set[str]]] = {}
    # Servers can nest, and each reads its members' manifests: parse one once.
    names_in: dict[str, set[str]] = {}
    # One pass, however many servers a manifestless root holds, and only the
    # manifests: every file under every nested server is a product of the two.
    files_of: dict[str, list[FileRecord]] = {}
    if inventory is not None and projects.servers:
        for record in inventory.files:
            if (
                Path(record.path).name not in _MANIFEST_ECOSYSTEM
                or projects.hold(record.path)
            ):
                continue
            folders = record.path.split("/")[:-1]
            for depth in range(1, len(folders) + 1):
                above = "/".join(folders[:depth])
                if above in projects.servers:
                    files_of.setdefault(above, []).append(record)

    def declared_for(rel: str) -> tuple[set[str], set[str]]:
        """Direct dependency names and known ecosystems for one lockfile.

        Two servers side by side under a manifestless root declare their own
        dependencies: one's direct package can be the other's transitive one,
        so each lockfile reads its own project's manifests, members included.
        """
        if inventory is None:
            return set(), set()
        owner = projects.nearest(rel)
        if owner not in projects.servers:
            owner = None
        if owner not in declared:
            if owner is None:
                # The whole tree, read once: nothing here is worth keeping.
                own = replace(inventory, files=_servers_own(inventory, projects))
                direct = _declared_by(root, own.files)
            else:
                own = replace(inventory, files=tuple(files_of.get(owner, ())))
                direct = set()
                for record in own.files:
                    if record.path not in names_in:
                        names_in[record.path] = _declared_by(root, (record,))
                    direct |= names_in[record.path]
            declared[owner] = (direct, parsed_ecosystems(own, OtherProjects()))
        return declared[owner]

    findings: list[DependencyFinding] = []
    unattributed = 0
    loose_seen: set[str] = set(loose)
    unreadable_seen: set[str] = set(unreadable)
    withheld: set[str] = set()
    nested_seen: set[str] = set(nested_candidates)
    nested_dirs = {p.rsplit("/", 1)[0] for p in nested_candidates}
    roles = {f.path: f.role for f in inventory.files} if inventory is not None else {}
    counted = frozenset(lockfiles)
    not_servers: set[str] = set()
    unmeasured: set[str] = set()
    for result in payload.get("results", []):
        source = result.get("source", {}) or {}
        path = source.get("path", "")
        inside = Path(path).is_relative_to(root)
        # Never a scratch path on a page: a source outside the root is named
        # by what it is, not where our worker put it.
        rel = str(Path(path).relative_to(root)) if inside else "a file outside the scan root"
        # osv-scanner walks the tree itself (`-r`), so it reaches nested
        # sub-projects whatever the inventory classified — `requirements-dev.txt`
        # or a nested module's `go.mod` included. One unit per nested
        # directory: a module's `go.mod` beside its `go.sum` is one project.
        # A nested requirements file that does not pin, or cannot be read
        # whole, is loose or unreadable, as above — never a nested lockfile.
        if inside and projects.hold(rel):
            got = pins_of(rel) if rel.endswith(".txt") else None
            if rel.endswith(".txt") and got is None:
                unreadable_seen.add(rel)
            elif got is not None and not got[1]:
                loose_seen.add(rel)
            else:
                here = rel.rsplit("/", 1)[0]
                if here not in nested_dirs:
                    nested_dirs.add(here)
                    nested_seen.add(rel)
            continue
        # The chokepoint: nothing below is attributed unless `_set_aside` says
        # it is the server's (no inventory: a caller with nothing to check
        # against, which keeps the reading it always had).
        if inventory is not None:
            why = _set_aside(rel if inside else None, roles, counted)
            if why is not None:
                (not_servers if why == NOT_THE_SERVERS else unmeasured).add(rel)
                continue
        # Every `.txt` osv-scanner extracts is pip requirements, including
        # names our inventory never classifies (`requirements_local_models.txt`).
        # ⚠ ONLY WHAT THE FILE PINS IS ATTRIBUTED — every package, every time.
        # The first cut filtered only files that were not fully pinned, so a
        # lone `requests==2.19.1` attributed the `urllib3 1.23` osv-scanner
        # resolved under it while `requests==2.19.1` + `pillow>=9` withheld the
        # same package: one fact, opposite treatment, decided by an unrelated
        # line. A `pip-compile` lock pins every transitive, so nothing real is
        # lost.
        is_req = path.endswith(".txt")
        pinned: frozenset[str] = frozenset()
        if is_req:
            got = pins_of(rel) if inside else None
            if got is None:
                if inside:
                    unreadable_seen.add(rel)
            else:
                pinned = got[0]
                if not got[1]:
                    loose_seen.add(rel)
        direct, known = declared_for(rel)
        for package in result.get("packages", []):
            info = package.get("package", {}) or {}
            name = info.get("name", "")
            if is_req and _canonical(name) not in pinned:
                unattributed += len(package.get("groups", []))
                if package.get("groups"):
                    withheld.add(rel)
                continue
            by_id = {v.get("id"): v for v in package.get("vulnerabilities", [])}
            # One GROUP is one distinct vulnerability; its aliases each appear
            # separately in `vulnerabilities`. See the module docstring.
            for group in package.get("groups", []):
                ids = group.get("ids") or []
                # Every name the group goes by: `mark_repeats` joins on them.
                aliases = tuple(dict.fromkeys((*(group.get("aliases") or ()), *ids)))
                osv_id = ids[0] if ids else (aliases[0] if aliases else "")
                cvss = severity_from_cvss(group.get("max_severity"))
                vuln = by_id.get(osv_id, {})
                findings.append(
                    DependencyFinding(
                        package=name,
                        ecosystem=info.get("ecosystem", ""),
                        version=info.get("version", ""),
                        osv_id=osv_id,
                        severity=cvss,
                        cvss=_as_decimal(group.get("max_severity")),
                        # None = UNKNOWN. Defaulting an unparsed ecosystem
                        # to `transitive` is not neutral — it is the lower
                        # deduction, so the ecosystems we support least
                        # scored kindest.
                        direct=(name.lower() in direct)
                        if info.get("ecosystem") in known else None,
                        lockfile=rel,
                        fixed_version=_fixed_version(
                            vuln, name, info.get("version", "")
                        ),
                        cve_id=next((a for a in aliases if a.startswith("CVE-")), ""),
                        aliases=aliases,
                    )
                )

    findings.sort(key=lambda f: (f.package, f.osv_id))
    findings = mark_repeats(findings)
    # Counts BOTH undetermined cells: no CVSS, and unknown directness.
    # Over distinct advisories, as the deductions are.
    unscored = sum(1 for f in findings if not f.scored and not f.repeat)
    return OsvResult(
        status=OsvStatus.OK,
        findings=tuple(findings),
        score=dependency_axis_score(findings),
        transitive_coverage=bool(lockfiles),
        lockfiles=lockfiles,
        unscored_findings=unscored,
        neutralised=neutralised,
        loose_requirements=tuple(sorted(loose_seen)),
        unattributed_findings=unattributed,
        withheld_from=tuple(sorted(withheld)),
        unreadable_requirements=tuple(sorted(unreadable_seen)),
        nested_lockfiles=tuple(sorted(nested_seen)),
        set_aside=tuple(sorted(not_servers)),
        unrecognised_lockfiles=tuple(sorted(unmeasured)),
        methodology_version=version,
    )


def _neutralise_hostile_config(root: Path) -> tuple[str, ...]:
    """Remove scanner configuration the scanned repository supplied.

    Mirrors `semgrep_check._neutralise_hostile_config` deliberately: both read
    the one shared `HOSTILE_CONFIG_FILES` list, so a new scanner-config file
    added there defends both scanners at once.
    """
    removed: list[str] = []
    for name in HOSTILE_CONFIG_FILES:
        for path in root.rglob(name):
            # A symlink counts: following it is not required to remove it,
            # and leaving it would leave the config discoverable.
            if not (path.is_symlink() or path.is_file()):
                continue
            path.unlink(missing_ok=True)
            removed.append(str(path.relative_to(root)))
    return tuple(sorted(removed))


def _as_decimal(value: object) -> Decimal | None:
    if value is None or value == "":
        return None
    try:
        return Decimal(str(value))
    except (InvalidOperation, ArithmeticError, ValueError):
        return None


def _version_key(version: str) -> tuple[int, ...] | None:
    """A comparable key from a version's leading numbers, or None.

    Deliberately coarse — four numeric fields, pre-release tags ignored — since
    it only has to place a version between a range's `introduced` and `fixed`
    events, and a version it cannot read at all yields no fix rather than a
    guessed one.
    """
    release = re.match(r"\D*(\d+(?:\.\d+)*)", version)
    numbers = [int(n) for n in release.group(1).split(".")[:4]] if release else []
    return tuple(numbers + [0] * (4 - len(numbers))) if numbers else None


def _fixed_version(vuln: dict, package: str = "", version: str = "") -> str:
    """The fix on the installed version's own branch, or "" when none is known.

    ⚠ **The first `fixed` event was another branch's fix.** OSV lists one range
    per maintained line, so a vulnerability fixed in 15.5.24 and 16.3.1 reads
    "fixed in 15.5.24" first — and 335 of 2,404 published "fixed in" versions
    were at or below the version already installed (2026-10-07; `undici`
    8.5.0 "fixed in 6.28.1"), telling a reader the fix was already applied.
    Four were git commit hashes, from `GIT` ranges. So: this package's
    non-git ranges only, the one whose `introduced`…`fixed` span holds the
    installed version, and nothing at all rather than a guess.
    """
    spans: list[tuple[str, str]] = []
    for affected in vuln.get("affected", []) or []:
        name = ((affected.get("package") or {}).get("name") or "")
        if package and name and name.lower() != package.lower():
            continue
        for rng in affected.get("ranges", []) or []:
            if (rng.get("type") or "").upper() == "GIT":
                continue
            introduced = "0"
            for event in rng.get("events", []) or []:
                if "introduced" in event:
                    introduced = str(event["introduced"])
                elif "fixed" in event:
                    spans.append((introduced, str(event["fixed"])))
    if not spans:
        return ""
    installed = _version_key(version)
    if installed is None:
        fixes = {fixed for _, fixed in spans}
        return fixes.pop() if len(fixes) == 1 else ""
    containing: list[tuple[tuple[int, ...], str]] = []
    for introduced, fixed in spans:
        lo = _version_key(introduced) or (0, 0, 0, 0)
        hi = _version_key(fixed)
        if hi is not None and lo <= installed < hi:
            containing.append((hi, fixed))
    return min(containing)[1] if containing else ""


def assess_dependency_health(
    root: Path,
    inventory: Inventory | None = None,
    *,
    version: str = CURRENT_METHODOLOGY_VERSION,
    artifact: str | None = None,
) -> OsvResult:
    """Dependency Health for one server — the entry point a scan runner calls."""
    return run_osv(root, inventory, version=version, artifact=artifact)


__all__ = [
    "AXIS",
    "DEDUCTIONS",
    "DependencyFinding",
    "OsvResult",
    "OsvStatus",
    "assess_dependency_health",
    "dependency_axis_score",
    "direct_dependencies",
    "run_osv",
    "severity_from_cvss",
]
