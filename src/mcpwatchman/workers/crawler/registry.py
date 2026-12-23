"""Registry polling: fetch the official MCP registry, diff it, resolve sources.

`02-architecture.md` §2.1 (registry poller) and `04-scanner-design.md` §2
(source resolution). The nightly job is: fetch every current entry, hash each
one, compare against the last snapshot, and hand the scanner a source spec for
everything that changed.

**Parsing, hashing, diffing and source resolution are pure stdlib. Only
`fetch_all` touches the network.** That split is deliberate: the pure half holds
every invariant worth pinning and runs over the whole registry each night, so it
has to be cheap to call and trivial to test without a fixture server.

**The registry returns one entry per (server, version), not per server.** A
server with six published versions is six entries, and exactly one of them
carries `isLatest`. Treating the raw page as a server list overcounts badly —
`current_entries` is the filter that makes it a server list.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

from mcpwatchman import __version__
from mcpwatchman.workers.excluded import EXCLUDED_DIRS

# No cycle: `reachability` imports only stdlib at module level and defers
# its one edge to `scanner.source` (which imports THIS module) into a
# function body. Keep it that way.
from mcpwatchman.workers.scanner.reachability import (
    SourceAvailability,
    SourceState,
)

_log = logging.getLogger(__name__)

REGISTRY_BASE_URL = "https://registry.modelcontextprotocol.io"
SERVERS_PATH = "/v0/servers"

# The API caps `limit` at 100; asking for more is silently clamped, so the page
# count is a function of registry size and nothing we can tune away.
PAGE_LIMIT = 100

# Namespaced key the official registry stamps its own bookkeeping under. It is
# namespaced precisely because third parties may add their own `_meta` blocks,
# so read this key rather than assuming `_meta` has one child.
OFFICIAL_META_KEY = "io.modelcontextprotocol.registry/official"

# Derived from `__version__`, never written out. A hardcoded version here would
# drift silently at the next bump: nothing imports it, nothing tests it, and the
# only place it shows up is in someone else's access log.
USER_AGENT = f"mcpwatchman/{__version__} (+https://github.com/kVadrum/mcpwatchman)"

# Seconds between page requests. A measured FLOOR, not an established
# sustainable rate — the distinction is load-bearing, so read the whole note.
#
# Measured 2026-09-14 against the live registry:
#   - Four pages at ~0.1s apart return in 0.1-0.3s each; the fifth HANGS until
#     the client timeout. So sub-second pacing is definitely wrong.
#   - Eight consecutive pages at 1.0s apart returned clean, 1.9s worst case.
#   - **But a sustained crawl at that same 1.0s pacing, later the same session,
#     hit repeated slow pages** — 9.4s, 12.9s, 13.3s, 19.2s, 21.1s, 20.1s, 12.5s
#     across 12 pages, with fast pages interleaved (3-5 and 10 stayed under 3s).
#     Eight pages was too short a probe to see it: the limiter appears to have a
#     longer window that a short burst does not exhaust.
#
#     Note what this is NOT: latency fluctuates in a ~9-21s band rather than
#     escalating, so it does not look like a per-client penalty that grows until
#     the crawl dies. That distinction decides whether a full crawl is merely
#     slow or impossible, and it is NOT established either way here — 12 pages
#     with a fluctuating signal is too few to tell a plateau from a slow climb.
#
# So 1.0 fixed the obvious failure, and the nightly has since shown it holds
# for a whole-registry crawl: 48 sweeps between 2026-11-01 and 2026-12-19, the
# last of them 992 pages in 1087 s, about 1.1 s a page as the registry nearly
# doubled. The limiter's window is still unmeasured, and so is any rate faster
# than this one. Do not lower this number on the strength of a short green run;
# that is precisely the measurement that already misled once, here, in this
# comment.
#
# The failure mode is the dangerous part and the reason this is a constant
# rather than a caller's problem: the throttle does not answer 429, it stops
# answering. A retry loop reading that as a transient network fault retries
# straight back into the wall and turns a rate limit into an outage. `02` §146
# sizes the crawl's retry budget on the assumption that a failure means the
# registry is down; at pause=0 that assumption is wrong and self-inflicted.
DEFAULT_PAUSE = 1.0

# The most pages one crawl will follow before it refuses. It exists to stop a
# registry that hands out fresh cursors forever, which the repeated-cursor check
# cannot see; it is not an estimate of the registry's size, so it must stay well
# clear of it. At 1000 it was not: the registry passed 100,000 entries on
# 2026-12-20 and every nightly refused until the cap moved.
#
# 3000 pages is 300,000 entries against 99,148 on 2026-12-19, growing by about
# 1,100 a day. A crawl that ran all the way to it would take about 55 minutes,
# and that comes out of the nightly's scan deadline (`ops/nightly.sh`), whose
# clock starts before the crawl: check that limit before raising this one.
MAX_PAGES = 3000

# The share of its page cap past which a crawl that still succeeded says so:
# weeks of notice at the growth above. The refusal itself is right and arrives
# too late to act on, being the night that publishes nothing.
_PAGE_CAP_WARN_PERCENT = 80


class SourceKind(StrEnum):
    """Where a scannable artifact comes from.

    Mirrors `servers.source_type` in `05-data-model.md` §3.1, plus `OCI` which
    the schema folds into 'other' — kept distinct here because the scanner needs
    to know it is a container (deferred to v0.3, `04` §2) rather than merely
    unrecognised.
    """

    GITHUB = "github"
    GITLAB = "gitlab"
    NPM = "npm"
    PYPI = "pypi"
    OCI = "oci"
    OTHER = "other"


# registryType values the registry emits → our source kind. Anything absent
# resolves to OTHER rather than raising: a new package ecosystem is a coverage
# gap to report, never a crash in the nightly poll.
_REGISTRY_TYPE_TO_KIND: dict[str, SourceKind] = {
    "npm": SourceKind.NPM,
    "pypi": SourceKind.PYPI,
    "oci": SourceKind.OCI,
}

# Package kinds the v0.1 scanner can actually fetch and read. OCI is excluded by
# `04` §2 ("v0.3+; not in v0.1"), so it is resolved, reported, and not scanned.
_SCANNABLE_PACKAGE_KINDS = frozenset({SourceKind.NPM, SourceKind.PYPI})

_REPO_HOST_TO_KIND: dict[str, SourceKind] = {
    "github.com": SourceKind.GITHUB,
    "www.github.com": SourceKind.GITHUB,
    "gitlab.com": SourceKind.GITLAB,
    "www.gitlab.com": SourceKind.GITLAB,
}


def _safe_subpath(raw: str | None) -> str | None:
    """A monorepo subdirectory, or None if it is not one we will follow.

    **This is a security boundary, not tidying.** `subfolder` is attacker
    controlled — it comes from a public registry, either as a declared field or
    parsed out of a `/tree/<ref>/...` URL — and the scanner joins it onto its
    workspace path. `../../../etc` resolves clean out of the workspace, which
    would point the file walk and the semgrep run at the host filesystem
    instead of the repository.

    Rejected: absolute paths, any `..` component, a leading `-` (which git would
    parse as a flag rather than a path), and any component naming an excluded
    directory. Returning None degrades to scanning the repository root, which is
    wrong-but-safe; the alternative is wrong-and-exploitable.

    ⚠ **The excluded-directory arm exists so this agrees with `SourceSpec.parse`.**
    Without it the crawler accepted `apps/server/dist` and emitted it into a
    source spec that the scanner's parser then rejected — so the planner
    enqueued a job the worker could never run. Neither side was wrong on its own
    terms and neither reported anything: the crawler logged a resolution, the
    scanner logged a parse failure, and the server was silently never scanned.
    Both arms now read the one `EXCLUDED_DIRS`, which is why it lives in
    `workers.excluded` rather than in either module.
    """
    if not raw:
        return None
    cleaned = raw.strip("/")
    if not cleaned:
        return None
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts) or parts[0].startswith("-"):
        return None
    if any(p in EXCLUDED_DIRS for p in parts):
        return None
    return "/".join(parts)


@dataclass(frozen=True, slots=True)
class Package:
    """A published artifact the server is distributed as."""

    registry_type: str
    identifier: str
    version: str
    transport: str | None = None

    @property
    def kind(self) -> SourceKind:
        return _REGISTRY_TYPE_TO_KIND.get(self.registry_type, SourceKind.OTHER)


@dataclass(frozen=True, slots=True)
class Header:
    """A header the server declares its clients must send.

    The registry's only DECLARED authentication signal, and the only one
    available for a server that ships no source. `isSecret` marks a credential;
    `isRequired` marks it mandatory. Both matter: an optional secret header is
    `03` §4's "authentication present but optional" band, not its "required" one.
    """

    name: str
    description: str = ""
    is_required: bool = False
    is_secret: bool = False


@dataclass(frozen=True, slots=True)
class Remote:
    """A hosted endpoint the server is reachable at."""

    type: str
    url: str
    headers: tuple[Header, ...] = ()

    @property
    def credential_headers(self) -> tuple[Header, ...]:
        """Declared headers that carry a credential."""
        return tuple(h for h in self.headers if h.is_secret)


@dataclass(frozen=True, slots=True)
class Repository:
    url: str
    source: str | None = None
    subfolder: str | None = None

    @property
    def kind(self) -> SourceKind:
        host = (urlparse(self.url).hostname or "").lower()
        return _REPO_HOST_TO_KIND.get(host, SourceKind.OTHER)

    @property
    def slug(self) -> str | None:
        """`owner/repo` for a recognised forge URL, else None.

        Tolerates the shapes that actually appear: a trailing `.git`, a trailing
        slash, and a deep link (`/tree/<ref>/<path>`) whose extra segments are a
        monorepo path rather than part of the repository name.
        """
        if self.kind not in (SourceKind.GITHUB, SourceKind.GITLAB):
            return None
        path = urlparse(self.url).path
        if self.kind is SourceKind.GITLAB:
            # GitLab subgroups nest arbitrarily deep — `acme/platform/server` is
            # one project, not a project inside `acme/platform`. Taking the first
            # two segments names a DIFFERENT repository that may well exist, so
            # the scan would succeed against the wrong code rather than fail.
            # GitLab separates the project path from any deep link with `/-/`.
            path = path.split("/-/", 1)[0]
            parts = [p for p in path.split("/") if p]
            if len(parts) < 2:
                return None
            if parts[-1].endswith(".git"):
                parts[-1] = parts[-1][: -len(".git")]
            return "/".join(parts)
        parts = [p for p in path.split("/") if p]
        if len(parts) < 2:
            return None
        owner, repo = parts[0], parts[1]
        if repo.endswith(".git"):
            repo = repo[: -len(".git")]
        return f"{owner}/{repo}" if owner and repo else None

    @property
    def path_subfolder(self) -> str | None:
        """Monorepo subdirectory encoded in a `/tree/<ref>/<path>` deep link.

        `subfolder` (a declared field) wins when present; this is the fallback
        for entries that encode the same thing in the URL. Sparse checkout
        (`04` §2) needs one or the other — `modelcontextprotocol/servers` alone
        holds dozens of servers in subdirectories.
        """
        if self.subfolder:
            return _safe_subpath(self.subfolder)
        path = urlparse(self.url).path
        if self.kind is SourceKind.GITLAB and "/-/" in path:
            # GitLab: <project path>/-/tree/<ref>/<subdir>
            # Named `segments` rather than reusing `tail`: this branch binds a
            # LIST and the GitHub branch below binds a joined STRING, and the
            # shared name made the whole function read as one type while being
            # two. No runtime bug — the branches are mutually exclusive — but it
            # is the last thing you want ambiguous in the code that decides
            # which directory gets scanned.
            segments = [p for p in path.split("/-/", 1)[1].split("/") if p]
            if len(segments) > 2 and segments[0] in ("tree", "blob"):
                sub = "/".join(segments[2:])
                if segments[0] == "blob":
                    sub = sub.rsplit("/", 1)[0] if "/" in sub else ""
                return _safe_subpath(sub)
            return None
        parts = [p for p in path.split("/") if p]
        if len(parts) > 3 and parts[2] in ("tree", "blob"):
            tail = "/".join(parts[4:])
            # `/blob/<ref>/<file>` names a FILE. The scan root must be a
            # directory, so take the file's parent — that is the server's
            # directory, which is what the link was pointing at. Returning the
            # file made every blob-linked source unfetchable.
            if parts[2] == "blob":
                tail = tail.rsplit("/", 1)[0] if "/" in tail else ""
            return _safe_subpath(tail)
        return None


@dataclass(frozen=True, slots=True)
class RegistryEntry:
    """One (server, version) pair as the registry describes it."""

    name: str
    version: str
    description: str = ""
    title: str | None = None
    website_url: str | None = None
    repository: Repository | None = None
    packages: tuple[Package, ...] = ()
    remotes: tuple[Remote, ...] = ()
    status: str = "active"
    is_latest: bool = False
    published_at: str | None = None
    updated_at: str | None = None
    content_hash: str = ""

    @property
    def key(self) -> str:
        """Stable identity for diffing: `name@version`.

        `name` is already namespaced by the registry (`io.github.foo/bar`), so
        the pair is unique without a surrogate id — and unlike the registry's
        own cursor it does not change shape between API versions.
        """
        return f"{self.name}@{self.version}"


@dataclass(frozen=True, slots=True)
class SourceResolution:
    """Where the scanner should look, and what to say when it cannot look.

    `04` §2: the published package is primary because it is what a user actually
    installs; the repository is a supplement for maintenance signals and file
    context. Both may be present, and a discrepancy between them is itself a
    Transparency finding.
    """

    primary: str | None = None
    supplement: str | None = None
    kind: SourceKind | None = None
    # ⚠ Always the REPOSITORY's subfolder, never the primary's — they differ
    # whenever a package wins as primary and a repo is the supplement. Both spec
    # strings carry their own `#fragment`, so this is a convenience for callers
    # that already know which one they are looking at; do not join it onto a
    # fetched tree without checking which source produced that tree.
    subfolder: str | None = None
    skip_reason: str | None = None

    @property
    def scannable(self) -> bool:
        """Whether the entry DECLARES a source we know how to fetch.

        ⚠ **A claim by the publisher, not a fact about the world.** It says a
        usable source spec could be built, never that anything is at the other
        end of it — nothing here touches the network. Measured 2026-09-15 over
        200 entries, **43 of the 95 repo-declaring entries (45.3%) pointed at a
        repository that is not publicly reachable**, so this over-counts what a
        scan can really read.

        The verified counterpart is a fetch outcome:
        `scanner.source.SourceUnreachableError` is the negative, and
        `CoverageReport.verified_scannable` is where it lands. Do not publish a
        figure derived from this property without the word *declared* on it.
        """
        return self.primary is not None


def _clean(value: Any) -> str | None:
    """Normalise an optional string field: absent, null and '' all become None."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def canonical_json(payload: Any) -> str:
    """Deterministic JSON for hashing: sorted keys, no incidental whitespace."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_entry(raw: Mapping[str, Any]) -> RegistryEntry:
    """Parse one `servers[]` element into a `RegistryEntry`.

    Tolerant by construction. The nightly poll reads several thousand entries
    written by several thousand different people, so an unexpected field shape
    must degrade that one entry rather than fail the run — a poll that aborts on
    entry 4,000 leaves the whole registry unscanned, which is a far worse
    outcome than one server with a missing description.

    The content hash covers the `server` object ONLY, deliberately excluding
    `_meta`. The registry rewrites `updatedAt` on bookkeeping changes that do
    not touch the artifact, and hashing those would re-scan the entire registry
    on a day nothing shipped.
    """
    server = raw.get("server")
    if not isinstance(server, Mapping):
        raise ValueError("registry entry has no 'server' object")

    name = _clean(server.get("name"))
    version = _clean(server.get("version"))
    if not name or not version:
        raise ValueError(f"registry entry missing name/version: {name!r}@{version!r}")

    repository = None
    raw_repo = server.get("repository")
    if isinstance(raw_repo, Mapping):
        url = _clean(raw_repo.get("url"))
        if url:
            repository = Repository(
                url=url,
                source=_clean(raw_repo.get("source")),
                subfolder=_clean(raw_repo.get("subfolder")),
            )

    # `.get(key, [])` returns None when the key is PRESENT and null, which a
    # publisher can emit; iterating that raises TypeError, and `parse_page`
    # catches only ValueError — so one malformed entry would abort the whole
    # crawl, the precise outcome this function's tolerance exists to prevent.
    raw_packages = server.get("packages")
    raw_remotes = server.get("remotes")
    packages = tuple(
        Package(
            registry_type=_clean(p.get("registryType")) or "unknown",
            identifier=_clean(p.get("identifier")) or "",
            version=_clean(p.get("version")) or version,
            transport=_clean((p.get("transport") or {}).get("type"))
            if isinstance(p.get("transport"), Mapping)
            else None,
        )
        for p in (raw_packages if isinstance(raw_packages, list) else [])
        if isinstance(p, Mapping)
    )

    remotes = tuple(
        Remote(
            type=_clean(r.get("type")) or "unknown",
            url=_clean(r.get("url")) or "",
            headers=_parse_headers(r.get("headers")),
        )
        for r in (raw_remotes if isinstance(raw_remotes, list) else [])
        if isinstance(r, Mapping)
    )

    meta = raw.get("_meta")
    official = meta.get(OFFICIAL_META_KEY, {}) if isinstance(meta, Mapping) else {}
    if not isinstance(official, Mapping):
        official = {}

    return RegistryEntry(
        name=name,
        version=version,
        description=_clean(server.get("description")) or "",
        title=_clean(server.get("title")),
        website_url=_clean(server.get("websiteUrl")),
        repository=repository,
        packages=packages,
        remotes=remotes,
        status=_clean(official.get("status")) or "active",
        # Same strict coercion as the header flags: `"isLatest": "false"` would
        # otherwise mark a superseded entry current. One registry-supplied
        # boolean fixed and its neighbour left truthy is the shape `CLAUDE.md`
        # records every bounds defect in this repo having taken.
        is_latest=_as_bool(official.get("isLatest")),
        published_at=_clean(official.get("publishedAt")),
        updated_at=_clean(official.get("updatedAt")),
        content_hash=_sha256(canonical_json(server)),
    )


def _as_bool(value: Any) -> bool:
    """A JSON boolean, strictly — never Python truthiness.

    ⚠ **`bool("false")` is `True`**, and every field here is attacker-supplied.
    A remote declaring `"isSecret": "false"` — a string, which the registry
    schema does not permit but nothing stops a publisher writing — was read as
    declaring a credential, so a source-less server with no real authentication
    reached `03` §4's 60 band on a value that says the opposite of what we
    scored it as. The same coercion on `isRequired` reaches the 80 band.

    A quoted `"true"` is honoured too: it is the same publisher error in the
    other direction, and reading it as `False` would drop a declared credential
    on a technicality. Anything else — a number, a list, `null` — is `False`,
    which is this parser's standing posture of degrading to "nothing declared".
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().casefold() == "true"
    return False


def _parse_headers(raw: Any) -> tuple[Header, ...]:
    """Parse a remote's declared headers, tolerantly.

    Every field is attacker-supplied, so a non-list, a non-mapping member, or a
    missing name degrades to "no header declared" rather than raising — the same
    posture as every other parser here. A header with no name cannot be matched
    against anything and is dropped rather than kept as a nameless record.
    """
    if not isinstance(raw, list):
        return ()
    headers: list[Header] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        name = _clean(item.get("name"))
        if not name:
            continue
        headers.append(
            Header(
                name=name,
                description=_clean(item.get("description")) or "",
                is_required=_as_bool(item.get("isRequired")),
                is_secret=_as_bool(item.get("isSecret")),
            )
        )
    return tuple(headers)


def parse_page(payload: Mapping[str, Any]) -> tuple[list[RegistryEntry], str | None]:
    """Parse one API page into entries plus the next cursor.

    Unparseable ENTRIES are dropped, not raised — see `parse_entry`. They are
    recoverable from the stored snapshot, which keeps the raw manifest.

    An unparseable ENVELOPE is the opposite case and must raise. A 200 response
    whose body has no `servers` array — a proxy error page, a gateway's JSON, an
    API version that moved — would otherwise read as a page of zero entries with
    no cursor, i.e. as a COMPLETE and EMPTY manifest. `diff_entries` would then
    mark every known server removed and delist the entire registry from one bad
    response. That is exactly the failure `fetch_all` refuses partial manifests
    to prevent, arriving through the one door it did not cover.
    """
    servers = payload.get("servers")
    if not isinstance(servers, list):
        raise RegistryUnavailableError(
            "registry page has no 'servers' array — refusing to treat a "
            "malformed response as an empty manifest"
        )
    entries: list[RegistryEntry] = []
    for raw in servers:
        if not isinstance(raw, Mapping):
            continue
        try:
            entries.append(parse_entry(raw))
        except ValueError:
            continue
    metadata = payload.get("metadata")
    cursor = (
        _clean(metadata.get("nextCursor")) if isinstance(metadata, Mapping) else None
    )
    return entries, cursor


def current_entries(entries: Iterable[RegistryEntry]) -> list[RegistryEntry]:
    """The one live entry per server: latest version, active status.

    Everything else is history. Scoring a superseded version would publish a
    grade against code nobody installs.
    """
    return [e for e in entries if e.is_latest and e.status == "active"]


def resolve_source(entry: RegistryEntry) -> SourceResolution:
    """Map an entry to the source spec the scanner consumes (`04` §2).

    Returns a resolution rather than a string so an unscannable entry carries a
    *reason*. That reason is a product surface, not a log line: a server we
    cannot analyse must say why on its page instead of rendering an absent score
    as a bad one.
    """
    repo = entry.repository
    supplement = None
    if repo is not None and (slug := repo.slug):
        # The subfolder rides the SPEC STRING as a `#fragment`, not only the
        # separate field. `source_spec` is the wire format the scanner parses,
        # and a monorepo path carried beside it rather than in it was silently
        # dropped — the scanner parsed the spec, got subfolder=None, and would
        # have scanned the entire repository instead of the declared server.
        sub = repo.path_subfolder
        supplement = f"{repo.kind.value}:{slug}@{entry.version}"
        if sub:
            supplement = f"{supplement}#{sub}"

    for package in entry.packages:
        if package.kind in _SCANNABLE_PACKAGE_KINDS and package.identifier:
            return SourceResolution(
                primary=f"{package.kind.value}:{package.identifier}@{package.version}",
                supplement=supplement,
                kind=package.kind,
                subfolder=repo.path_subfolder if repo else None,
            )

    if supplement is not None and repo is not None:
        # No published artifact we can fetch, but the source is readable. Scan
        # the repository directly — weaker evidence than the installed artifact,
        # and the per-server page says so.
        return SourceResolution(
            primary=supplement,
            supplement=None,
            kind=repo.kind,
            subfolder=repo.path_subfolder,
        )

    if any(p.kind is SourceKind.OCI for p in entry.packages):
        return SourceResolution(skip_reason="container-only source; deferred to v0.3")
    if entry.packages:
        kinds = sorted({p.registry_type for p in entry.packages})
        return SourceResolution(
            skip_reason=f"no fetchable package source ({', '.join(kinds)})"
        )
    if entry.remotes:
        return SourceResolution(
            skip_reason="remote-only server; no published source to analyse"
        )
    return SourceResolution(skip_reason="no repository, package or remote declared")


@dataclass(frozen=True, slots=True)
class ManifestDiff:
    """What changed between two polls.

    `incremental` records WHICH KIND of poll produced this, because the answer
    changes what may be computed from it. A full-manifest diff carries every
    current server across its three entry tuples, so registry-wide figures
    (coverage, manifest hash) are derivable. An incremental diff carries only
    what moved, so those figures are NOT derivable and must be reported absent
    rather than computed over a delta — see `plan_from_diff`.
    """

    added: tuple[RegistryEntry, ...] = ()
    updated: tuple[RegistryEntry, ...] = ()
    unchanged: tuple[RegistryEntry, ...] = ()
    removed: tuple[str, ...] = ()
    incremental: bool = False

    @property
    def to_scan(self) -> tuple[RegistryEntry, ...]:
        """Entries the poll should enqueue. Unchanged entries are cache hits."""
        return self.added + self.updated

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.updated or self.removed)


def hashes_of(entries: Iterable[RegistryEntry]) -> dict[str, str]:
    """`key -> content_hash`, the projection a diff needs from a prior poll."""
    return {e.key: e.content_hash for e in entries}


def diff_entries(
    previous: Mapping[str, str],
    current: Sequence[RegistryEntry],
) -> ManifestDiff:
    """Diff current entries against `key -> content_hash` from the last poll.

    Takes hashes rather than entries so the caller can diff against a stored
    projection without rehydrating a whole snapshot.

    **`current` MUST be a complete manifest.** This function infers removal from
    absence, so handing it the result of an `updated_since` query — which returns
    only what changed — marks every untouched server as removed. Use
    `diff_incremental` for that. The two are separated precisely because the
    mistake is invisible: both inputs are a list of entries, and the wrong one
    produces a confident, catastrophic answer rather than an error.

    **An empty `previous` yields everything as added, which is correct for a
    first run and catastrophic as a failure mode.** A caller that silently
    substitutes `{}` for a failed snapshot read enqueues the entire registry.
    Fail the poll instead; `02` §146 makes the daily crawl skippable by design.
    """
    added, updated, unchanged = [], [], []
    for entry in current:
        prior = previous.get(entry.key)
        if prior is None:
            added.append(entry)
        elif prior != entry.content_hash:
            updated.append(entry)
        else:
            unchanged.append(entry)

    seen = {e.key for e in current}
    removed = tuple(sorted(k for k in previous if k not in seen))
    return ManifestDiff(
        added=tuple(added),
        updated=tuple(updated),
        unchanged=tuple(unchanged),
        removed=removed,
    )


def diff_incremental(
    previous: Mapping[str, str],
    changed: Sequence[RegistryEntry],
) -> ManifestDiff:
    """Diff the result of an `updated_since` query (a changelog, not a manifest).

    Two rules, both the opposite of `diff_entries`:

    1. **Absence means unchanged, never removed.** An incremental response only
       contains what moved, so nothing may be inferred about servers it omits.
       `removed` here is derived from entries the registry explicitly marks
       non-active — which is why it forces `include_deleted` on for these
       queries.
    2. **`unchanged` is always empty**, because this response cannot tell us
       about unchanged servers. Reporting 0 rather than a count we did not
       measure keeps "we did not look" from rendering as "we looked and found
       none" (`base.md` § *Signal design*).
    """
    added, updated, removed = [], [], []
    for entry in changed:
        if entry.status != "active":
            removed.append(entry.key)
            continue
        prior = previous.get(entry.key)
        if prior is None:
            added.append(entry)
        elif prior != entry.content_hash:
            updated.append(entry)
        # An active entry whose hash matches is a no-op: the registry considered
        # it updated, but nothing we score changed (see `parse_entry` on why
        # `_meta` is excluded from the hash).
    return ManifestDiff(
        added=tuple(added),
        updated=tuple(updated),
        unchanged=(),
        removed=tuple(sorted(removed)),
        incremental=True,
    )


def manifest_hash(entries: Iterable[RegistryEntry]) -> str:
    """Hash of the whole manifest, for `manifest_snapshots.hash` (`05` §3.8).

    Order-independent: the registry paginates by cursor and two polls may
    interleave differently, which must not read as a changed registry.
    """
    pairs = sorted((e.key, e.content_hash) for e in entries)
    return _sha256(canonical_json(pairs))


@dataclass(frozen=True, slots=True)
class CoverageReport:
    """How much of the registry DECLARES something static analysis could read.

    Surfaced rather than computed and dropped. A trust product that scans 45% of
    a registry and presents it as "the registry" is making the same unstated
    claim it exists to correct, so this number belongs on the site.

    ⚠ **It counts DECLARATIONS, not artefacts, and the gap is large.** Every
    figure here is derived from the registry manifest alone — no network call is
    made, deliberately, because verifying 32,152 entries per poll would be both
    slow and rude to a registry we intend to be a good citizen of. A publisher
    saying "my source is at this URL" is a claim, and measured 2026-09-15 over
    200 entries, **43 of the 95 repo-declaring entries (45.3%) pointed at a
    repository that is not publicly reachable.**

    So `declared_coverage` is an UPPER BOUND on what can really be scanned, and
    the fields say `declared_` out loud for that reason: this number was already
    bound for a public page under a name that read as verified fact.
    `verified_*` is the honest counterpart and is `None` until scan outcomes
    exist to fill it — **None, not 0**, because "we have not checked" and "we
    checked and nothing was reachable" are opposite claims.
    """

    total: int = 0
    declared_scannable: int = 0
    by_kind: dict[str, int] = field(default_factory=dict)
    skipped: dict[str, int] = field(default_factory=dict)
    # Filled from actual fetch outcomes (a `SourceUnreachableError` is the
    # negative), which live in the scan results rather than the manifest. The
    # crawler cannot know it, so the crawler leaves it None.
    verified_scannable: int | None = None
    # Entries whose DECLARED source was attempted and could not be read by the
    # public. None for the same reason as `verified_scannable`: not checked and
    # checked-and-none-reachable are opposite claims. Measured at 45.3% of
    # repo-declaring entries over a 200-entry sample, so this is expected to be
    # large — which is exactly why the gap must be rendered rather than implied
    # by the absence of a number.
    verified_unreachable: int | None = None

    @property
    def declared_coverage(self) -> float:
        """Share of entries DECLARING readable source. Upper bound, not fact.

        Zero entries reads as 0.0, never 1.0 — an empty manifest has no coverage
        rather than perfect coverage.
        """
        return self.declared_scannable / self.total if self.total else 0.0

    @property
    def verified_coverage(self) -> float | None:
        """Share whose declared source was actually fetched. None until known."""
        if self.verified_scannable is None or not self.total:
            return None
        return self.verified_scannable / self.total

    @property
    def declared_but_unreachable(self) -> int | None:
        """How far the declaration over-counted. None until outcomes exist."""
        if self.verified_unreachable is None:
            return None
        return self.verified_unreachable

    def with_outcomes(self, outcomes: Iterable[SourceAvailability]) -> CoverageReport:
        """Return a copy carrying the verified half, from real fetch outcomes.

        Separate from `coverage_report` on purpose. The crawler reads a manifest
        and touches no network, so it CANNOT know these; folding them in here
        keeps that honest rather than giving the crawler a parameter it can only
        ever be passed None for.

        Only publisher-side outcomes count as unreachable. A fetch that failed
        on our side is our problem and must not be reported as a fact about
        anyone's repository — `reachability.SourceState.publisher_fault` draws
        that line and this defers to it rather than re-deriving it.
        """
        seen = tuple(outcomes)
        fetched = sum(1 for o in seen if o.readable)
        unreachable = sum(
            1 for o in seen if o.state is SourceState.UNREACHABLE
        )
        return replace(
            self, verified_scannable=fetched, verified_unreachable=unreachable
        )


def coverage_report(entries: Iterable[RegistryEntry]) -> CoverageReport:
    """Count how many entries DECLARE something the v0.1 scanner could read.

    Manifest-only by design — see `CoverageReport`, which carries the measured
    gap between a declaration and a fetchable artefact. `verified_scannable` is
    left None here because nothing in the crawler has fetched anything.
    """
    total = scannable = 0
    by_kind: dict[str, int] = {}
    skipped: dict[str, int] = {}
    for entry in entries:
        total += 1
        resolution = resolve_source(entry)
        if resolution.scannable and resolution.kind is not None:
            scannable += 1
            by_kind[resolution.kind.value] = by_kind.get(resolution.kind.value, 0) + 1
        else:
            reason = resolution.skip_reason or "unknown"
            skipped[reason] = skipped.get(reason, 0) + 1
    return CoverageReport(
        total=total,
        declared_scannable=scannable,
        by_kind=by_kind,
        skipped=skipped,
    )


class RegistryUnavailableError(RuntimeError):
    """The registry could not be read. `02` §146 owns the retry policy."""


def fetch_all(
    *,
    base_url: str = REGISTRY_BASE_URL,
    client: Any = None,
    limit: int = PAGE_LIMIT,
    latest_only: bool = True,
    updated_since: str | None = None,
    max_pages: int = MAX_PAGES,
    attempts: int = 3,
    backoff: float = 1.0,
    pause: float = DEFAULT_PAUSE,
) -> list[RegistryEntry]:
    """Fetch every registry entry, following cursors.

    The one function here that touches the network. `client` accepts an existing
    `httpx.Client` so callers (and tests) control transport; otherwise one is
    created and closed.

    Retries transient failures `attempts` times with exponential backoff. The
    longer outer policy — retry every 15 minutes for 6 hours, then skip the
    crawl and alert — belongs to the job, not here (`02` §146).

    **Partial pages are never returned.** A truncated manifest diffed against a
    complete one marks every unfetched server as removed, which would delist
    most of the registry from a single network blip.

    `pause` defaults to `DEFAULT_PAUSE` because the registry throttles by
    timing out rather than by answering 429 — see that constant. Setting it to 0
    is a way to make a healthy registry look unreachable.

    `latest_only` sends `version=latest`, so the registry returns one entry per
    server instead of one per published version. On by default: the manifest we
    diff is a list of *servers*, and pulling every historical version to throw
    all but one away multiplies the page count — which, against a limiter that
    penalises sustained crawling, is the difference between a poll that finishes
    and one that degrades.

    `updated_since` (RFC3339) asks for only what changed since a prior poll.
    **It changes the meaning of the result, and therefore which diff you may
    use.** The response is no longer a manifest — it is a changelog, and absence
    from it means "unchanged", not "gone". Feed it to `diff_incremental`, never
    to `diff_entries`, which would read every untouched server as removed. The
    registry also forces `include_deleted` on for these queries, which is what
    makes deletions visible at all.
    """
    import httpx

    owns_client = client is None
    if owns_client:
        client = httpx.Client(
            timeout=httpx.Timeout(30.0),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            follow_redirects=True,
        )

    entries: list[RegistryEntry] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    try:
        for fetched in range(1, max_pages + 1):
            params: dict[str, Any] = {"limit": limit}
            if latest_only:
                params["version"] = "latest"
            if updated_since:
                params["updated_since"] = updated_since
            if cursor:
                params["cursor"] = cursor
            payload = _get_json(
                client, f"{base_url}{SERVERS_PATH}", params, attempts, backoff
            )
            page, cursor = parse_page(payload)
            entries.extend(page)
            if not cursor:
                # Pages, never entries / PAGE_LIMIT: the cap counts requests, and
                # a short page or a row `parse_page` drops still costs one.
                if fetched * 100 >= max_pages * _PAGE_CAP_WARN_PERCENT:
                    _log.warning(
                        "the registry took %d of the %d pages a crawl may "
                        "follow; past that every run refuses. Raise max_pages "
                        "(default MAX_PAGES in workers/crawler/registry.py, live "
                        "in the nightly once synced) before then",
                        fetched,
                        max_pages,
                    )
                return entries
            # A repeated cursor means the server is looping us; stopping with a
            # partial result would silently delist the tail, so this is an error.
            if cursor in seen_cursors:
                raise RegistryUnavailableError(
                    f"registry returned a repeated cursor ({cursor!r}); "
                    "refusing to return a partial manifest"
                )
            seen_cursors.add(cursor)
            if pause:
                time.sleep(pause)
        raise RegistryUnavailableError(
            f"registry pagination exceeded {max_pages} pages; refusing to "
            "return a partial manifest"
        )
    finally:
        if owns_client:
            client.close()


def _get_json(
    client: Any,
    url: str,
    params: Mapping[str, Any],
    attempts: int,
    backoff: float,
) -> Mapping[str, Any]:
    """GET with bounded retry. Raises `RegistryUnavailableError` when exhausted."""
    import httpx

    last: Exception | None = None
    for attempt in range(attempts):
        try:
            response = client.get(url, params=params)
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, Mapping):
                raise RegistryUnavailableError(f"non-object response from {url}")
            return payload
        except (httpx.HTTPError, ValueError) as exc:
            last = exc
            if attempt < attempts - 1:
                time.sleep(backoff * (2**attempt))
    raise RegistryUnavailableError(f"registry unreachable after {attempts} attempts: {last}")
