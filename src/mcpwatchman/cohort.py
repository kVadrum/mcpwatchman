"""The published cohort — which servers have a page, and why the list is pinned.

A published URL is a promise. `mcpwatchman.com/servers/<slug>/` is listed in the
sitemap, counted in `llms.txt`, and constructed by agents that were told exactly
that shape; a server that quietly leaves the published set takes its page with
it and answers 404 to everyone still holding the link.

**The set was not stable, and the mechanism was the POOL, not the ordering.**
The scan driver drew its candidates from the first 800 registry entries and
ordered them by `sha256(name)`. That hash order is genuinely stable — a
server's position depends only on its own identity — but the registry paginates
**alphabetically by name** (measured 2026-09-18: 33,079 entries, name-ascending,
first cursor `ac.inference.sh/mcp:2.0.1`), so "the first 800" is an alphabetical
PREFIX that every new registration shifts. The 40 published servers sat at
registry positions 12–773 of 33,079 and every one of them was named `ai.*`;
two regenerations two days apart shared **4 of 40**. Across nine committed
generations, 140 distinct servers have held a page and 100 of them have lost
it — probed on the live site, they 404.

So the ordering fix that was applied was correct and insufficient, and the
remedy is not a better draw. It is to stop drawing: **this file is the authority
on what is published, and the registry decides only what a published page
says.** Growth is a deliberate append; a plain regeneration cannot change the
set, which is what makes the URLs durable.

**The invariant is APPEND-ONLY, and it reads better as a prohibition: deleting
a line from `ops/cohort.json` breaks a live URL.** There is deliberately no
removal API here. `tests/test_cohort.py` gates the file against its own
committed predecessor, because nothing else would notice — a smaller cohort
regenerates cleanly, passes every other gate, and 404s in production.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

from mcpwatchman.workers.scanner.reachability import Fault
from mcpwatchman.workers.scanner.runner import _redacted, slugify

_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Carried in the file itself, because the file is the artefact someone edits at
# 2am and the consequence of a careless edit is invisible until a stranger's
# bookmark breaks.
FILE_NOTE = (
    "The published cohort. APPEND-ONLY: every entry here is a live URL at "
    "https://mcpwatchman.com/servers/<slug>/, so deleting a line breaks a page "
    "that is already in the sitemap and in agents' hands. Add servers with "
    "`ops/scan_cohort.py --grow N`; never remove one. See "
    "src/mcpwatchman/cohort.py for why this file exists."
)


class CohortError(ValueError):
    """The pinned cohort is unusable — malformed, or self-contradictory.

    Loud on purpose. Every failure this raises is one where continuing would
    publish a different set of URLs than the promised one, and that failure is
    silent by nature: the run succeeds, the site builds, and the pages that
    vanished are only missed by whoever follows a link.
    """


@dataclass(frozen=True, slots=True)
class PinnedServer:
    """One promise: this registry name has this page, since this date.

    `slug` is stored rather than derived at read time even though `slugify`
    derives it, because the two answers can disagree — and when they do it is
    the STORED one that a reader's link points at. A change to slug derivation
    is then a detectable event instead of a silent mass 404.
    """

    name: str
    slug: str
    first_published: str

    def validate(self) -> None:
        if not self.name.strip() or " " in self.name:
            raise CohortError(f"not a registry name: {self.name!r}")
        if not _DATE.match(self.first_published):
            raise CohortError(
                f"{self.name}: first_published must be YYYY-MM-DD, got "
                f"{self.first_published!r}"
            )
        derived = slugify(self.name)
        if self.slug != derived:
            raise CohortError(
                f"{self.name}: pinned slug {self.slug!r} is no longer what "
                f"slugify() produces ({derived!r}). The published URL and the "
                "generator disagree; changing slug derivation breaks every "
                "live page it touches."
            )


@dataclass(frozen=True, slots=True)
class Cohort:
    """The pinned set, in name order.

    Deliberately has no removal method. Retiring a URL is a product decision
    with a public consequence, not an operation a script reaches for.
    """

    servers: tuple[PinnedServer, ...]
    note: str = FILE_NOTE

    def __len__(self) -> int:
        return len(self.servers)

    def __contains__(self, name: object) -> bool:
        return name in self.names

    @property
    def names(self) -> frozenset[str]:
        return frozenset(s.name for s in self.servers)

    @property
    def slugs(self) -> frozenset[str]:
        return frozenset(s.slug for s in self.servers)

    def validate(self) -> None:
        for server in self.servers:
            server.validate()
        for label, seen in (("name", self.names), ("slug", self.slugs)):
            if len(seen) != len(self.servers):
                raise CohortError(
                    f"duplicate {label} in the cohort — two entries resolve to "
                    "one page, so one of them is already unreachable"
                )

    def extended_with(self, names: Iterable[str], *, on: str) -> Cohort:
        """This cohort plus `names`, first published `on`. Never smaller.

        Already-pinned names are skipped rather than rejected, so re-running a
        growth step is idempotent; the returned cohort always contains every
        server this one did.
        """
        additions = [
            PinnedServer(name=n, slug=slugify(n), first_published=on)
            for n in dict.fromkeys(names)
            if n not in self.names
        ]
        grown = Cohort(
            servers=tuple(sorted(self.servers + tuple(additions), key=lambda s: s.name)),
            note=self.note,
        )
        grown.validate()
        return grown


def parse(payload: object) -> Cohort:
    """Parse a loaded JSON document into a validated `Cohort`."""
    if not isinstance(payload, dict):
        raise CohortError("the cohort file must be a JSON object")
    raw = payload.get("servers")
    if not isinstance(raw, list):
        raise CohortError(
            "the cohort file has no 'servers' array — refusing to read a "
            "malformed file as an empty cohort, which would unpublish every page"
        )
    # `count` is written by `save` and was never read, which left the one
    # truncation this function claims to refuse wide open: `"servers": []`
    # parses to an empty cohort, publishes nothing, and exits 0 — unpublishing
    # every page while reporting success. Cross-checking the two makes a
    # half-written file loud, and keeps the legitimate bootstrap case (0 and
    # [] agree) working.
    declared = payload.get("count")
    if isinstance(declared, int) and declared != len(raw):
        raise CohortError(
            f"the cohort file declares {declared} servers and carries "
            f"{len(raw)} — refusing a half-written file, which would "
            "unpublish the difference"
        )
    servers = []
    for item in raw:
        if not isinstance(item, dict):
            raise CohortError(f"not a cohort entry: {item!r}")
        try:
            servers.append(
                PinnedServer(
                    name=str(item["name"]),
                    slug=str(item["slug"]),
                    first_published=str(item["first_published"]),
                )
            )
        except KeyError as exc:
            raise CohortError(f"cohort entry missing {exc.args[0]}: {item!r}") from exc
    cohort = Cohort(
        servers=tuple(sorted(servers, key=lambda s: s.name)),
        note=str(payload.get("note") or FILE_NOTE),
    )
    cohort.validate()
    return cohort


def load(path: Path) -> Cohort:
    """Read and validate the cohort file.

    A missing file raises. It is the one failure mode where a helpful default —
    "no servers pinned yet" — would hand every caller the empty set and let a
    regeneration publish whatever it happened to draw, which is the behaviour
    this module exists to remove.
    """
    if not path.is_file():
        raise CohortError(
            f"no cohort file at {path.name}: the published set is pinned, and "
            "an absent pin is not an empty one"
        )
    try:
        payload = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise CohortError(f"{path.name} is not valid JSON: {exc}") from exc
    return parse(payload)


def atomic_write(path: Path, text: str) -> None:
    """Write `text` to `path` via a temp file and a rename.

    Both files this module governs are the published record of what exists at
    a public URL, and a partial write of either is the 404 mechanism: a
    truncated `scans.json` publishes fewer pages than the cohort promises, and
    a truncated `cohort.json` promises fewer than are published.
    `os.replace` is atomic within a filesystem, so a reader sees the old file
    or the new one.
    """
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def save(path: Path, cohort: Cohort) -> None:
    """Write the cohort back, name-ordered, one server per line.

    The formatting is for the diff: this file's whole job is to be reviewable,
    and an append should read as added lines rather than a reflowed document.
    """
    cohort.validate()
    body = {
        "note": cohort.note,
        "count": len(cohort),
        "servers": [
            {"name": s.name, "slug": s.slug, "first_published": s.first_published}
            for s in cohort.servers
        ],
    }
    atomic_write(path, json.dumps(body, indent=1) + "\n")


def unpublishable_gaps(name: str, report: dict) -> list[str]:
    """Axes whose non-assessment is OURS, and so may not reach a page.

    **This is the chokepoint the per-site guards could never be.** Every
    instance of this repo's recurring failure — a capability absent, a
    well-formed "nothing here", exit 0, no gate objecting — ends here, at a
    value reaching a published surface that claims more measurement than
    happened. Catching it at the source needs a new hand-written check per
    source, and the source nobody remembers to guard produces no symbol to
    grep and no failure to observe. Catching it at the write needs one check
    that new axes and new tools inherit for free.

    `environment` is refused because it is an accident of this run that varies
    between runs and is disclosed nowhere: *"semgrep is not on PATH"* is true,
    is ours, and would appear on a stranger's page as the reason nobody scored
    them. `unattributed` is refused because it is the DEFAULT — so forgetting
    to attribute costs a failed run rather than a public page, which is the
    whole inversion (`base.md` § *Canonical homes* → the structural remedy).

    `publisher` and `project` pass: the first is a fact the server's page owes
    its reader, the second a limitation this site states in its own voice.
    """
    if report.get("registry_state") in CARRIED_STATES:
        # ⚠ A CARRIED REPORT IS ALREADY-JUDGED CONTENT, AND RE-JUDGING IT HERE
        # BLOCKED THE WHOLE RUN. Its gaps were vetted when it was published;
        # it cannot be regenerated, because there is no current entry (or no
        # successful scan) behind it. So the only two options for a carried
        # report are "publish the last vetted version" and "delete a live
        # page" — and refusing it chooses the second, for every other server
        # in the run as well, permanently for a delisted one. Measured: every
        # report published before `fault` existed lacks the key, reads as
        # `unattributed`, and would have taken the next nightly run to exit 2
        # having written nothing.
        return []
    problems: list[str] = []
    for axis, entry in sorted(report.get("axes", {}).items()):
        # ⚠ CHECKED BEFORE THE `score is not None` SKIP BELOW, because a SCORED
        # axis is exactly where this hides. `score_axis` renormalises an
        # unassessable sub-check away, so an axis whose credential scan died
        # for reasons of ours still publishes a number — and this function used
        # to return at the next line, having looked at nothing. Measured:
        # `detect-secrets` timing out took Auth Posture to 80 at coverage 0.65
        # with ZERO gaps reported and *"`detect-secrets` was not available to
        # this worker"* on the page. The axis-level `fault` is `None` whenever
        # a score exists, so it could not have carried this.
        for raw_sub in sorted(set(entry.get("unmeasured_faults") or ())):
            try:
                sub_fault = Fault(raw_sub)
            except ValueError:
                problems.append(
                    f"{name}/{axis} renormalised away a sub-check with an "
                    f"unrecognised fault {raw_sub!r} — publication refuses what "
                    "it cannot attribute"
                )
                continue
            if not sub_fault.publishable:
                problems.append(
                    f"{name}/{axis} scored {entry.get('score')} at coverage "
                    f"{entry.get('assessed_weight')}, but part of it went "
                    f"unmeasured and the gap is {sub_fault.value}, not the "
                    "server's. A partly-measured axis publishes a number that "
                    "looks like an answer — fix the run, do not publish it"
                )
        if entry.get("score") is not None:
            continue
        raw = entry.get("fault") or Fault.UNATTRIBUTED.value
        try:
            fault = Fault(raw)
        except ValueError:
            # An unknown token is not a reason to proceed. Fail closed, and
            # say what arrived so a typo is one line from fixed.
            problems.append(
                f"{name}/{axis} is unassessed with an unrecognised fault "
                f"{raw!r} — publication refuses what it cannot attribute"
            )
            continue
        if not fault.publishable:
            problems.append(
                f"{name}/{axis} is unassessed and the gap is {fault.value}, "
                f"not the server's: {entry.get('reason', '')[:90]!r}. Our own "
                "tooling must not be published as the reason a third party "
                "went unscored — fix the run, do not publish it"
            )
    return problems


def publication_errors(cohort: Cohort, reports: Iterable[dict]) -> list[str]:
    """Every reason this set of reports must not be published for this cohort.

    Returned rather than raised so a caller can print all of them at once: the
    interesting failure is "these six servers vanished", not the first one.

    **Both directions are load-bearing and they fail differently.** A pinned
    server with no report is a live URL that will 404 — the failure this whole
    mechanism exists to prevent. A report with no pin is a URL we would start
    serving without recording the promise to keep serving it, which is how 100
    pages were published and lost. The slug check catches the third case: the
    right servers published at the wrong addresses.

    Every one of these is invisible after the fact. The file regenerates
    cleanly, the site builds, the tests that read the published data pass over
    a consistent smaller set — and only a stranger's link breaks.
    """
    by_name = {r["name"]: r for r in reports}
    problems: list[str] = []
    for name, report in sorted(by_name.items()):
        problems.extend(unpublishable_gaps(name, report))
    for pin in cohort.servers:
        pinned_report = by_name.get(pin.name)
        if pinned_report is None:
            problems.append(
                f"{pin.name} is pinned at /servers/{pin.slug}/ but produced no "
                "report, so that page would stop existing"
            )
        elif pinned_report["slug"] != pin.slug:
            problems.append(
                f"{pin.name} is pinned at /servers/{pin.slug}/ but its report "
                f"publishes /servers/{pinned_report['slug']}/"
            )
    for name in sorted(set(by_name) - cohort.names):
        problems.append(
            f"{name} would be published without being pinned, so nothing "
            "promises to keep its page"
        )
    return problems


def mark_status(
    report: dict, *, status: str, observed_on: str,
    scan: str = "The scan below is current.",
) -> dict:
    """Label a report whose registry entry is not `active`.

    `scan` is what the note says about the scan under it: the default holds for
    a page scanned in this run, and `pass_by` says when an older one was taken.

    **A deprecated server is SCANNED, not carried forward.** Its entry is still
    in the manifest, so its declared source resolves and the numbers can be
    current — and a stale scan published beside a perfectly readable repository
    would be a worse page than a fresh one. Measured on the first real run: 1
    of the 40 pinned servers is `deprecated` today, and 349 of 33,081 registry
    entries are not active-and-latest, so this is an ordinary condition rather
    than an exception.

    `registry_state` then carries the registry's OWN word rather than a
    vocabulary of ours. The publisher said "deprecated"; we are relaying that,
    and `03` has no band for it — so it is reported and not scored, the same
    treatment `reachability` gives an unreadable repository.
    """
    # ⚠ TWO VOCABULARIES SHARE THIS FIELD, AND ONE OF THEM IS A THIRD PARTY'S.
    # `status` is relayed verbatim from the registry (`registry.py`:
    # `_clean(official.get("status")) or "active"`), while `CARRIED_STATES`
    # are words of OURS that `unpublishable_gaps` reads as "already vetted,
    # do not re-judge". A registry that introduces `delisted` — an entirely
    # natural word for it to choose, and the API note in `06` explicitly warns
    # that new statuses are relayed — would hand a freshly-scanned server a
    # bypass of the publication gate: measured, an `environment` gap on a
    # marked report goes from 1 refusal to 0, publishing "semgrep is not on
    # PATH" as the reason a third party went unscored.
    #
    # Fail closed, symmetric with `carry_forward`, which already refuses a
    # state outside `CARRIED_STATES`. It cannot fire today (the registry uses
    # `active` and `deprecated`), which is exactly when to install it — the
    # durable fix is to stop sharing one field between the two vocabularies,
    # and that is a published-schema decision rather than a guard.
    if status in OUR_STATES:
        raise CohortError(
            f"the registry reported status {status!r}, which collides with a "
            "state of ours — relaying it would publish our meaning of the word "
            "as the registry's, and a carried one would disable the gap check"
        )
    marked = dict(report)
    status = _redacted(status)
    marked["registry_state"] = status
    marked["registry_note"] = (
        f"The registry lists this server with status {status} (observed "
        f"{observed_on}). That is the publisher's own label, not a finding of "
        f"ours, and no axis scores it. {scan}"
    )
    return marked


# A report that was published before and cannot be regenerated now. Both
# states mean "the content below was measured earlier": `delisted` when the
# registry no longer carries the server, `stale` when it does and this run
# could not measure it. `unpublishable_gaps` does not re-litigate either.
CARRIED_STATES = frozenset({"delisted", "stale"})

# The registry entry moved after the scan on the page, and no run has read the
# new one yet. NOT a carried state: its gaps are judged like any page's.
CHANGED_STATE = "changed"

# Words of ours in a field that also relays the registry's. `listed` is one:
# it promises a reader an active entry and an empty note.
OUR_STATES = CARRIED_STATES | {CHANGED_STATE, "listed"}


def pass_by(
    page: dict, *, version: str, moved: bool, status: str, observed_on: str,
) -> dict:
    """The page to publish for a server this run listed but did not scan.

    The scan is untouched; only what the page says about the REGISTRY is
    re-derived, from tonight's entry. So a page is never left stating an entry
    that moved, and a label clears itself when the entry reverts.

    `moved` is whether tonight's entry differs from the one the scan read.
    """
    return {**page, **_registry_line(page, version=version, moved=moved,
                                     status=status, observed_on=observed_on)}


def stamp_status_change(before: dict | None, row: dict, at: str) -> dict:
    """`row` with `status_changed_at` = `at` when it keeps `before`'s scan and
    says something new about the registry.

    `scanned_at` cannot date that change and `checked_at` moves on a retry that
    changed nothing, so this is what dates the PAGE (the site's `pageModified`).
    Compared here, on the row about to be written, so no path that keeps a page
    has to remember to stamp it. A row kept unchanged carries its old stamp, or,
    if it was relabelled before the field existed, the run that last tried it.
    """
    if before is None or row.get("scanned_at") != before.get("scanned_at"):
        return row
    if all(row.get(k) == before.get(k) for k in ("registry_state", "registry_note")):
        tried = str(before.get("checked_at") or "")
        # A run's stamp is its start, so only a kept scan is older than it.
        if "status_changed_at" in row or tried <= str(before.get("scanned_at") or ""):
            return row
        return {**row, "status_changed_at": tried}
    return {**row, "status_changed_at": at}


def _registry_line(
    page: dict, *, version: str, moved: bool, status: str, observed_on: str
) -> dict:
    """`registry_state` and `registry_note` for a page this run did not scan."""
    scanned_on = str(page.get("scanned_at", ""))[:10]
    if not moved:
        if status == "active":
            return {"registry_state": "listed", "registry_note": ""}
        return mark_status(
            {}, status=status, observed_on=observed_on,
            scan=f"The scores below are from the scan on {scanned_on}.",
        )
    # Registry text, published: the page's own version already went through this.
    version, status = _redacted([version, status])
    scanned = str(page.get("version", ""))
    what = (
        f"now lists version {version}"
        if version != scanned
        else f"has changed its entry for version {version}"
    )
    return {
        "registry_state": CHANGED_STATE,
        "registry_note": (
            f"The registry {what} (observed {observed_on}), and mcpwatchman has "
            f"not scanned that yet. The scores below are from the scan of version "
            f"{scanned} on {scanned_on}. Changed entries are scanned ahead of "
            "unchanged ones."
            + (
                f" The registry lists this server with status {status}: the "
                "publisher's own label, scored by no axis."
                if status != "active"
                else ""
            )
        ),
    }


def carry_forward(
    previous: dict, *, checked_on: str, observation: str, state: str = "delisted",
    not_recomputed_because: str | None = None, checked_at: str | None = None,
) -> dict:
    """The report to publish for a pinned server the registry no longer lists.

    **The page stays, and the numbers are NOT recomputed** — there is no current
    entry to scan, so the honest publication is the last scan taken while the
    server was listed, labelled as exactly that. Both dates travel: `scanned_at`
    is left alone, because that is when the measurement happened, and
    `checked_on` records when we last looked for the entry.

    That labelling is the whole point. Carrying the report forward *silently*
    would leave an old scan reading as a current one — the same class of defect
    as a score without its coverage, arriving through the one door the scanner
    never opens, because the scanner only ever sees servers that are listed.

    `observation` states what was seen rather than why, the distinction
    `reachability` draws for a 404: absent from the listing and deliberately
    deleted are different facts, and only the first one was measured.

    `checked_at` is the stamp of the run that just tried and failed, when that
    run stamps (`checked_this_run`): the page carries the old scan but the new
    attempt, or a withheld page would drop out of the rows its run is judged on.
    """
    scanned_on = str(previous.get("scanned_at", ""))[:10]
    if state not in CARRIED_STATES:
        raise ValueError(f"not a carried state: {state!r}")
    carried = dict(previous)
    if checked_at:
        carried["checked_at"] = checked_at
    # ⚠ THIS WAS HARDCODED `"delisted"` AND PUBLISHED A CONTRADICTION. The
    # our-side-failure caller passes an observation beginning "This server is
    # listed in the registry…" while the state said `delisted` — two opposite
    # claims about a named third party in one record. `stale` is that case:
    # listed, and the scan below is the last one we could take.
    carried["registry_state"] = state
    carried["registry_note"] = (
        f"{observation} (last checked {checked_on}). This page is kept because "
        "its URL is public; the scores below are from the last scan taken while "
        "the server was listed"
        + (f", on {scanned_on}" if scanned_on else "")
        + ", and have not been recomputed"
        + (
            # ⚠ THIS SUFFIX WAS UNCONDITIONAL AND CONTRADICTED THE STATE IT
            # WAS PAIRED WITH — the second contradiction in this function
            # tonight. `stale` means the registry DOES list the server, so the
            # caller's observation says "this server is listed" while the tail
            # said "there is no current entry to scan": two opposite claims in
            # one published note about a named third party. Fixing the state
            # and leaving the prose fixed half the defect.
            #
            # ⚠ AND IT HAPPENED A THIRD TIME, which is why the tail is now
            # overridable rather than derived from `state` alone. `stale` was
            # standing in for "our scan failed", but the status-collision
            # caller reaches it with a scan that SUCCEEDED — so its new
            # observation ("shown instead") was published followed by "the scan
            # that would have refreshed them did not complete", contradicting
            # the sentence written to fix the contradiction. A caller that
            # knows why the scores are stale must be able to say so.
            not_recomputed_because
            if not_recomputed_because
            else ", because there is no current entry to scan."
            if state == "delisted"
            else ", because the scan that would have refreshed them did not "
                 "complete."
        )
    )
    return carried


# A handful of pages keeping an older scan is an ordinary night — a clone that
# timed out, a scratch mount that filled — and each one is labelled and retried
# for free. Measured: 0 kept in 492 on a quiet box, 3 in 29 under load. What is
# NOT ordinary is most of the set: an exhausted GitHub token or a broken
# toolchain gives every remaining server the same our-side gap, and the run used
# to write hundreds of "the most recent scan could not measure it" notes and
# EXIT 0 — a scheduled run that changed nothing, reported as success.
STALE_FLOOR = 5
STALE_MAX_SHARE_PERCENT = 10


def _instant(value: object) -> datetime | None:
    """An aware instant, or None — a time with no offset cannot be ordered
    against one with an offset, so it is as unreadable as garbage here."""
    try:
        at = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return at if at.tzinfo is not None else None


def checked_this_run(reports: Iterable[dict]) -> list[dict]:
    """The rows the run that wrote this set looked at — every row, unless it says otherwise.

    A nightly that stops at its deadline (`ops/scan_cohort.py`) passes the
    servers it did not reach through unchanged, so "of the set" stops meaning
    "of tonight's attempts": 200 failures in 1,700 attempts is a broken night,
    and against 10% of a 5,000-row set it would pass. So a run stamps
    `checked_at` — its own start — on every row it looked at, kept and carried
    ones included, and this returns the rows carrying the newest stamp,
    compared as instants (two spellings of one time are one stamp).

    ⚠ **Every row counts — the rule this replaced — when the stamps cannot be
    the newest run's:** no row stamped; a stamp or scan time that is not an
    aware ISO 8601 instant; or a row scanned at or after the newest stamp
    without carrying it, which is a run that did not stamp (`main`'s code
    before this field) leaving a stamp inherited through a kept page.

    What this cannot see is a run that reached NO pin: it writes the previous
    set back, stamps and all, and that file is as publishable as it was last
    night. Refusing that run is the driver's (`ops/scan_cohort.py`, which knows
    what it reached), not a property of the file.
    """
    rows = list(reports)
    stamped: list[tuple[dict, datetime]] = []
    for r in rows:
        if r.get("checked_at"):
            at = _instant(r["checked_at"])
            if at is None:
                return rows
            stamped.append((r, at))
    if not stamped:
        return rows
    newest = max(at for _, at in stamped)
    judged = [r for r, at in stamped if at == newest]
    ids = {id(r) for r in judged}
    for r in rows:
        if id(r) in ids:
            continue
        scanned = _instant(r.get("scanned_at", ""))
        if scanned is None or scanned >= newest:
            return rows
    return judged


def systemic_staleness(reports: Iterable[dict]) -> str | None:
    """Why this set must not be published, if too much of it kept an older scan.

    ONE function, two enforcers: `ops/scan_cohort.py` calls it before writing,
    and `tests/test_site_scans.py` calls it on the committed file — so the rule
    cannot move in one and not the other (the pair that drifted twice in one
    session is recorded in this repo's memory).

    Per-page staleness stays absorbed, which keeps the stance that a refused gap
    costs that page its refresh, not the run; only a share past
    `max(STALE_FLOOR, 10%)` is treated as the run itself having failed.

    EVERY stale row counts, but the share is of the rows this run looked at
    (`checked_this_run`): a page not due tonight is no reason to forgive a
    failure, and a stale page is never one a run may pass by (`ops/scan_cohort.py`
    retries every one), so no stamp can hide one. On a run that looked at every
    row the share is of the whole set, as it always was; it is never larger.
    """
    rows = list(reports)
    stale = sorted(r.get("name", "?") for r in rows if r.get("registry_state") == "stale")
    looked_at = checked_this_run(rows)
    limit = max(STALE_FLOOR, len(looked_at) * STALE_MAX_SHARE_PERCENT // 100)
    if len(stale) <= limit:
        return None
    return (
        f"{len(stale)} of {len(rows)} pages would keep an older scan, more than "
        f"the {limit} an ordinary run absorbs. A failure of ours at that scale "
        "is systemic — an exhausted GitHub token, a broken toolchain, a dead "
        "network — and publishing it would print our outage on every one of "
        "those pages. Nothing written; the published set is unchanged. "
        f"First few: {', '.join(stale[:5])}"
    )


# The full records' paging change in `site/src/data/api-changes.json`.
PAGING_CHANGE = "servers-json-pages"


def published_limit(changes: dict, today: date) -> int | None:
    """How many servers may be published, or None once there is no limit.

    `/api/servers.json` is page 1 of the full records, `page_size` to a page
    (`site/src/data/api-changes.json`), and a reader notices paging only when
    page 1 stops holding every server. That is announced 30 days ahead, so
    until the change has landed AND its `not_before` has passed, the published
    set may not outgrow one page.

    ONE function, two enforcers, as `systemic_staleness`: `ops/scan_cohort.py`
    refuses growth with it BEFORE anything is pinned — a pin cannot be removed,
    so a check that only fires after the pin is committed fires too late — and
    `tests/test_site_scans.py` refuses a committed set past it.
    """
    paging = next(c for c in changes["changes"] if c["id"] == PAGING_CHANGE)
    if paging["status"] == "landed" and today >= date.fromisoformat(paging["not_before"]):
        return None
    return int(changes["page_size"])


__all__ = [
    "CARRIED_STATES",
    "CHANGED_STATE",
    "OUR_STATES",
    "STALE_FLOOR",
    "STALE_MAX_SHARE_PERCENT",
    "FILE_NOTE",
    "atomic_write",
    "carry_forward",
    "checked_this_run",
    "mark_status",
    "pass_by",
    "publication_errors",
    "unpublishable_gaps",
    "Cohort",
    "CohortError",
    "PAGING_CHANGE",
    "PinnedServer",
    "load",
    "parse",
    "published_limit",
    "save",
    "systemic_staleness",
]
