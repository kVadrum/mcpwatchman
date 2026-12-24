"""Move `main` to a reviewed commit of `dev`, and tag it: `.github/workflows/sync.yml`.

    sync_main.py check COMMIT              verify, write the approval page
    sync_main.py push  COMMIT --tag TAG    verify again, then push `main` and the tag

The workflow runs `check`, waits for the operator's approval, then runs `push`
with the tag the approval page named. An approval can come hours later, so `push`
repeats every check, and refuses if `main` or the tag is not what the page said.

Both run `main`'s copy of this file. The commit being synced is only ever read
as data (`git show`, `git log`), never checked out: its own code would otherwise
run beside the App's token. Run it with `python3 -I`: without it Python looks for
modules in `ops/` first, and a synced `ops/json.py` would be that code.

Standard library only: nothing is installed in either job.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SHA = re.compile(r"[0-9a-f]{40}")
# No leading zeroes: the wheel's name drops them, and release.yml then refuses it.
VERSION = re.compile(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}")
# release.yml's own search, character for character: where the two read a file
# differently, `main` moves and then the release fails.
INIT_VERSION = re.compile(r'__version__ = "([^"]+)"')
GIT = shutil.which("git") or "git"
GH = shutil.which("gh") or "gh"
SERVER = os.environ.get("GITHUB_SERVER_URL", "https://github.com")

# Code that decides or performs a sync or a release, and what hatchling reads to
# choose the wheel's files: it leaves out an ignored module even if git tracks it.
# The approval page names any that change, and everything under .github/.
GATE_FILES = ("ops/sync_main.py", "requirements/build.txt", "hatch.toml",
              ".gitignore", ".hgignore")
# GitHub drops a job summary over 1 MiB and leaves the job green, so the operator
# would approve a blank page. Two lists at these limits stay under it.
MAX_LISTED = 500
MAX_WIDTH = 200


class RefusedError(Exception):
    """The sync must not happen; the message says why."""


@dataclass(frozen=True)
class Plan:
    base: str
    commit: str
    version: str
    #: The tag to create, or None when `v<version>` already names a commit on `main`.
    tag: str | None


def setting(name: str) -> str:
    if value := os.environ.get(name):
        return value
    raise RefusedError(f"{name} is not set")


def git(*args: str, env: dict[str, str] | None = None) -> str:
    """Decoded here, not by `text=True`, which turns a carriage return in a commit
    subject into a new line and fails on bytes that are not UTF-8."""
    done = subprocess.run(  # noqa: S603 - argument list, never a shell string
        [GIT, *args], capture_output=True, env=env)
    if done.returncode:
        raise RefusedError(f"git {args[0]} failed: {done.stderr.decode(errors='replace')}")
    return done.stdout.decode(errors="replace").strip()


def is_ancestor(older: str, newer: str) -> bool:
    done = subprocess.run(  # noqa: S603
        [GIT, "merge-base", "--is-ancestor", older, newer], capture_output=True, text=True)
    if done.returncode not in (0, 1):  # anything else is an error, not a "no"
        raise RefusedError(f"git merge-base failed: {done.stderr.strip()}")
    return done.returncode == 0


def file_at(commit: str, path: str) -> str:
    """Regular files only. For a symlink git returns the link's target as text,
    which can itself be valid TOML, while a build reads the file it points to."""
    if not git("ls-tree", commit, "--", path).startswith("100"):
        raise RefusedError(f"{path} at {commit[:9]} is not a regular file")
    return git("show", f"{commit}:{path}")


def manifest_at(commit: str) -> dict[str, Any]:
    try:
        return tomllib.loads(file_at(commit, "pyproject.toml"))
    except tomllib.TOMLDecodeError as exc:
        raise RefusedError(f"pyproject.toml at {commit[:9]} is not readable") from exc


def build_config(commit: str) -> str:
    """What the manifest decides about the wheel PyPI receives: how it is built, and
    what installing it brings in. Not the version, which most syncs change and the
    page's title gives. As `repr`, which
    keeps every TOML type apart: `==` calls `true` and `1` equal, and JSON has no
    dates. Reordered settings differ too, which costs only a needless warning."""
    manifest = manifest_at(commit)
    project = {key: value for key, value in manifest["project"].items() if key != "version"}
    return repr([manifest.get("build-system"), project, manifest.get("tool", {}).get("hatch")])


def version_at(commit: str) -> str:
    """The version `commit` declares. Both files, because release.yml refuses a
    tag they disagree on, and by then `main` has moved."""
    try:
        project = manifest_at(commit)["project"]["version"]
    except (KeyError, TypeError) as exc:
        raise RefusedError(f"pyproject.toml at {commit[:9]} has no readable version") from exc
    found = INIT_VERSION.search(file_at(commit, "src/mcpwatchman/__init__.py"))
    if found is None or found[1] != project:
        raise RefusedError(f"versions disagree at {commit[:9]}: pyproject.toml says {project}, "
                           f"__init__.py says {found[1] if found else 'nothing readable'}")
    if not VERSION.fullmatch(found[1]):
        raise RefusedError(f"{project!r} is not an X.Y.Z version")
    return found[1]


def ordered(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def tag_for(base: str, version: str) -> str | None:
    """The tag this sync creates. A range that never bumped keeps the tag it has,
    if `main` already holds it: one pushed from `dev` was refused by release.yml,
    and keeping it would move `main` with no release to follow."""
    tag = f"v{version}"
    if not git("tag", "--list", tag):
        return tag
    tagged = git("rev-parse", f"refs/tags/{tag}^{{commit}}")
    if is_ancestor(tagged, base) and version_at(tagged) == version:
        return None
    raise RefusedError(f"{tag} already names {tagged[:9]}, which is not a commit "
                       "of this version on main; bump the version")


def require_green_ci(commit: str) -> None:
    """The newest ci.yml run for this commit's push to `dev` passed."""
    repo = setting("GITHUB_REPOSITORY")
    done = subprocess.run(  # noqa: S603
        [GH, "api", f"repos/{repo}/actions/workflows/ci.yml/runs"
                    f"?head_sha={commit}&branch=dev&event=push&per_page=100"],
        capture_output=True, text=True)
    if done.returncode:
        raise RefusedError(f"could not read CI's result: {done.stderr.strip()}")
    # Matched again here: a filter the API ignored would hand back other runs.
    try:
        runs = [r for r in json.loads(done.stdout)["workflow_runs"]
                if (r["head_sha"], r["head_branch"], r["event"]) == (commit, "dev", "push")]
    except (ValueError, KeyError, TypeError) as exc:
        raise RefusedError("could not read CI's result: not the expected JSON") from exc
    if not runs:
        raise RefusedError(f"CI never ran on {commit[:9]} as a push to dev; only the last "
                           "commit of each push has a run")
    newest = max(runs, key=lambda r: r["id"])
    if newest["status"] != "completed":
        raise RefusedError(f"CI is still {newest['status']} on {commit[:9]}")
    if newest["conclusion"] != "success":
        raise RefusedError(f"CI ended in {newest['conclusion']} on {commit[:9]}")


def verify(commit: str) -> Plan:
    if os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise RefusedError("this workflow runs from main only")
    if not SHA.fullmatch(commit):
        raise RefusedError("the commit must be a full 40-character lowercase id")
    git("fetch", "-q", "origin", "+refs/heads/main:refs/remotes/origin/main",
        "+refs/heads/dev:refs/remotes/origin/dev", "+refs/tags/*:refs/tags/*")
    base = git("rev-parse", "refs/remotes/origin/main")
    # One rule for two cases: `main` moved while the run waited for approval, or
    # an old run was re-run, which GitHub does with that run's old copy of this file.
    started = setting("GITHUB_SHA")
    if base != started:
        raise RefusedError(f"main is at {base[:9]}, but this run started from {started[:9]}; "
                           "start a new run")
    if commit == base:
        raise RefusedError("main is already at this commit")
    if not is_ancestor(commit, "refs/remotes/origin/dev"):
        raise RefusedError(f"{commit[:9]} is not on dev")
    if not is_ancestor(base, commit):
        raise RefusedError(f"{commit[:9]} is not a fast-forward of main ({base[:9]})")
    version, current = version_at(commit), version_at(base)
    if ordered(version) < ordered(current):
        raise RefusedError(f"the version goes back, from {current} to {version}")
    tag = tag_for(base, version)
    require_green_ci(commit)
    return Plan(base, commit, version, tag)


def block(records: str) -> list[str]:
    """NUL-separated records as a code block, one short line each. The text is
    anyone's: a subject or a path that kept a line break could close the block and
    write the rest of the page. The caller's records start with an id, a path
    under .github/ or fixed words, so none can be a closing fence itself."""
    items = [item for item in records.split("\0") if item]
    lines = ["".join(c for c in item if c.isprintable()) for item in items[:MAX_LISTED]]
    lines = [line if len(line) <= MAX_WIDTH else f"{line[:MAX_WIDTH]}..." for line in lines]
    if len(items) > MAX_LISTED:
        lines.append(f"... and {len(items) - MAX_LISTED} more NOT LISTED")
    return ["", "```text", *lines, "```", ""]


def describe(plan: Plan) -> str:
    """What the operator reads before approving."""
    span = f"{plan.base}..{plan.commit}"
    commits = git("log", "-z", "--format=%h %s", span)

    def changed(path: str) -> str:
        return git("diff", "-z", "--name-only", plan.base, plan.commit, "--", path)

    # One line each, ahead of .github/, whose paths can be too many to list.
    gates = [path for path in GATE_FILES if changed(path)]
    if build_config(plan.base) != build_config(plan.commit):
        gates.append("pyproject.toml (how the wheel is built, or what installing it brings in)")
    # In any directory, one can make the checkout a build reads differ from the commit
    # shown here. Its path is left out: a long one would be cut before the file's name.
    if changed(":(glob)**/.gitattributes"):
        gates.append(".gitattributes (can rewrite files as they are checked out)")
    if workflows := changed(".github/"):
        gates.append(workflows)
    url = f"{SERVER}/{setting('GITHUB_REPOSITORY')}/compare/{plan.base}...{plan.commit}"
    tag = (f"creates `{plan.tag}`, which **publishes to PyPI**" if plan.tag
           else f"none: `v{plan.version}` already names an earlier commit of this version")
    lines = [f"## Sync main to v{plan.version}", "",
             f"- `main` moves `{plan.base[:9]}` to `{plan.commit}`",
             f"- Tag: {tag}",
             f"- Commits: {git('rev-list', '--count', span)} ([compare]({url}))"]
    if gates:
        lines += ["", "⚠ **Changes the sync, release or CI code, or how the package is built:**",
                  *block("\0".join(gates))]
    return "\n".join([*lines, *block(commits)])


def push(plan: Plan) -> None:
    """`main` and the tag together or not at all, and only from the `main` on the
    page: a plain push would also land on one that moved part of the way since. The
    lease forces nothing, because `verify` proved the commit descends from it. If
    `main` reaches the approved commit itself meanwhile, git sends the tag alone:
    that is the state the page described, and refusing would leave it untagged."""
    # The token travels in the environment: an argument shows in the process list.
    basic = base64.b64encode(f"x-access-token:{setting('APP_TOKEN')}".encode()).decode()
    env = {**os.environ, "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": f"http.{SERVER}/.extraheader",
           "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}"}
    refs = [f"{plan.commit}:refs/heads/main"]
    if plan.tag:
        # Whoever started the run, as GitHub names them. Nothing from the commit:
        # an empty subject or name there would fail here, after the approval.
        actor = setting("GITHUB_ACTOR")
        email = f"{setting('GITHUB_ACTOR_ID')}+{actor}@users.noreply.github.com"
        git("tag", "-a", plan.tag, plan.commit, "-m", plan.tag,
            env={**os.environ, "GIT_COMMITTER_NAME": actor, "GIT_COMMITTER_EMAIL": email})
        refs.append(f"refs/tags/{plan.tag}")
    git("push", "--atomic", f"--force-with-lease=refs/heads/main:{plan.base}", "origin", *refs,
        env=env)


def append(variable: str, text: str) -> None:
    with Path(setting(variable)).open("a", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check").add_argument("commit")
    pushing = commands.add_parser("push")
    pushing.add_argument("commit")
    pushing.add_argument("--tag", required=True, help="the page's tag; empty for none")
    args = parser.parse_args(argv)
    try:
        plan = verify(args.commit)
        if args.command == "check":
            append("GITHUB_STEP_SUMMARY", describe(plan))
            append("GITHUB_OUTPUT", f"tag={plan.tag or ''}\n")
            # Never the page itself: the runner obeys `##[add-mask]text` anywhere in
            # a printed line, and would then blank that text out of the page too.
            print(f"checked {plan.commit}; the approval page is this run's summary")
        else:
            if (plan.tag or "") != args.tag:
                raise RefusedError(f"the page said tag {args.tag or 'none'}, and it would now "
                                   f"be {plan.tag or 'none'}; start a new run")
            push(plan)
            print(f"main is at {plan.commit}; tag: {plan.tag or 'none created'}")
    except RefusedError as exc:
        print(f"::error::sync refused: {' '.join(str(exc).split())}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
