"""Move `main` to a reviewed commit of `dev`, and tag it: `.github/workflows/sync.yml`.

    sync_main.py check COMMIT               verify, describe the sync, print the plan
    sync_main.py push  COMMIT --base SHA    verify again, then push `main` and the tag

The workflow runs `check`, waits for the operator's approval, then runs `push`
with the `main` the approval page described. An approval can come hours later,
so `push` repeats every check, and refuses if `main` has moved since.

Both run `main`'s copy of this file. The commit being synced is only ever read
as data (`git show`, `git log`), never checked out: its own code would otherwise
run beside the App's token.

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

SHA = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
INIT_VERSION = re.compile(r'^__version__ = "([^"]+)"$', re.MULTILINE)
GIT = shutil.which("git") or "git"
GH = shutil.which("gh") or "gh"

# Code that decides or performs a sync or a release. The approval page names
# any of it that changes, because the next sync runs under the changed copy.
GATE_PATHS = (".github/", "ops/sync_main.py")
# GitHub drops a job summary over 1 MiB whole, so the list has a stated end.
MAX_LISTED = 500


class RefusedError(Exception):
    """The sync must not happen; the message says why."""


@dataclass(frozen=True)
class Plan:
    base: str
    commit: str
    version: str
    #: The tag to create, or None when `v<version>` already names an older commit.
    tag: str | None


def git(*args: str, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(  # noqa: S603 - argument list, never a shell string
        [GIT, *args], capture_output=True, text=True, env=env)
    if done.returncode:
        raise RefusedError(f"git {args[0]} failed: {done.stderr.strip()}")
    return done.stdout.strip()


def is_ancestor(older: str, newer: str) -> bool:
    done = subprocess.run(  # noqa: S603
        [GIT, "merge-base", "--is-ancestor", older, newer], capture_output=True, text=True)
    if done.returncode not in (0, 1):  # anything else is an error, not a "no"
        raise RefusedError(f"git merge-base failed: {done.stderr.strip()}")
    return done.returncode == 0


def version_at(commit: str) -> str:
    """The version `commit` declares. Both files, because release.yml refuses a
    tag they disagree on, and by then `main` has moved."""
    try:
        project = tomllib.loads(git("show", f"{commit}:pyproject.toml"))["project"]["version"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        raise RefusedError(f"pyproject.toml at {commit[:9]} has no readable version") from exc
    found = INIT_VERSION.search(git("show", f"{commit}:src/mcpwatchman/__init__.py"))
    if found is None or found[1] != project:
        raise RefusedError(f"versions disagree at {commit[:9]}: pyproject.toml says {project}, "
                           f"__init__.py says {found[1] if found else 'nothing readable'}")
    if not VERSION.fullmatch(project):
        raise RefusedError(f"{project!r} is not an X.Y.Z version")
    return str(project)


def tag_for(commit: str, version: str) -> str | None:
    """The tag this sync creates. A range that never bumped keeps the tag it has."""
    tag = f"v{version}"
    if not git("tag", "--list", tag):
        return tag
    tagged = git("rev-parse", f"refs/tags/{tag}^{{commit}}")
    if is_ancestor(tagged, commit) and version_at(tagged) == version:
        return None
    raise RefusedError(f"{tag} already names {tagged[:9]}, which is not an earlier commit "
                       f"of this version; bump the version")


def require_green_ci(commit: str) -> None:
    """The newest ci.yml run for this commit's push to `dev` passed."""
    repo = os.environ["GITHUB_REPOSITORY"]
    done = subprocess.run(  # noqa: S603
        [GH, "api", f"repos/{repo}/actions/workflows/ci.yml/runs"
                    f"?head_sha={commit}&branch=dev&event=push&per_page=100"],
        capture_output=True, text=True)
    if done.returncode:
        raise RefusedError(f"could not read CI's result: {done.stderr.strip()}")
    # Matched again here: a filter the API ignored would hand back other runs.
    runs = [r for r in json.loads(done.stdout)["workflow_runs"]
            if (r["head_sha"], r["head_branch"], r["event"]) == (commit, "dev", "push")]
    if not runs:
        raise RefusedError(f"CI never ran on {commit[:9]} as a push to dev; only the last "
                           "commit of each push has a run")
    newest = max(runs, key=lambda r: r["id"])
    if newest["status"] != "completed":
        raise RefusedError(f"CI is still {newest['status']} on {commit[:9]}")
    if newest["conclusion"] != "success":
        raise RefusedError(f"CI ended in {newest['conclusion']} on {commit[:9]}")


def verify(commit: str, expected_base: str | None = None) -> Plan:
    if os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise RefusedError("this workflow runs from main only")
    if not SHA.fullmatch(commit):
        raise RefusedError("the commit must be a full 40-character lowercase id")
    git("fetch", "-q", "origin", "+refs/heads/main:refs/remotes/origin/main",
        "+refs/heads/dev:refs/remotes/origin/dev", "+refs/tags/*:refs/tags/*")
    base = git("rev-parse", "refs/remotes/origin/main")
    if expected_base is not None and base != expected_base:
        raise RefusedError(f"main moved from {expected_base[:9]} to {base[:9]} after the "
                           "approval page was written; start again")
    if commit == base:
        raise RefusedError("main is already at this commit")
    if not is_ancestor(commit, "refs/remotes/origin/dev"):
        raise RefusedError(f"{commit[:9]} is not on dev")
    if not is_ancestor(base, commit):
        raise RefusedError(f"{commit[:9]} is not a fast-forward of main ({base[:9]})")
    version = version_at(commit)
    tag = tag_for(commit, version)
    require_green_ci(commit)
    return Plan(base, commit, version, tag)


def describe(plan: Plan) -> str:
    """What the operator reads before approving."""
    span = f"{plan.base}..{plan.commit}"
    count = int(git("rev-list", "--count", span))
    # A subject is anyone's text: drop what could hide or reorder it. Each line
    # starts with a commit id, so none can close the code block.
    log = git("log", f"--max-count={MAX_LISTED}", "--format=%h %s", span).splitlines()
    commits = ["".join(c for c in line if c.isprintable()) for line in log]
    if count > MAX_LISTED:
        commits.append(f"... and {count - MAX_LISTED} older commits NOT LISTED")
    gates = git("diff", "--name-only", plan.base, plan.commit, "--", *GATE_PATHS).splitlines()
    url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
           f"{os.environ['GITHUB_REPOSITORY']}/compare/{plan.base}...{plan.commit}")
    tag = (f"creates `{plan.tag}`, which **publishes to PyPI**" if plan.tag
           else f"none: `v{plan.version}` already names an earlier commit of this version")
    lines = [f"## Sync main to v{plan.version}", "",
             f"- `main` moves `{plan.base[:9]}` to `{plan.commit}`",
             f"- Tag: {tag}",
             f"- Commits: {count} ([compare]({url}))"]
    if gates:
        lines += ["- ⚠ **Changes the sync, release or CI code itself:**",
                  *(f"  - `{path}`" for path in gates)]
    return "\n".join([*lines, "", "```text", *commits, "```", ""])


def push(plan: Plan) -> None:
    """`main` and the tag together or not at all, and never by force."""
    # The token travels in the environment: an argument shows in the process list.
    basic = base64.b64encode(f"x-access-token:{os.environ['APP_TOKEN']}".encode()).decode()
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    env = {**os.environ, "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": f"http.{server}/.extraheader",
           "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}"}
    refs = [f"{plan.commit}:refs/heads/main"]
    if plan.tag:
        name, email, subject = git(
            "log", "-1", "--format=%cn%n%ce%n%s", plan.commit).split("\n", 2)
        git("tag", "-a", plan.tag, plan.commit, "-m", subject,
            env={**os.environ, "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email})
        refs.append(f"refs/tags/{plan.tag}")
    git("push", "--atomic", "origin", *refs, env=env)


def append(variable: str, text: str) -> None:
    if path := os.environ.get(variable):
        with Path(path).open("a", encoding="utf-8") as handle:
            handle.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check").add_argument("commit")
    pushing = commands.add_parser("push")
    pushing.add_argument("commit")
    pushing.add_argument("--base", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            plan = verify(args.commit)
            text = describe(plan)
            append("GITHUB_STEP_SUMMARY", text)
            append("GITHUB_OUTPUT", f"base={plan.base}\n")
            print(text)
        else:
            plan = verify(args.commit, args.base)
            push(plan)
            print(f"main is at {plan.commit}; tag: {plan.tag or 'none created'}")
    except RefusedError as exc:
        print(f"::error::sync refused: {' '.join(str(exc).split())}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
