"""`ops/sync_main.py` and the workflow around it: what a sync refuses.

Run for real, as a process, in a throwaway checkout of a throwaway origin. Only
`gh` is a stand-in, answering with the CI runs each test gives it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "ops/sync_main.py"
WORKFLOWS = ROOT / ".github/workflows"
GIT = shutil.which("git") or "git"

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="needs git")


class Repo:
    """`main` at 1.0.0 (tagged), `dev` one bumped commit ahead, CI green on it."""

    def __init__(self, root: Path) -> None:
        self.root, self.origin, self.tree = root, root / "origin.git", root / "tree"
        bin_dir = root / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text(f'#!/bin/sh\ncat "{root}/runs.json"\n')
        gh.chmod(0o755)
        self.env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(root),
                    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                    "GITHUB_REF": "refs/heads/main", "GITHUB_REPOSITORY": "o/r",
                    "APP_TOKEN": "t", "GITHUB_OUTPUT": str(root / "output"),
                    "GITHUB_STEP_SUMMARY": str(root / "summary")}
        self.tree.mkdir()
        self.git("init", "-q", "--bare", str(self.origin))
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "T")
        self.git("config", "user.email", "t@example.invalid")
        self.git("remote", "add", "origin", str(self.origin))
        self.base = self.commit("1.0.0", "first")
        self.git("tag", "-a", "v1.0.0", "-m", "first")
        self.git("push", "-q", "origin", "main", "v1.0.0")
        self.git("checkout", "-qb", "dev")
        self.tip = self.commit("1.1.0", "second")
        self.publish_dev()

    def git(self, *args: str) -> str:
        return subprocess.run(  # noqa: S603 - argument list, never a shell string
            [GIT, *args], cwd=self.tree, env=self.env, check=True,
            capture_output=True, text=True).stdout.strip()

    def commit(self, version: str, subject: str, *, init: str | None = None,
               extra: str | None = None) -> str:
        package = self.tree / "src/mcpwatchman"
        package.mkdir(parents=True, exist_ok=True)
        (self.tree / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n')
        (package / "__init__.py").write_text(f'__version__ = "{init or version}"\n')
        if extra:
            path = self.tree / extra
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x\n")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", subject)
        return self.git("rev-parse", "HEAD")

    def publish_dev(self, **run: object) -> None:
        self.git("push", "-qf", "origin", "dev")
        self.ci({"head_sha": self.git("rev-parse", "dev"), **run})

    def ci(self, *runs: dict[str, object]) -> None:
        green = {"id": 1, "head_branch": "dev", "event": "push",
                 "status": "completed", "conclusion": "success"}
        (self.root / "runs.json").write_text(
            json.dumps({"workflow_runs": [{**green, **run} for run in runs]}))

    def run(self, *args: str, **env: str) -> tuple[int, str]:
        done = subprocess.run(  # noqa: S603
            [sys.executable, str(SCRIPT), *args], cwd=self.tree, env={**self.env, **env},
            capture_output=True, text=True)
        assert not done.stderr, done.stderr
        return done.returncode, done.stdout

    def refs(self) -> str:
        return self.git("ls-remote", str(self.origin))

    def refused(self, *args: str, because: str, **env: str) -> None:
        """Refused by BOTH commands, for this reason, with origin untouched."""
        before = self.refs()
        base = self.git("ls-remote", str(self.origin), "refs/heads/main").split()[0]
        for command in (["check", *args], ["push", *args, "--base", base]):
            rc, out = self.run(*command, **env)
            assert rc == 1, out
            assert out.startswith("::error::sync refused: "), out
            assert because in out
        assert self.refs() == before


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)


def test_an_approved_sync_moves_main_and_tags_exactly_that_commit(repo: Repo) -> None:
    rc, out = repo.run("check", repo.tip)
    assert rc == 0, out
    assert (repo.root / "output").read_text() == f"base={repo.base}\n"
    assert repo.tip not in repo.git("ls-remote", str(repo.origin), "refs/heads/main")

    rc, out = repo.run("push", repo.tip, "--base", repo.base)
    assert rc == 0, out
    refs = repo.refs()
    assert f"{repo.tip}\trefs/heads/main" in refs
    assert f"{repo.tip}\trefs/tags/v1.1.0^{{}}" in refs


def test_the_approval_page_names_the_move_the_tag_and_every_commit(repo: Repo) -> None:
    repo.commit("1.1.0", "third \u202e reversed", extra=".github/workflows/ci.yml")
    repo.publish_dev()
    assert repo.run("check", repo.git("rev-parse", "dev"))[0] == 0
    page = (repo.root / "summary").read_text()
    assert repo.base[:9] in page and repo.git("rev-parse", "dev") in page
    assert "`v1.1.0`" in page and "publishes to PyPI" in page
    assert "second" in page and "third  reversed" in page
    assert "Changes the sync, release or CI code" in page
    assert "`.github/workflows/ci.yml`" in page


def test_an_ordinary_sync_carries_no_gate_warning(repo: Repo) -> None:
    assert repo.run("check", repo.tip)[0] == 0
    assert "Changes the sync" not in (repo.root / "summary").read_text()


def test_a_commit_not_on_dev_is_refused(repo: Repo) -> None:
    repo.git("checkout", "-qb", "feature")
    stray = repo.commit("1.2.0", "never reviewed")
    repo.git("push", "-q", "origin", "feature")
    repo.ci({"head_sha": stray})
    repo.refused(stray, because="is not on dev")


def test_a_commit_that_is_not_a_fast_forward_is_refused(repo: Repo) -> None:
    repo.git("checkout", "-q", "main")
    repo.commit("1.0.1", "main went its own way")
    repo.git("push", "-q", "origin", "main")
    repo.refused(repo.tip, because="is not a fast-forward")


@pytest.mark.parametrize("bad", ["dev", "HEAD", "abc1234", "A" * 40, "0" * 40 + "\n", "$(id)"])
def test_only_a_full_commit_id_is_accepted(repo: Repo, bad: str) -> None:
    repo.refused(bad, because="full 40-character")


def test_a_commit_that_does_not_exist_is_refused(repo: Repo) -> None:
    repo.refused("0" * 40, because="git merge-base failed")


def test_syncing_to_where_main_already_is_is_refused(repo: Repo) -> None:
    repo.refused(repo.base, because="already at this commit")


def test_a_run_from_any_ref_but_main_is_refused(repo: Repo) -> None:
    repo.refused(repo.tip, because="from main only", GITHUB_REF="refs/heads/dev")


@pytest.mark.parametrize(("runs", "because"), [
    ([], "CI never ran"),
    ([{"conclusion": "failure"}], "ended in failure"),
    ([{"conclusion": "cancelled"}], "ended in cancelled"),
    ([{"status": "in_progress", "conclusion": None}], "still in_progress"),
    # The newest run decides, whatever order the API lists them in.
    ([{"id": 1}, {"id": 2, "conclusion": "failure"}], "ended in failure"),
    # Green, but not for this commit's push to dev.
    ([{"head_sha": "f" * 40}], "CI never ran"),
    ([{"head_branch": "feature"}], "CI never ran"),
    ([{"event": "pull_request"}], "CI never ran"),
])
def test_ci_must_have_passed_on_that_commit(
        repo: Repo, runs: list[dict[str, object]], because: str) -> None:
    repo.ci(*({"head_sha": repo.tip, **run} for run in runs))
    repo.refused(repo.tip, because=because)


def test_an_unreadable_ci_result_is_refused(repo: Repo) -> None:
    (repo.root / "bin/gh").write_text("#!/bin/sh\necho 'HTTP 502' >&2\nexit 1\n")
    repo.refused(repo.tip, because="could not read CI's result")


def test_versions_that_disagree_are_refused_before_main_moves(repo: Repo) -> None:
    half = repo.commit("1.2.0", "half a bump", init="1.1.0")
    repo.publish_dev()
    repo.refused(half, because="versions disagree")


def test_a_version_already_released_from_another_commit_is_refused(repo: Repo) -> None:
    repo.git("checkout", "-qb", "feature", "main")
    repo.commit("1.1.0", "released elsewhere")
    repo.git("tag", "v1.1.0")
    repo.git("push", "-q", "origin", "v1.1.0")
    repo.refused(repo.tip, because="already names")


def test_a_range_without_a_bump_keeps_its_tag(repo: Repo) -> None:
    assert repo.run("push", repo.tip, "--base", repo.base)[0] == 0
    later = repo.commit("1.1.0", "test: only a test")
    repo.publish_dev()
    rc, out = repo.run("push", later, "--base", repo.tip)
    assert rc == 0 and "none created" in out, out
    refs = repo.refs()
    assert f"{later}\trefs/heads/main" in refs
    assert f"{repo.tip}\trefs/tags/v1.1.0^{{}}" in refs


def test_an_approval_for_an_older_main_is_refused(repo: Repo) -> None:
    """Approved, then another sync landed first: the page no longer describes this."""
    assert repo.run("push", repo.tip, "--base", repo.base)[0] == 0
    later = repo.commit("1.2.0", "next")
    repo.publish_dev()
    before = repo.refs()
    rc, out = repo.run("push", later, "--base", repo.base)
    assert rc == 1 and "main moved" in out, out
    assert repo.refs() == before


def test_a_refused_tag_leaves_main_where_it_was(repo: Repo) -> None:
    """As a ruleset would refuse it: neither ref may land alone."""
    hook = repo.origin / "hooks/update"
    hook.write_text('#!/bin/sh\ncase "$1" in refs/tags/*) exit 1;; esac\n')
    hook.chmod(0o755)
    before = repo.refs()
    rc, out = repo.run("push", repo.tip, "--base", repo.base)
    assert rc == 1 and "git push failed" in out, out
    assert repo.refs() == before


def _workflow(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load((WORKFLOWS / name).read_text())
    return loaded


def test_only_the_approved_job_can_reach_the_app_key() -> None:
    flow = _workflow("sync.yml")
    assert flow["permissions"] == {}
    check, push = flow["jobs"]["check"], flow["jobs"]["push"]
    assert "environment" not in check and "secrets." not in json.dumps(check)
    assert push["environment"] == "main-sync" and push["needs"] == "check"
    for job in (check, push):
        assert "write" not in job["permissions"].values()
        # An `if:` could run the push after a failed check.
        assert "if" not in job and not any("if" in step for step in job["steps"])


def test_sync_never_checks_out_the_commit_or_pastes_it_into_a_shell() -> None:
    for job in _workflow("sync.yml")["jobs"].values():
        for step in job["steps"]:
            assert "${{" not in step.get("run", "")
            if step.get("uses", "").startswith("actions/checkout@"):
                assert "ref" not in step["with"]
                assert step["with"]["persist-credentials"] is False


def test_sync_can_only_be_started_by_hand() -> None:
    # YAML 1.1 reads the bare key `on` as True.
    assert list(_workflow("sync.yml")[True]) == ["workflow_dispatch"]  # type: ignore[index]


def test_publishing_to_pypi_goes_through_its_environment() -> None:
    jobs = _workflow("release.yml")["jobs"]
    minting = {name for name, job in jobs.items() if "id-token" in job.get("permissions", {})}
    assert minting == {"publish"}
    assert jobs["publish"]["environment"] == "pypi"
