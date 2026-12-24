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
MANIFEST_WARNING = "pyproject.toml (how the wheel is built, or what installing it brings in)"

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
                    "GITHUB_ACTOR": "operator", "GITHUB_ACTOR_ID": "7",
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

    def raw_commit(self, subject: bytes, count: int = 1) -> None:
        """Onto `dev` byte for byte: `git commit` would repair the encoding."""
        stream = b"".join(
            b"commit refs/heads/dev\ncommitter T <t@example.invalid> 0 +0000\n"
            b"data %d\n%s\n%s" % (len(subject), subject,
                                 b"" if n else b"from refs/heads/dev^0\n")
            for n in range(count))
        subprocess.run([GIT, "fast-import", "--quiet"],  # noqa: S603
                       cwd=self.tree, env=self.env, input=stream, check=True)

    def publish_dev(self, **run: object) -> None:
        self.git("push", "-qf", "origin", "dev")
        self.ci({"head_sha": self.git("rev-parse", "dev"), **run})

    def ci(self, *runs: dict[str, object]) -> None:
        green = {"id": 1, "head_branch": "dev", "event": "push",
                 "status": "completed", "conclusion": "success"}
        (self.root / "runs.json").write_text(
            json.dumps({"workflow_runs": [{**green, **run} for run in runs]}))

    def run(self, *args: str, **env: str) -> tuple[int, str]:
        """As a run just started from `main` would, unless `env` says otherwise."""
        started = {"GITHUB_SHA": self.main()}
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-I", str(SCRIPT), *args], cwd=self.tree,
            env={**self.env, **started, **env}, capture_output=True, text=True)
        assert not done.stderr, done.stderr
        return done.returncode, done.stdout

    def main(self) -> str:
        return self.git("ls-remote", str(self.origin), "refs/heads/main").split()[0]

    def page(self) -> str:
        """The approval page for `dev`, which must not reach the log."""
        rc, out = self.run("check", self.git("rev-parse", "dev"))
        assert rc == 0, out
        assert len(out.splitlines()) == 1 and "##[" not in out
        return (self.root / "summary").read_text()

    def refs(self) -> str:
        return self.git("ls-remote", str(self.origin))

    def refused(self, *args: str, because: str, **env: str) -> None:
        """Refused by BOTH commands, for this reason, with origin untouched."""
        before = self.refs()
        for command in (["check", *args], ["push", *args, "--tag", "v1.1.0"]):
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
    assert (repo.root / "output").read_text() == "tag=v1.1.0\n"
    assert repo.tip not in repo.git("ls-remote", str(repo.origin), "refs/heads/main")

    rc, out = repo.run("push", repo.tip, "--tag", "v1.1.0")
    assert rc == 0, out
    refs = repo.refs()
    assert f"{repo.tip}\trefs/heads/main" in refs
    assert f"{repo.tip}\trefs/tags/v1.1.0^{{}}" in refs
    assert "tagger operator <7+operator@users.noreply.github.com>" in repo.git(
        "cat-file", "tag", "v1.1.0")


def test_the_approval_page_names_the_move_the_tag_and_every_commit(repo: Repo) -> None:
    repo.commit("1.1.0", "third \u202e reversed", extra=".github/workflows/ci.yml")
    repo.publish_dev()
    page = repo.page()
    assert repo.base[:9] in page and repo.git("rev-parse", "dev") in page
    assert "`v1.1.0`" in page and "publishes to PyPI" in page
    assert "second" in page and "third  reversed" in page
    assert "Changes the sync, release or CI code" in page
    assert "\n.github/workflows/ci.yml\n" in page


def test_an_ordinary_sync_carries_no_gate_warning(repo: Repo) -> None:
    assert "Changes the sync" not in repo.page()


@pytest.mark.parametrize("path", [
    "ops/sync_main.py", "requirements/build.txt", "hatch.toml", ".gitignore", ".hgignore"])
def test_the_page_warns_about_code_that_guards_a_sync_or_release(repo: Repo, path: str) -> None:
    repo.commit("1.1.0", "chore: helper", extra=path)
    repo.publish_dev()
    assert f"\n{path}\n" in repo.page()


@pytest.mark.parametrize("folder", ["", "src/mcpwatchman/", "```" + " " * 220 + "/"])
def test_the_page_warns_when_a_checkout_could_differ_from_the_commit(
        repo: Repo, folder: str) -> None:
    repo.commit("1.1.0", "chore: line endings", extra=f"{folder}.gitattributes")
    repo.publish_dev()
    page = repo.page()
    assert "\n.gitattributes (can rewrite files as they are checked out)\n" in page
    assert sum(line.startswith("```") for line in page.splitlines()) == 4


@pytest.mark.parametrize("flooded", [".github", ".gitignore"])
def test_no_number_of_changed_files_hides_a_named_one(repo: Repo, flooded: str) -> None:
    """git matches a path to a directory of that name too, and lists all it holds."""
    (repo.tree / flooded).mkdir()
    for n in range(501):
        (repo.tree / flooded / str(n)).touch()
    named = ["ops/sync_main.py", "requirements/build.txt", "hatch.toml", ".gitignore", ".hgignore"]
    for path in (*named, ".gitattributes"):
        file = repo.tree / path
        file.parent.mkdir(exist_ok=True)
        if not file.is_dir():
            file.touch()
    with (repo.tree / "pyproject.toml").open("a") as handle:
        handle.write("[build-system]\nrequires = []\n")
    repo.git("add", "-A")
    repo.git("commit", "-qm", "chore: many files")
    repo.publish_dev()
    page = repo.page()
    assert ("more NOT LISTED" in page) == (flooded == ".github")
    assert "\n".join([
        "```text", *named, MANIFEST_WARNING,
        ".gitattributes (can rewrite files as they are checked out)", ""]) in page


@pytest.mark.parametrize("table", ["build-system]\nrequires = []",
                                   "tool.hatch.build]\nskip = true",
                                   "project.scripts]\nother = 'x:y'"])
def test_the_page_warns_when_the_wheel_is_built_differently(repo: Repo, table: str) -> None:
    with (repo.tree / "pyproject.toml").open("a") as handle:
        handle.write(f"[{table}\n")
    repo.git("commit", "-qam", "chore: packaging")
    repo.publish_dev()
    assert f"\n{MANIFEST_WARNING}\n" in repo.page()


def test_the_page_warns_of_a_new_dependency(repo: Repo) -> None:
    """Everyone who installs the package would install it too."""
    with (repo.tree / "pyproject.toml").open("a") as handle:
        handle.write('dependencies = ["other"]\n')
    repo.git("commit", "-qam", "chore: tidy")
    repo.publish_dev()
    assert f"\n{MANIFEST_WARNING}\n" in repo.page()


@pytest.mark.parametrize(("before", "after"), [
    ("true", "1"), ('"datetime.date(2026, 12, 24)"', "2026-12-24")])
def test_the_page_warns_when_a_build_setting_only_changes_type(
        repo: Repo, before: str, after: str) -> None:
    """Each pair is equal to a comparison that loses TOML's types."""
    for value in (before, after):
        repo.commit("1.1.0", "chore: packaging")
        with (repo.tree / "pyproject.toml").open("a") as handle:
            handle.write(f"[tool.hatch.build]\nreproducible = {value}\n")
        repo.git("commit", "-qam", "chore: packaging")
        repo.publish_dev()
        if value == before:
            tip = repo.git("rev-parse", "dev")
            assert repo.run("push", tip, "--tag", "v1.1.0")[0] == 0
    assert f"\n{MANIFEST_WARNING}\n" in repo.page()


@pytest.mark.parametrize("brk", ["\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029"])
def test_a_commit_subject_cannot_write_on_the_page(repo: Repo, brk: str) -> None:
    """Each of these is a line break to Python; a fence on its own line would end
    the block, and an unclosed comment after it hide every older commit."""
    repo.commit("1.1.0", f"ok{brk}```{brk}<!--{brk}##[add-mask]second")
    repo.publish_dev()
    lines = repo.page().splitlines()
    assert lines.count("```") == 1 and lines[-1] == "```"
    assert not any(line.startswith("<!--") for line in lines)


def test_a_file_name_cannot_write_on_the_page(repo: Repo) -> None:
    repo.commit("1.1.0", "x", extra=".github/a\n```\n<!--")
    repo.publish_dev()
    lines = repo.page().splitlines()
    assert ".github/a```<!--" in lines and lines.count("```") == 2


def test_the_page_stays_under_githubs_limit_and_says_what_it_leaves_out(repo: Repo) -> None:
    """Over 1 MiB, GitHub drops the page and leaves the job green."""
    repo.raw_commit(b"y" * 3000, count=501)
    repo.publish_dev()
    page = repo.page()
    assert len(page.encode()) < 2**20 and "Commits: 502 " in page
    assert "... and 2 more NOT LISTED" in page
    assert sum("yyy" in line for line in page.splitlines()) == 500


def test_a_subject_that_is_not_utf8_or_is_empty_still_syncs(repo: Repo) -> None:
    repo.raw_commit(b"caf\xe9")
    repo.raw_commit(b"")
    repo.publish_dev()
    assert "caf\ufffd" in repo.page()
    rc, out = repo.run("push", repo.git("rev-parse", "dev"), "--tag", "v1.1.0")
    assert rc == 0, out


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


def test_a_ci_answer_that_is_not_json_is_refused(repo: Repo) -> None:
    (repo.root / "runs.json").write_text("<html>")
    repo.refused(repo.tip, because="not the expected JSON")


@pytest.mark.parametrize(("version", "because"), [
    ("1.2.0rc1", "not an X.Y.Z version"),
    ("1.02.0", "not an X.Y.Z version"),
    ("1.\u0662.0", "not an X.Y.Z version"),
    ('1.2.0"\nversion = "1.2.0', "is not readable"),
    ("0.9.0", "goes back"),
])
def test_a_version_that_cannot_be_released_is_refused(
        repo: Repo, version: str, because: str) -> None:
    bad = repo.commit(version, "bad version", init=version.split('"')[0])
    repo.publish_dev()
    repo.refused(bad, because=because)


def test_a_manifest_without_a_version_is_refused(repo: Repo) -> None:
    (repo.tree / "pyproject.toml").write_text("[project]\n")
    repo.git("commit", "-qam", "no version")
    repo.publish_dev()
    repo.refused(repo.git("rev-parse", "dev"), because="no readable version")


@pytest.mark.parametrize("path", ["pyproject.toml", "src/mcpwatchman/__init__.py"])
def test_a_symlinked_version_file_is_refused(repo: Repo, path: str) -> None:
    """The link's target text would be read here, and the file behind it by the build."""
    file = repo.tree / path
    text = file.read_text()
    file.unlink()
    file.symlink_to(text + "#")
    repo.git("commit", "-qam", "chore: tidy")
    repo.publish_dev()
    repo.refused(repo.git("rev-parse", "dev"), because=f"{path} at")


def test_the_version_is_read_exactly_as_the_release_reads_it(repo: Repo) -> None:
    pattern = SCRIPT.read_text().split("INIT_VERSION = re.compile(r'")[1].split("')")[0]
    release = (WORKFLOWS / "release.yml").read_text()
    assert f"re.search(r'{pattern}'" in release.replace('\\"', '"')
    (repo.tree / "src/mcpwatchman/__init__.py").write_text(
        '# was __version__ = "1.0.0"\n__version__ = "1.1.0"\n')
    repo.git("commit", "-qam", "a comment the release would read first")
    repo.publish_dev()
    repo.refused(repo.git("rev-parse", "dev"), because="versions disagree")


def test_a_tag_pushed_before_main_got_there_is_refused(repo: Repo) -> None:
    """release.yml refused it, and a sync that kept it would never publish."""
    repo.git("tag", "v1.1.0", repo.tip)
    repo.git("push", "-q", "origin", "v1.1.0")
    repo.refused(repo.tip, because="already names")
    later = repo.commit("1.1.0", "test: only a test")
    repo.publish_dev()
    repo.refused(later, because="already names")


def test_a_tag_on_an_earlier_commit_of_another_version_is_refused(repo: Repo) -> None:
    """`v1.1.0` put on the 1.0.0 commit: it would never be released as itself."""
    repo.git("tag", "v1.1.0", repo.base)
    repo.git("push", "-q", "origin", "v1.1.0")
    repo.refused(repo.tip, because="already names")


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
    assert repo.run("push", repo.tip, "--tag", "v1.1.0")[0] == 0
    later = repo.commit("1.1.0", "test: only a test")
    repo.publish_dev()
    assert "Tag: none" in repo.page()
    rc, out = repo.run("push", later, "--tag", "")
    assert rc == 0 and "none created" in out, out
    refs = repo.refs()
    assert f"{later}\trefs/heads/main" in refs
    assert f"{repo.tip}\trefs/tags/v1.1.0^{{}}" in refs


def test_a_run_started_from_an_older_main_is_refused(repo: Repo) -> None:
    """Another sync landed during the wait, or an old run was re-run: the page, or
    this script, is not the current one."""
    assert repo.run("push", repo.tip, "--tag", "v1.1.0")[0] == 0
    later = repo.commit("1.2.0", "next")
    repo.publish_dev()
    repo.refused(later, because="start a new run", GITHUB_SHA=repo.base)


@pytest.mark.parametrize("promised", ["", "v1.0.9"])
def test_a_tag_the_page_did_not_name_is_never_created(repo: Repo, promised: str) -> None:
    before = repo.refs()
    rc, out = repo.run("push", repo.tip, "--tag", promised)
    assert rc == 1 and "the page said tag" in out, out
    assert repo.refs() == before


def test_main_reaching_the_approved_commit_during_the_push_still_gets_its_tag(
        repo: Repo) -> None:
    wrapper = repo.root / "bin/git"
    wrapper.write_text(f'#!/bin/sh\n[ "$1" = push ] && '
                       f'"{GIT}" push -q origin {repo.tip}:refs/heads/main\nexec "{GIT}" "$@"\n')
    wrapper.chmod(0o755)
    rc, out = repo.run("push", repo.tip, "--tag", "v1.1.0")
    assert rc == 0, out
    assert repo.main() == repo.tip
    assert f"{repo.tip}\trefs/tags/v1.1.0^{{}}" in repo.refs()


def test_main_moving_during_the_push_stops_it(repo: Repo) -> None:
    """To a commit still below the approved one, which a plain push would accept."""
    later = repo.commit("1.1.0", "third")
    repo.publish_dev()
    wrapper = repo.root / "bin/git"
    wrapper.write_text(f'#!/bin/sh\n[ "$1" = push ] && '
                       f'"{GIT}" push -q origin {repo.tip}:refs/heads/main\nexec "{GIT}" "$@"\n')
    wrapper.chmod(0o755)
    rc, out = repo.run("push", later, "--tag", "v1.1.0")
    assert rc == 1 and "git push failed" in out, out
    assert repo.main() == repo.tip and "v1.1.0" not in repo.refs()


def test_the_token_reaches_git_only_through_its_environment(repo: Repo) -> None:
    log = repo.root / "git.log"
    wrapper = repo.root / "bin/git"
    wrapper.write_text(f'#!/bin/sh\necho "$* | $GIT_CONFIG_COUNT | $GIT_CONFIG_KEY_0 '
                       f'| $GIT_CONFIG_VALUE_0" >> "{log}"\nexec "{GIT}" "$@"\n')
    wrapper.chmod(0o755)
    assert repo.run("push", repo.tip, "--tag", "v1.1.0")[0] == 0
    calls = [line for line in log.read_text().splitlines() if "AUTHORIZATION" in line]
    assert len(calls) == 1
    command, count, key, value = calls[0].split(" | ")
    assert command.startswith("push --atomic") and "eC1hY2Nlc3M" not in command
    assert count == "1" and key == "http.https://github.com/.extraheader"
    assert value == "AUTHORIZATION: basic eC1hY2Nlc3MtdG9rZW46dA=="  # x-access-token:t


def test_a_refused_tag_leaves_main_where_it_was(repo: Repo) -> None:
    """As a ruleset would refuse it: neither ref may land alone."""
    hook = repo.origin / "hooks/update"
    hook.write_text('#!/bin/sh\ncase "$1" in refs/tags/*) exit 1;; esac\n')
    hook.chmod(0o755)
    before = repo.refs()
    rc, out = repo.run("push", repo.tip, "--tag", "v1.1.0")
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


def test_a_synced_module_cannot_run_in_place_of_the_standard_library() -> None:
    """Without -I, `ops/` comes first on the import path: an `ops/json.py` synced
    once would run beside the App's token from then on."""
    runs = [step["run"] for job in _workflow("sync.yml")["jobs"].values()
            for step in job["steps"] if "run" in step]
    assert len(runs) == 2
    assert all(run.startswith("python3 -I ops/sync_main.py ") for run in runs)


def test_sync_can_only_be_started_by_hand() -> None:
    # YAML 1.1 reads the bare key `on` as True.
    assert list(_workflow("sync.yml")[True]) == ["workflow_dispatch"]  # type: ignore[index]


def test_the_release_build_never_imports_from_the_checkout() -> None:
    assert _workflow("release.yml")["jobs"]["build"]["env"] == {"PYTHONSAFEPATH": "1"}


def test_publishing_to_pypi_goes_through_its_environment() -> None:
    jobs = _workflow("release.yml")["jobs"]
    minting = {name for name, job in jobs.items() if "id-token" in job.get("permissions", {})}
    assert minting == {"publish"}
    assert jobs["publish"]["environment"] == "pypi"
