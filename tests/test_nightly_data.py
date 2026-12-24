"""`site/scripts/nightly-data.mjs`: which data a Workers Builds build publishes.

Run for real, by node, in a throwaway checkout against a throwaway origin. The
one rule: the nightly's data only when its manifest names the exact commit being
built, else the tree's own.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REF = "refs/data/published"
GIT = shutil.which("git") or "git"
NODE = shutil.which("node") or "node"

pytestmark = pytest.mark.skipif(
    not (shutil.which("node") and shutil.which("git")), reason="needs node and git")


def _report(slug: str, v: int, **extra: object) -> str:
    return json.dumps({"name": f"io.x/{slug}", "slug": slug, "v": v,
                       "repository_url": "https://example.invalid/x", **extra})


class Checkout:
    def __init__(self, root: Path) -> None:
        self.origin, self.tree = root / "origin.git", root / "tree"
        self.env = {"PATH": os.environ["PATH"], "HOME": str(root),
                    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                    **{f"GIT_{who}_{k}": "t@example.invalid"
                       for who in ("AUTHOR", "COMMITTER") for k in ("NAME", "EMAIL")}}
        self.tree.mkdir()
        self.git("init", "-q", "--bare", str(self.origin))
        self.git("init", "-q", "-b", "main")
        scripts = self.tree / "site" / "scripts"
        scripts.mkdir(parents=True)
        shutil.copy(ROOT / "site/scripts/nightly-data.mjs", scripts)
        self.head = self.commit({"site/src/data/reports/a.json": _report("a", 1),
                                 "site/src/data/reports/gone.json": _report("gone", 1),
                                 "site/src/data/history.json": '{"tree": 1}'})

    def git(self, *args: str) -> str:
        return subprocess.run(  # noqa: S603 - argument list, never a shell string
            [GIT, *args], cwd=self.tree, env=self.env, check=True,
            capture_output=True, text=True).stdout.strip()

    def commit(self, files: dict[str, str]) -> str:
        for rel, body in files.items():
            path = self.tree / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        self.git("add", "-A")
        self.git("commit", "-qm", "x")
        return self.git("rev-parse", "HEAD")

    def publish(self, files: dict[str, str] | None = None, *, commit: str | None = None,
                link: str | None = None) -> None:
        """The ref as the nightly leaves it, `files` changing it."""
        held = {"site/src/data/reports/a.json": _report("a", 2),
                "site/src/data/reports/é-new.json": _report("é-new", 2),
                "site/src/data/history.json": '{"night": 1}',
                "manifest.json": json.dumps({"main_commit": commit or self.head}),
                **(files or {})}
        self.git("checkout", "-q", "--orphan", "night")
        self.git("rm", "-rqf", ".")
        if link:
            (self.tree / link).parent.mkdir(parents=True, exist_ok=True)
            (self.tree / link).symlink_to("/etc/hostname")
        self.commit({k: v for k, v in held.items() if v is not None})
        self.git("push", "-qf", str(self.origin), f"HEAD:{REF}")
        self.git("checkout", "-qf", "main")

    def build(self, **env: str) -> tuple[int, str]:
        done = subprocess.run(  # noqa: S603 - argument list, never a shell string
            [NODE, "scripts/nightly-data.mjs"], cwd=self.tree / "site", text=True,
            env={**self.env, "WORKERS_CI": "1", "MCPW_DATA_REMOTE": str(self.origin),
                 "MCPW_DATA_RETRY_MS": "1", **env},
            capture_output=True, timeout=60)
        return done.returncode, done.stdout + done.stderr

    @property
    def data(self) -> dict[str, object]:
        base = self.tree / "site/src/data"
        return {**{f.stem: json.loads(f.read_text())["v"]
                   for f in (base / "reports").iterdir()},
                "history": next(iter(json.loads((base / "history.json").read_text())))}


OWN = {"a": 1, "gone": 1, "history": "tree"}


@pytest.fixture
def checkout(tmp_path: Path) -> Checkout:
    return Checkout(tmp_path)


def test_the_nightlys_data_replaces_the_trees_whole(checkout: Checkout) -> None:
    """Never an overlay: the site globs the directory, so a server the ref no
    longer holds would keep a page beside it."""
    checkout.publish()
    rc, out = checkout.build()
    assert rc == 0, out
    assert checkout.data == {"a": 2, "é-new": 2, "history": "night"}
    assert "building the nightly's data: 2 reports" in out


def test_a_correction_synced_after_a_nightly_is_not_undone(checkout: Checkout) -> None:
    """No scan time changes in a correction, so "newest wins" put the older
    nightly page back over it."""
    checkout.publish()
    checkout.commit({"site/src/data/reports/a.json": _report("a", 99)})
    rc, out = checkout.build()
    assert rc == 0, out
    assert checkout.data == {**OWN, "a": 99}
    assert "was gated against" in out


def test_the_checkout_outranks_the_variable(checkout: Checkout) -> None:
    checkout.publish()
    rc, out = checkout.build(WORKERS_CI_COMMIT_SHA="0" * 40)
    assert rc == 0, out
    assert checkout.data["a"] == 2


def test_the_variable_answers_when_the_checkout_cannot(checkout: Checkout) -> None:
    checkout.publish()
    (checkout.tree / ".git").rename(checkout.tree.parent / "moved.git")
    assert checkout.build(WORKERS_CI_COMMIT_SHA=checkout.head)[0] == 0
    assert checkout.data["a"] == 2


def test_no_ref_yet_builds_the_tree(checkout: Checkout) -> None:
    rc, out = checkout.build()
    assert rc == 0, out
    assert "does not exist" in out
    assert checkout.data == OWN


def test_a_ref_that_cannot_be_read_fails_the_build(checkout: Checkout) -> None:
    rc, out = checkout.build(MCPW_DATA_REMOTE=str(checkout.origin) + ".absent")
    assert rc == 1, out
    assert "failed 4 times" in out
    assert checkout.data == OWN


def test_outside_workers_builds_it_does_nothing(checkout: Checkout) -> None:
    checkout.publish()
    assert checkout.build(WORKERS_CI="") == (0, "")
    assert checkout.data == OWN


def test_a_manifest_git_cannot_read_fails_the_build(checkout: Checkout, tmp_path: Path) -> None:
    """Read as "names another commit", it would put the tree's older data live."""
    checkout.publish()
    broken = tmp_path / "bin" / "git"
    broken.parent.mkdir()
    # The script runs `git -C STORE cat-file`: the subcommand, never a path's words.
    # It reads its input before failing, or the script can meet a broken pipe first.
    broken.write_text('#!/bin/sh\n[ "$3" = cat-file ] && { cat >/dev/null; exit 128; }\n'
                      f'exec {shlex.quote(GIT)} "$@"\n')
    broken.chmod(0o755)
    rc, out = checkout.build(PATH=f"{broken.parent}:{os.environ['PATH']}")
    assert rc == 1, out
    assert "REFUSED" in out and "cat-file" in out, out
    assert checkout.data == OWN


@pytest.mark.parametrize("manifest", ["not json", "null", '{"main_commit": null}', "{}"])
def test_a_manifest_that_names_no_commit_builds_the_tree(
    checkout: Checkout, manifest: str,
) -> None:
    checkout.publish({"manifest.json": manifest})
    rc, out = checkout.build()
    assert rc == 0, out
    assert checkout.data == OWN


@pytest.mark.parametrize(("files", "why"), [
    ({"site/package.json": "{}"}, "unexpected path"),
    ({"site/src/data/reports/x/y.json": _report("y", 1)}, "unexpected path"),
    ({"site/src/data/reports/.hidden.json": "{}"}, "unexpected path"),
    ({"site/src/data/reports/b.json": _report("c", 1)}, "does not hold the report"),
    ({"site/src/data/reports/b.json": "{"}, "is not JSON"),
    ({"site/src/data/reports/b.json": "null"}, "does not hold the report"),
    ({"site/src/data/reports/b.json": _report("b", 1, repository_url="javascript:x")},
     "repository_url that is not http"),
    ({"site/src/data/reports/b.json": _report("b", 1, axes={"m": {"evidence": [
        {"url": "data:text/html,x"}]}})}, "url that is not http"),
    ({"site/src/data/reports/b.json": _report("b", 1, pad="x" * (4 << 20))}, "bytes"),
    ({"site/src/data/history.json": None}, "is missing"),
    ({"site/src/data/history.json": "{"}, "is not JSON"),
])
def test_matching_data_we_cannot_accept_fails_the_build(
    checkout: Checkout, files: dict[str, str], why: str,
) -> None:
    """Never a quiet fall back to the tree: that is older than what is live."""
    checkout.publish(files)
    rc, out = checkout.build()
    assert rc == 1, out
    assert "REFUSED" in out and why in out
    assert checkout.data == OWN, "refused data reached the tree"


def test_a_symlink_is_refused(checkout: Checkout) -> None:
    checkout.publish(link="site/src/data/reports/z.json")
    rc, out = checkout.build()
    assert rc == 1, out
    assert "not a regular file" in out
    assert checkout.data == OWN


@pytest.mark.parametrize("url", ["", "HTTPS://example.invalid/x"])
def test_an_empty_link_and_an_upper_case_scheme_are_accepted(checkout: Checkout, url: str) -> None:
    """Most evidence carries `url: ""` — the page then renders no link."""
    checkout.publish({"site/src/data/reports/b.json": _report("b", 1, repository_url=url)})
    assert checkout.build()[0] == 0


def test_every_committed_report_passes_the_same_check(checkout: Checkout) -> None:
    """The rules above against the real store, so a report shape the nightly
    writes and the build refuses is found here, not by a site that stops moving."""
    data = ROOT / "site/src/data"
    checkout.publish({"site/src/data/reports/a.json": None,
                      "site/src/data/reports/é-new.json": None,
                      "site/src/data/history.json": (data / "history.json").read_text(),
                      **{f"site/src/data/reports/{f.name}": f.read_text()
                         for f in (data / "reports").iterdir()}})
    rc, out = checkout.build()
    assert rc == 0, out


def test_npm_run_build_really_calls_it() -> None:
    """⚠ `site/.npmrc` sets `ignore-scripts=true`, under which npm skips a
    `prebuild` WITHOUT A WORD (measured 2026-12-23): every nightly build would
    have published main's own older data and looked fine. `ops/nightly.sh`
    reads this same string in main to know its build can take the data."""
    scripts = json.loads((ROOT / "site/package.json").read_text())["scripts"]
    assert scripts["build"].startswith("node scripts/nightly-data.mjs && ")
    assert "prebuild" not in scripts
