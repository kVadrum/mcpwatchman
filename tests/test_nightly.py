"""`ops/nightly.sh`, run for real against a throwaway origin.

The nightly is a gate whose failure mode is reporting success while doing
nothing, so each outcome is pinned by what the run DID — what reached
`origin/dev` and `refs/data/published`, whether Cloudflare was asked to build —
alongside its exit code and the line it logs. The world is small but real: a
bare origin with `main` and `dev`, a clone running the committed script, `npm`
and `curl` stubbed on PATH, and a stub scanner standing in for the 46-minute
cohort run (`FAKE_SCAN` shapes it).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from mcpwatchman.goldset import AXES

SCRIPT = Path(__file__).resolve().parents[1] / "ops" / "nightly.sh"
# `mcpwatchman.store` and every in-package module it imports. A test that seeds
# a fake `main` with the store seeds all of these: a list per test went one
# import out of date, and its nightly failed to import the store.
STORE_MODULES = ("src/mcpwatchman/store.py", "src/mcpwatchman/slug.py")
GIT = shutil.which("git") or "git"
BASH = shutil.which("bash") or "bash"

pytestmark = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("bash", "git", "flock")),
    reason="needs bash, git and flock",
)

# Stands in for ops/scan_cohort.py: rewrites the published data (or not), and
# can push to origin/dev mid-run the way a concurrent session would. Its knobs
# come from a file beside the repository, not the environment: the scan stage
# gets an allowlisted environment, which is the thing under test.
SCAN_STUB = '''\
import argparse, json, os, subprocess, sys, tempfile
ap = argparse.ArgumentParser()
ap.add_argument("--out"); ap.add_argument("--cohort")
a = ap.parse_args()
knobs = json.load(open(os.path.join(os.path.dirname(os.getcwd()), "knobs.json")))
if knobs.get("FAKE_SCAN") != "same":
    rows = json.load(open(a.out))
    for row in rows:
        row["v"] += 1
    if knobs.get("FAKE_SCAN") == "unconfirmed":
        # Scanned tonight, Maintenance scored from a repository the real gate
        # cannot name, so it can never be confirmed public: withheld.
        rows[0].update(scanned_at="2026-10-21T02:00:00Z",
                       repository_url="https://gitlab.com/acme/a")
        rows[0]["axes"]["maintenance"]["assessed_weight"] = "0.5"
    json.dump(rows, open(a.out, "w"))
move = knobs.get("FAKE_MOVE")
if move:
    d = tempfile.mkdtemp()
    run = lambda *c: subprocess.run(c, cwd=d, check=True, capture_output=True)
    branch = "main" if move == "main" else "dev"
    run("git", "clone", "-q", "-b", branch, knobs["FAKE_ORIGIN"], ".")
    path, body = (("rules/_meta/changelog.md", "## 0.1.2 — moved\\n")
                  if move == "contract" else ("README.md", "moved\\n"))
    open(os.path.join(d, path), "w").write(body)
    # Another session, with its own identity: the scan it runs inside reads
    # no git config, by design.
    run("git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
        "commit", "-qam", f"concurrent: {move}")
    run("git", "push", "-q", "origin", branch)
sys.exit(0)
'''

# `npm run build`: the one built file the nightly compares the live site with.
NPM_STUB = '''\
#!{python}
import json, sys
from pathlib import Path
if sys.argv[1] == "run":
    data = Path("src/data")
    mono = data / "scans.json"
    rows = (json.loads(mono.read_text()) if mono.exists()
            else [json.loads(f.read_text()) for f in sorted((data / "reports").iterdir())])
    out = Path("dist/api"); out.mkdir(parents=True, exist_ok=True)
    (out / "index.json").write_text(json.dumps({{"servers": rows}}))
'''

# Cloudflare: a POST builds origin's `main` with the ref's data when its manifest
# names that commit, else with main's own — `site/scripts/nightly-data.mjs`'s
# rule, tested for real in test_nightly_data.py — and a GET serves the result.
CURL_STUB = '''\
#!{python}
import json, os, subprocess, sys
from pathlib import Path
root = Path({root!r})
def git(*a):
    return subprocess.run(["git", "--git-dir", str(root / "origin.git"), *a],
                          capture_output=True, text=True)
with open(root / "curl.log", "a") as f:
    f.write(json.dumps({{"argv": sys.argv, "env": dict(os.environ)}}) + "\\n")
knobs = json.loads((root / "cloud.json").read_text()) if (root / "cloud.json").exists() else {{}}
live = root / "live.json"
if "POST" in sys.argv:
    with open(root / "hook.log", "a") as f:
        f.write(sys.stdin.read())
    if knobs.get("refuse"):
        print("404", end="")
        print("curl: could not reach", (root / "hook.log").read_text(), file=sys.stderr)
        sys.exit(22)
    print(knobs.get("hook_status", "200"), end="")
    if "hook_status" in knobs:
        sys.exit(0)
    if knobs.get("build_fails"):
        sys.exit(0)
    if knobs.pop("sync_during_build", None):
        (root / "cloud.json").write_text(json.dumps(knobs))
        tree = knobs.get("synced_tree") or git("rev-parse", "main^{{tree}}").stdout.strip()
        new = git("-c", "user.name=t", "-c", "user.email=t@example.invalid",
                  "commit-tree", "-p", "main", "-m", "sync", tree).stdout.strip()
        git("update-ref", "refs/heads/main", new)
    if knobs.get("builds_fail_after_sync"):
        sys.exit(0)
    ref, main = "refs/data/published", git("rev-parse", "main").stdout.strip()
    manifest = git("show", ref + ":manifest.json")
    ours = manifest.returncode == 0 and json.loads(manifest.stdout)["main_commit"] == main
    base = (ref if ours else "main") + ":site/src/data/"
    mono = git("show", base + "scans.json")
    if mono.returncode == 0:
        rows = json.loads(mono.stdout)
    else:
        names = git("ls-tree", "--name-only", base + "reports").stdout.split()
        rows = [json.loads(git("show", base + "reports/" + n).stdout) for n in sorted(names)]
    live.write_text(json.dumps({{"servers": rows}}))
elif live.exists():
    Path(sys.argv[sys.argv.index("--output") + 1]).write_text(live.read_text())
else:
    sys.exit(22)
'''

HOOK = "https://hooks.example.invalid/deploy/hook-sentinel"
PUBLISHED = "refs/data/published"

FILES = {
    "README.md": "fixture\n",
    "ops/cohort.json": "{}\n",
    "ops/scan_cohort.py": SCAN_STUB,
    # The keys the real visibility gate reads, with Maintenance unassessed:
    # nothing to ask, and nothing missing for it to refuse.
    "site/src/data/scans.json": json.dumps([{
        "name": name, "slug": name, "scanned_at": "2026-10-20T02:00:00Z",
        "registry_state": "listed", "registry_note": "", "v": 1,
        "axes": {"maintenance": {"assessed_weight": "0"}},
    } for name in ("a", "b")]) + "\n",
    "site/src/data/history.json": json.dumps(
        {"schema": 1, "axes": list(AXES), "through": None, "drops": [], "servers": {}}) + "\n",
    "site/package.json": '{"scripts": {"build": "node scripts/nightly-data.mjs && x"}}\n',
    "rules/_meta/changelog.md": "## 0.1.1 — fixture\n",
    "src/mcpwatchman/__init__.py": "",
    "src/mcpwatchman/cohort.py": "def systemic_staleness():\n    pass\n",
    "src/mcpwatchman/workers/__init__.py": "",
    "src/mcpwatchman/workers/scanner/__init__.py": "",
    "src/mcpwatchman/workers/scanner/runner.py": "",
    "src/mcpwatchman/workers/scoring/weights.py": 'CURRENT_METHODOLOGY_VERSION = "0.2.0"\n',
    "tests/test_site_scans.py": "def test_ok():\n    pass\n",
    "tests/test_site_example.py": "def test_ok():\n    pass\n",
    "tests/test_cohort.py": "def test_ok():\n    pass\n",
}


@dataclass
class World:
    root: Path
    env: dict[str, str]

    @property
    def origin(self) -> Path:
        return self.root / "origin.git"

    def git(self, *args: str, cwd: Path | None = None) -> str:
        done = subprocess.run(  # noqa: S603 - argument list, never a shell string
            [GIT, *args], cwd=cwd or self.root / "seed", env=self.env,
            check=True, capture_output=True, text=True,
        )
        return done.stdout

    def commit_to(self, branch: str, path: str, body: str) -> None:
        """A commit on origin's `branch`, made the way another seat would."""
        seed = self.root / "seed"
        self.git("checkout", "-q", "-B", branch, f"origin/{branch}")
        (seed / path).write_text(body)
        self.git("commit", "-qam", f"edit {path}")
        self.git("push", "-q", "origin", branch)
        self.git("checkout", "-q", "main")

    def dev_log(self) -> list[str]:
        return self.git("--git-dir", str(self.origin), "log", "--format=%s", "dev").splitlines()

    def run(self, **extra: str) -> tuple[int, str]:
        repo = self.root / "repo"
        self.git("fetch", "-q", "origin", cwd=repo)
        env = {**self.env, **extra}
        (self.root / "knobs.json").write_text(
            json.dumps({k: v for k, v in env.items() if k.startswith("FAKE_")}))
        done = subprocess.run(  # noqa: S603 - argument list, never a shell string
            [BASH, str(repo / "ops" / "nightly.sh")], cwd=repo,
            env=env, capture_output=True, text=True, timeout=180,
        )
        return done.returncode, done.stdout + done.stderr

    @property
    def hook_calls(self) -> int:
        log = self.root / "hook.log"
        return len(log.read_text().splitlines()) if log.exists() else 0

    @property
    def deployed(self) -> bool:
        """Cloudflare was asked to build."""
        return self.hook_calls > 0

    def cloud(self, **knobs: object) -> None:
        (self.root / "cloud.json").write_text(json.dumps(knobs))

    def curls(self) -> list[dict]:
        return [json.loads(x) for x in (self.root / "curl.log").read_text().splitlines()]

    def published(self) -> dict[str, dict] | None:
        """Every file `refs/data/published` holds, or None when there is no ref."""
        refs = self.git("--git-dir", str(self.origin), "for-each-ref", PUBLISHED)
        if not refs.strip():
            return None
        names = self.git("--git-dir", str(self.origin), "ls-tree", "-r", "--name-only", PUBLISHED)
        return {n: json.loads(self.git("--git-dir", str(self.origin), "show", f"{PUBLISHED}:{n}"))
                for n in names.split()}


@pytest.fixture
def world(tmp_path: Path) -> World:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "npm").write_text(NPM_STUB.format(python=sys.executable))
    (bin_dir / "curl").write_text(CURL_STUB.format(python=sys.executable, root=str(tmp_path)))
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)
    (tmp_path / "hooks").mkdir()
    gitconfig = tmp_path / "gitconfig"
    gitconfig.write_text(
        "[user]\n\tname = t\n\temail = t@example.invalid\n"
        f"[core]\n\thooksPath = {tmp_path / 'hooks'}\n"
        "[init]\n\tdefaultBranch = main\n"
    )
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": str(gitconfig),
        "GIT_CONFIG_NOSYSTEM": "1",
        "MCPWATCHMAN_GITHUB_TOKEN": "unused-by-the-stub",
        "FAKE_ORIGIN": str(tmp_path / "origin.git"),
        # Never the real /var/tmp from a test.
        "MCPW_SCAN_TMP": str(tmp_path / "scan-tmp"),
        "MCPW_DEPLOY_HOOK": HOOK,
        "MCPW_LANDING_SECONDS": "0",
    }
    w = World(tmp_path, env)

    w.git("init", "-q", "--bare", str(w.origin), cwd=tmp_path)
    seed = tmp_path / "seed"
    seed.mkdir()
    w.git("init", "-q")
    real = {"ops/nightly.sh": SCRIPT.read_text(),
            "ops/visibility_gate.py": (SCRIPT.parent / "visibility_gate.py").read_text()}
    for rel, body in {**FILES, **real}.items():
        (seed / rel).parent.mkdir(parents=True, exist_ok=True)
        (seed / rel).write_text(body)
    w.git("add", "-A")
    w.git("commit", "-qm", "seed")
    w.git("remote", "add", "origin", str(w.origin))
    w.git("push", "-q", "origin", "main", "main:dev")
    w.git("fetch", "-q", "origin")

    repo = tmp_path / "repo"
    w.git("clone", "-q", str(w.origin), str(repo), cwd=tmp_path)
    # The script runs "$REPO/.venv/bin/python". A wrapper, not a symlink: a
    # symlinked venv interpreter resolves its prefix from the link's location
    # and loses the venv's pytest.
    venv_bin = repo / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    (venv_bin / "python").chmod(0o755)
    return w


def test_a_run_commits_the_new_data_to_dev(world: World) -> None:
    rc, out = world.run()
    assert rc == 0, out
    assert "committed to dev" in out
    assert world.dev_log()[0].startswith("data — nightly rescan")
    assert not world.deployed


def test_nothing_to_commit_never_says_committed(world: World) -> None:
    rc, out = world.run(FAKE_SCAN="same")
    assert rc == 0, out
    assert "nothing to commit" in out
    assert "committed to dev" not in out
    assert world.dev_log() == ["seed"]


def test_a_contract_mismatch_at_start_is_a_quiet_skip(world: World) -> None:
    world.commit_to("dev", "rules/_meta/changelog.md", "## 0.1.2 — newer\n")
    rc, out = world.run()
    assert rc == 11, out
    assert "SKIPPED" in out and "committed to dev" not in out
    assert not world.dev_log()[0].startswith("data")


def test_a_contract_mismatch_with_publishing_on_deploys_mains_pair(world: World) -> None:
    world.commit_to("dev", "rules/_meta/changelog.md", "## 0.1.2 — newer\n")
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 0, out
    assert world.deployed
    assert not world.dev_log()[0].startswith("data")


def test_a_contract_mismatch_keeps_mains_pages_not_devs(world: World) -> None:
    """The 2026-10-29 failure (13): dev's data came from a regeneration under a
    newer ruleset, one server's scan failed so its page was KEPT, and the kept
    row carried a scanner stamp main had never declared into main's
    provenance gate. Under a mismatch a kept page now comes from main's data;
    a pin main has no page for yet keeps dev's, so no live page is dropped."""
    rows = json.loads(FILES["site/src/data/scans.json"])
    rows.append({**rows[0], "name": "c", "slug": "c"})
    for row in rows:
        row["stamp"] = "dev-only"
    world.commit_to("dev", "site/src/data/scans.json", json.dumps(rows) + "\n")
    world.commit_to("dev", "rules/_meta/changelog.md", "## 0.1.2 — newer\n")
    world.commit_to("main", "tests/test_site_scans.py", (
        "import json\n"
        "def test_every_kept_row_is_one_main_can_vouch_for():\n"
        "    rows = {r['slug']: r for r in json.load(open('site/src/data/scans.json'))}\n"
        "    assert sorted(rows) == ['a', 'b', 'c']\n"
        "    assert 'stamp' not in rows['a'] and 'stamp' not in rows['b']\n"
        "    assert rows['c']['stamp'] == 'dev-only'\n"
    ))
    rc, out = world.run(MCPW_PUBLISH="1", FAKE_SCAN="same")
    assert rc == 0, out
    assert "previous pages come from main" in out
    assert world.deployed
    assert not world.dev_log()[0].startswith("data")


def test_a_main_without_the_history_script_still_publishes(world: World) -> None:
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 0, out
    assert "score history not updated" in out
    assert world.deployed and world.dev_log()[0].startswith("data")


def test_the_data_commit_carries_the_score_history(world: World) -> None:
    root = SCRIPT.parents[1]
    seed = world.root / "seed"
    world.git("checkout", "-q", "-B", "main", "origin/main")
    for rel in ("ops/score_history.py", "src/mcpwatchman/history.py", *STORE_MODULES,
                "src/mcpwatchman/goldset.py", "src/mcpwatchman/workers/commits.py"):
        (seed / rel).write_text((root / rel).read_text())
        world.git("add", rel)
    world.git("commit", "-qm", "main gains the history derivation")
    world.git("push", "-q", "origin", "main")
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 0, out
    assert "updating the score history" in out and "FAULT" not in out
    shown = world.git("--git-dir", str(world.origin), "show", "dev:site/src/data/history.json")
    history = json.loads(shown)
    assert sorted(history["servers"]) == ["a", "b"]
    parent = world.git("--git-dir", str(world.origin), "rev-parse", "dev~1").strip()
    assert parent == history["through"]


def _main_gains_history(world: World) -> None:
    root = SCRIPT.parents[1]
    seed = world.root / "seed"
    world.git("checkout", "-q", "-B", "main", "origin/main")
    for rel in ("ops/score_history.py", "src/mcpwatchman/history.py", *STORE_MODULES,
                "src/mcpwatchman/goldset.py", "src/mcpwatchman/workers/commits.py"):
        (seed / rel).write_text((root / rel).read_text())
        world.git("add", rel)
    world.git("commit", "-qm", "main gains the history derivation")
    world.git("push", "-q", "origin", "main")


def test_a_contract_mismatch_never_deploys_devs_contract_through_the_history(world: World) -> None:
    """Codex leg, 2026-11-03: under a mismatch the history was seeded from
    dev's, which carries dev's regeneration — so the chart and the history
    endpoint published the scores scans.json had been composed to leave out.
    main's artifact tests run against what is about to deploy, so this one
    reads the history main's build is handed.

    A server with no Code Safety score carries no ruleset version, so
    withholding dev's contract let 194 such points through (2026-12-23)."""
    _main_gains_history(world)
    world.commit_to("main", "tests/test_site_scans.py", (
        "import json\n"
        "def test_no_dev_point_deploys():\n"
        "    h = json.load(open('site/src/data/history.json'))\n"
        "    points = [p for s in h['servers'].values() for p in s]\n"
        "    assert [p[3] for p in points] == ['0.38.0']\n"
    ))
    seed = world.root / "seed"
    world.git("checkout", "-q", "-B", "dev", "origin/dev")
    (seed / "rules/_meta/changelog.md").write_text("## 0.1.2 — newer\n")
    blank = [[None, "0", None] for _ in AXES]
    mains = ["2026-10-19T02:00:00Z", "0.2.0", "0.1.1", "0.38.0", *blank]
    hist = {"schema": 1, "axes": list(AXES), "through": None, "drops": [], "servers": {
        "a": [mains, ["2026-10-21T01:00:00Z", "0.2.0", "0.1.2", "0.43.0", *blank]],
        "b": [["2026-10-21T01:00:00Z", "0.2.0", "", "0.43.0", *blank]],
    }}
    (seed / "site/src/data/history.json").write_text(json.dumps(hist))
    world.git("add", "-A")
    world.git("commit", "-qm", "dev: ruleset 0.1.2 and its regenerated history")
    world.git("push", "-q", "origin", "dev")
    world.git("checkout", "-q", "main")
    (seed / "site/src/data/history.json").write_text(
        json.dumps({**hist, "servers": {"a": [mains]}})
    )
    world.git("add", "-A")
    world.git("commit", "-qm", "main's own history")
    world.git("push", "-q", "origin", "main")
    rc, out = world.run(MCPW_PUBLISH="1", FAKE_SCAN="same")
    assert rc == 0, out
    assert "main's own history deploys tonight" in out and "FAULT" not in out
    assert world.deployed and not world.dev_log()[0].startswith("data")


def test_matching_contracts_keep_devs_pages(world: World) -> None:
    rows = json.loads(FILES["site/src/data/scans.json"])
    for row in rows:
        row["stamp"] = "dev"
    world.commit_to("dev", "site/src/data/scans.json", json.dumps(rows) + "\n")
    world.commit_to("main", "tests/test_site_scans.py", (
        "import json\n"
        "def test_rows_are_devs():\n"
        "    assert all(r['stamp'] == 'dev' for r in json.load(open('site/src/data/scans.json')))\n"
    ))
    rc, out = world.run(FAKE_SCAN="same")
    assert rc in (0, 11), out
    assert "data from dev" in out


def test_a_contract_change_mid_run_ends_like_one_at_start(world: World) -> None:
    """It failed the unit (exit 14) where the same state found at start is the
    quiet between-syncs skip (base.md § Signal design)."""
    rc, out = world.run(FAKE_MOVE="contract")
    assert rc == 11, out
    assert "scoring contract changed during the run" in out
    assert world.dev_log()[0] == "concurrent: contract"


def test_an_unrelated_move_mid_run_is_rebased_over(world: World) -> None:
    rc, out = world.run(FAKE_MOVE="other")
    assert rc == 0, out
    log = world.dev_log()
    assert log[0].startswith("data — nightly rescan") and log[1] == "concurrent: other"


def test_an_unparseable_contract_is_a_fault_not_a_skip(world: World) -> None:
    """An empty parse on one side reads as "the contracts differ" — which was
    a quiet exit 11 every night."""
    world.commit_to(
        "dev", "src/mcpwatchman/workers/scoring/weights.py",
        'CURRENT_METHODOLOGY_VERSION: str = "0.2.0"\n',
    )
    rc, out = world.run()
    assert rc == 20, out
    assert "could not read dev's scoring contract" in out


def test_a_main_without_the_staleness_guard_is_a_fault_not_a_skip(world: World) -> None:
    """`main` has carried the guard since v0.33.0 and only moves forward, so its
    absence is a moved or renamed guard — exit 11 would read as success to the
    unit every night while nothing was scanned."""
    world.commit_to("main", "src/mcpwatchman/cohort.py", "")
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 23, out
    assert "has no cohort.systemic_staleness" in out
    assert world.dev_log() == ["seed"]
    assert not world.deployed


# ── Each stage gets only the credentials it uses ────────────────────────────
#
# The build and the deploy run third-party npm code and the scan reads
# attacker-controlled repositories, so a credential a stage does not need is
# one it can leak for nothing. Pinned by what each stage's process actually
# received, not by reading the script.


def _recording(world: World, name: str) -> Path:
    """Replace a stubbed binary with one that records its environment — every
    call APPENDED, so a credential reaching any one invocation (`npm ci` as well
    as `npm run build`) is caught, not just whichever ran last."""
    record = world.root / f"{name}.env"
    stub = world.root / "bin" / name
    real = stub.rename(stub.with_name(name + ".real"))
    stub.write_text(f'#!/bin/sh\nenv >> "{record}"\nexec "{real}" "$@"\n')
    stub.chmod(0o755)
    return record


def test_only_the_scan_sees_the_github_token_and_no_stage_sees_the_hook(world: World) -> None:
    npm = _recording(world, "npm")
    scan_seen = _record_scan_env(world)
    rc, out = world.run(MCPW_PUBLISH="1", DBUS_SESSION_BUS_ADDRESS="unix:path=/nonexistent",
                        CLOUDFLARE_ACCOUNT_ID="cf-sentinel")
    assert rc == 0, out
    calls = world.curls()
    assert len(calls) == 2, "one POST to the hook, one look at the live site"
    built, scanned, curled = npm.read_text(), scan_seen.read_text(), json.dumps(calls)
    assert "MCPWATCHMAN_GITHUB_TOKEN" in scanned, "Maintenance needs it"
    for seen in (built, curled):
        assert "MCPWATCHMAN_GITHUB_TOKEN" not in seen
        assert "DBUS_SESSION_BUS_ADDRESS" not in seen
    # argv and environment both: either is readable in /proc by this user.
    for seen in (built, scanned, curled, out):
        assert "hook-sentinel" not in seen
        assert "cf-sentinel" not in seen
    assert (world.root / "hook.log").read_text() == f'url = "{HOOK}"\n', "curl reads it on stdin"


def test_every_third_party_stage_gets_only_the_allowlisted_environment(world: World) -> None:
    """The denylist this replaced named the tokens and passed the rest — the SSH
    and GPG agents, the display, and XDG_RUNTIME_DIR, through which libdbus
    finds the session bus with its address unset. A name nobody has thought of
    yet is the case an allowlist exists for."""
    npm = _recording(world, "npm")
    scan_seen = _record_scan_env(world)
    gate_seen = world.root / "gate.env"
    (world.root / "repo" / "ops" / "visibility_gate.py").write_text(
        f"import json, os\nopen({str(gate_seen)!r}, 'w').write(json.dumps(dict(os.environ)))\n")
    leaked = {"SSH_AUTH_SOCK": "/run/agent", "GPG_AGENT_INFO": "/run/gpg", "DISPLAY": ":0",
              "XAUTHORITY": "/run/xauth", "WAYLAND_DISPLAY": "wayland-0",
              "XDG_RUNTIME_DIR": "/run/user/0", "SOME_FUTURE_TOKEN": "future-sentinel",
              "MCPW_DEPLOY_KEY": str(world.root / "unused-key")}
    rc, out = world.run(MCPW_PUBLISH="1", **leaked)
    # The deploy key is for the data push, which this run's file:// origin
    # refuses — so the run stops there, after every stage under test has run
    # except the deploy, which is checked below with the key unset.
    assert rc == 21, out
    seen = {"build": npm.read_text(), "scan": json.dumps(json.loads(scan_seen.read_text())),
            "gate": json.dumps(json.loads(gate_seen.read_text()))}
    rc, out = world.run(MCPW_PUBLISH="1", **{k: v for k, v in leaked.items()
                                              if k != "MCPW_DEPLOY_KEY"})
    assert rc == 0, out
    seen["hook"] = json.dumps(world.curls())
    for stage, env in seen.items():
        for name in leaked:
            assert name not in env, f"{name} reached the {stage}"
        assert "HOME" in env and "PATH" in env, f"the {stage} lost what it needs"
    assert "MCPWATCHMAN_GITHUB_TOKEN" in seen["scan"] and "MCPWATCHMAN_GITHUB_TOKEN" in seen["gate"]


def test_a_deploy_key_with_a_non_github_origin_is_a_fault_not_a_push(world: World) -> None:
    rc, out = world.run(MCPW_DEPLOY_KEY=str(world.root / "no-such-key"))
    assert rc == 21, out
    assert "not a github.com https URL" in out
    assert not world.dev_log()[0].startswith("data"), "pushed through the fallback anyway"


def _record_scan_env(world: World) -> Path:
    """Commit a scan stub to main that records its environment as JSON."""
    seen = world.root / "scan.env"
    record = f"open({str(seen)!r}, 'w').write(json.dumps(dict(os.environ)))\n"
    world.commit_to("main", "ops/scan_cohort.py", "import json, os\n" + record + SCAN_STUB)
    return seen


def test_the_scan_unpacks_on_disk_in_a_directory_only_we_can_read(world: World) -> None:
    """The default temp dir is a tmpfs here, so a hostile tree unpacked there
    is unpacked into RAM on a box with no memory cap; mkdtemp follows TMPDIR."""
    scan_tmp = world.root / "scan-tmp"
    scan_tmp.mkdir(mode=0o755)
    stale = scan_tmp / "mcpw-scan-left-by-a-killed-run"
    stale.mkdir()
    seen = _record_scan_env(world)
    rc, out = world.run()
    assert rc == 0, out
    env = json.loads(seen.read_text())
    assert env["TMPDIR"] == str(scan_tmp)
    assert stat.S_IMODE(scan_tmp.stat().st_mode) == 0o700
    assert not stale.exists(), "a killed run's workspace outlived the next run"


def test_a_scratch_path_we_do_not_own_is_never_used(world: World) -> None:
    """The disk temp dir is world-writable: a link planted at our path must not
    steer where the scan writes. The run survives on the default TMPDIR and
    says so."""
    elsewhere = world.root / "planted"
    elsewhere.mkdir()
    (world.root / "scan-tmp").symlink_to(elsewhere)
    seen = _record_scan_env(world)
    rc, out = world.run()
    assert rc == 0, out
    assert "not a directory we own" in out
    env = json.loads(seen.read_text())
    assert env.get("TMPDIR") != str(world.root / "scan-tmp")


UNIT = SCRIPT.parent / "systemd" / "mcpwatchman-nightly.service"

# Directives a USER unit can only honour by mounting inside a user namespace,
# which AppArmor's unprivileged_userns profile denies on Ubuntu 24.04+; systemd
# then skips them and starts the unit anyway (measured 2026-10-19, systemd 259).
_SILENT_IN_A_USER_UNIT = (
    "PrivateTmp", "PrivateDevices", "PrivateMounts", "ProtectHome", "ProtectSystem",
    "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
    "ProtectControlGroups", "ProtectProc", "ProcSubset", "ReadWritePaths",
    "ReadOnlyPaths", "InaccessiblePaths", "TemporaryFileSystem", "BindPaths",
    "BindReadOnlyPaths",
)


def test_the_unit_claims_no_confinement_it_does_not_get() -> None:
    """A hardening line that is silently skipped reads as confinement in every
    review and confines nothing. If this unit ever becomes a system unit
    (User=kv), these directives start working and this test should go."""
    keys = {
        line.split("=", 1)[0].strip()
        for line in UNIT.read_text().splitlines()
        if "=" in line and not line.lstrip().startswith("#")
    }
    assert keys & set(_SILENT_IN_A_USER_UNIT) == set()
    assert {"NoNewPrivileges", "RestrictNamespaces", "RestrictSUIDSGID"} <= keys


# Published at docs.github.com, "GitHub's SSH key fingerprints" (checked
# 2026-10-19 against that page and https://api.github.com/meta).
_GITHUB_FINGERPRINTS = {
    "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",  # ed25519
    "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",  # ecdsa
    "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",  # rsa
}


def test_the_pinned_host_keys_are_githubs_published_ones() -> None:
    """The deploy-key push trusts exactly this file, so a key in it that is
    not GitHub's would be a host the nightly pushes to without asking."""
    import base64
    import hashlib

    pinned = set()
    for line in (SCRIPT.parent / "github_known_hosts").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            host, _kind, blob = line.split()[:3]
            assert host == "github.com"
            digest = hashlib.sha256(base64.b64decode(blob)).digest()
            pinned.add("SHA256:" + base64.b64encode(digest).decode().rstrip("="))
    assert pinned == _GITHUB_FINGERPRINTS


def test_the_deploy_key_push_verifies_the_host_against_the_pinned_keys() -> None:
    """Static, because the push needs a real github.com: with `BatchMode` an
    unknown host fails, and without the pin the only fix is trust-on-first-use
    (measured 2026-10-19: this file → `Permission denied (publickey)`, i.e.
    host verified; an empty one → `Host key verification failed`)."""
    script = SCRIPT.read_text()
    assert "-o StrictHostKeyChecking=yes" in script
    assert '-o UserKnownHostsFile=$(printf \'%q\' "$REPO/ops/github_known_hosts")' in script


def test_the_scans_git_never_reads_the_operators_git_config(world: World) -> None:
    """The operator's config carries a `gh` credential helper, and the scan
    clones URLs third parties put in public registry entries. The scanner that
    runs is main's, so the wrapper must cut it off too — and only for the scan:
    the data push still needs the operator's credential."""
    seen = _record_scan_env(world)
    rc, out = world.run()
    assert rc == 0, out
    env = json.loads(seen.read_text())
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert world.dev_log()[0].startswith("data"), "the push lost its credential"


def test_a_visibility_refusal_stops_the_run_before_anything_leaves(world: World) -> None:
    """The gate is the only thing standing between main's forge lookup (which
    reads with the operator's token) and a public page, so its refusal must
    stop the build, the commit and the deploy — not log and carry on."""
    (world.root / "repo" / "ops" / "visibility_gate.py").write_text(
        "import sys\nprint('refused for the test')\nsys.exit(1)\n")
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 22, out
    assert "visibility gate refused" in out
    assert not world.deployed
    assert not world.dev_log()[0].startswith("data"), "committed despite the refusal"


def test_the_real_gate_passes_a_run_with_nothing_to_ask(world: World) -> None:
    rc, out = world.run()
    assert rc == 0, out
    assert "visibility gate: 0 repositories asked anonymously" in out
    assert "0 rows withheld" in out


def test_a_withheld_row_keeps_its_page_and_the_night_publishes(world: World) -> None:
    """Operator ruling 2026-10-21: one record the gate cannot confirm used to
    stop the whole night (exit 22, nothing deployed). Now that row keeps its
    previous page, labelled; everything else commits and deploys, and the data
    commit names what was withheld."""
    rc, out = world.run(FAKE_SCAN="unconfirmed", MCPW_PUBLISH="1")
    assert rc == 0, out
    assert world.deployed
    log = world.git("--git-dir", str(world.origin), "log", "-1", "--format=%B", "dev")
    assert log.startswith("data — nightly rescan"), log
    assert "2 servers, 1 kept an older scan" in log
    assert "withheld a:" in log
    rows = {r["name"]: r for r in json.loads(world.git(
        "--git-dir", str(world.origin), "show", "dev:site/src/data/scans.json"))}
    assert (rows["a"]["v"], rows["a"]["registry_state"]) == (1, "stale")
    assert "could not be confirmed as publicly readable" in rows["a"]["registry_note"]
    assert (rows["b"]["v"], rows["b"]["registry_state"]) == (2, "listed"), "the rest published"


# --- the store as one file per server (ruling D2a): the night after the flip --

# main's scanner after the sync: it reads and writes through the real store,
# in whatever layout it is handed (`mcpwatchman.store.write_reports`).
SHARDED_SCAN = '''\
import argparse, json, os
from pathlib import Path
from mcpwatchman import store
ap = argparse.ArgumentParser()
ap.add_argument("--out"); ap.add_argument("--cohort")
a = ap.parse_args()
knobs = json.load(open(os.path.join(os.path.dirname(os.getcwd()), "knobs.json")))
out = Path(a.out)
rows = store.read_reports(out)
if knobs.get("FAKE_SCAN") != "same":
    for row in rows:
        row["v"] += 1
if knobs.get("FAKE_GROW"):
    rows.append(dict(rows[0], name="c", slug="c"))
store.write_reports(out, rows)
'''


def _commit_tree(world: World, branch: str, write: dict[str, str] | None = None,
                 split: bool = False) -> None:
    """Like `commit_to`, but adds and deletes files: a move between layouts."""
    from mcpwatchman import store
    seed = world.root / "seed"
    world.git("checkout", "-q", "-B", branch, f"origin/{branch}")
    for rel, body in (write or {}).items():
        (seed / rel).parent.mkdir(parents=True, exist_ok=True)
        (seed / rel).write_text(body)
    if split:
        data = seed / "site/src/data/scans.json"
        store.write_reports(data, store.read_reports(data), layout_=store.SHARDS)
    world.git("add", "-A")
    world.git("commit", "-qm", f"edit {branch}")
    world.git("push", "-q", "origin", branch)
    world.git("checkout", "-q", "main")


def _dev_data(world: World) -> dict[str, dict]:
    names = world.git("--git-dir", str(world.origin), "ls-tree", "-r", "--name-only",
                      "dev", "--", "site/src/data").split()
    return {n: json.loads(world.git("--git-dir", str(world.origin), "show", f"dev:{n}"))
            for n in names if n.endswith(".json")}


def test_the_seeded_store_modules_are_the_stores_whole_import_closure() -> None:
    """`STORE_MODULES` is what a fake `main` gets; this keeps it complete."""
    import ast

    src = SCRIPT.parents[1] / "src"

    def module_file(name: str) -> Path | None:
        """A module's own file; a package's `__init__` is seeded empty already."""
        path = src / (name.replace(".", "/") + ".py")
        return path if path.is_file() else None

    def imported(mod: str, tree: ast.AST) -> list[str]:
        """Every `mcpwatchman` module `mod` imports, in any of Python's forms."""
        names: list[str] = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                names += [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                if n.level:  # relative: resolve against `mod`'s own package
                    package = mod.rsplit(".", n.level)[0]
                    base = f"{package}.{base}" if base else package
                # `from pkg import sub` names a submodule, `from mod import x`
                # a symbol; keep whichever has a file.
                names += [base, *(f"{base}.{a.name}" for a in n.names)]
        return [m for m in names
                if m.split(".")[0] == "mcpwatchman" and module_file(m)]

    seen: set[str] = set()
    todo = ["mcpwatchman.store"]
    while todo:
        mod = todo.pop()
        if mod in seen:
            continue
        seen.add(mod)
        file = module_file(mod)
        assert file, mod
        todo += imported(mod, ast.parse(file.read_text()))
    seeded = {rel.removeprefix("src/").removesuffix(".py").replace("/", ".")
              for rel in STORE_MODULES}
    assert seen == seeded


@pytest.fixture
def sharded(world: World) -> World:
    _commit_tree(world, "main", {**{rel: (SCRIPT.parents[1] / rel).read_text()
                                    for rel in STORE_MODULES},
                                 "ops/scan_cohort.py": SHARDED_SCAN})
    _commit_tree(world, "dev", split=True)
    return world


def test_a_sharded_store_is_scanned_and_committed_in_its_own_layout(sharded: World) -> None:
    rc, out = sharded.run()
    assert rc == 0, out
    assert "committed to dev" in out
    data = _dev_data(sharded)
    assert "site/src/data/scans.json" not in data
    assert {n: d["v"] for n, d in data.items() if "/reports/" in n} == {
        "site/src/data/reports/a.json": 2, "site/src/data/reports/b.json": 2}


def test_a_server_new_to_a_sharded_store_is_committed_not_read_as_unchanged(
    sharded: World,
) -> None:
    """A new server is an UNTRACKED file, which `git diff --quiet` cannot see:
    a night that grew the cohort and changed nothing else read "unchanged" and
    left the new page uncommitted (the nightly's check is `git status`)."""
    rc, out = sharded.run(FAKE_SCAN="same", FAKE_GROW="1")  # the new file ONLY
    assert rc == 0, out
    assert "committed to dev" in out
    assert "site/src/data/reports/c.json" in _dev_data(sharded)


# --- publishing without a Cloudflare login: the ref, the hook, the live site --


def _main_sha(world: World) -> str:
    return world.git("--git-dir", str(world.origin), "rev-parse", "main").strip()


def _live(world: World) -> dict[str, int]:
    rows = json.loads((world.root / "live.json").read_text())["servers"]
    return {r["name"]: r["v"] for r in rows}


@pytest.mark.parametrize("flipped", [False, True])
def test_publishing_saves_the_gated_data_and_sees_it_live(world: World, flipped: bool) -> None:
    if flipped:
        _commit_tree(world, "main", {**{rel: (SCRIPT.parents[1] / rel).read_text()
                                        for rel in STORE_MODULES},
                                     "ops/scan_cohort.py": SHARDED_SCAN})
        _commit_tree(world, "dev", split=True)
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 0, out
    assert out.rstrip().endswith("published")
    held = world.published()
    assert held is not None
    assert held.pop("manifest.json") == {"main_commit": _main_sha(world)}
    assert sorted(held) == ["site/src/data/history.json", "site/src/data/reports/a.json",
                            "site/src/data/reports/b.json"]
    assert _live(world) == {"a": 2, "b": 2}
    assert world.hook_calls == 1


def test_the_ref_only_grows(world: World) -> None:
    assert world.run(MCPW_PUBLISH="1")[0] == 0
    first = world.git("--git-dir", str(world.origin), "rev-parse", PUBLISHED).strip()
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 0, out
    assert world.git("--git-dir", str(world.origin), "rev-parse", f"{PUBLISHED}~1").strip() == first
    assert _live(world) == {"a": 3, "b": 3}


def test_not_publishing_saves_no_ref_and_asks_for_no_build(world: World) -> None:
    rc, out = world.run(MCPW_PUBLISH="0")
    assert rc == 0, out
    assert world.published() is None and not world.deployed


def test_a_mismatch_night_publishes_what_dev_does_not_get(world: World) -> None:
    world.commit_to("dev", "rules/_meta/changelog.md", "## 0.1.2 — newer\n")
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 0, out
    assert not world.dev_log()[0].startswith("data")
    assert _live(world) == {"a": 2, "b": 2}


@pytest.mark.parametrize("mismatch", [False, True])
def test_a_main_that_cannot_read_the_ref_waits_for_a_sync(world: World, mismatch: bool) -> None:
    """Its build would put main's own older data live. Expected until the sync,
    so not a fault; 11 only when the night's data is kept nowhere."""
    world.commit_to("main", "site/package.json", '{"scripts": {"build": "x"}}\n')
    if mismatch:
        world.commit_to("dev", "rules/_meta/changelog.md", "## 0.1.2 — newer\n")
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == (11 if mismatch else 0), out
    assert "waiting for a sync" in out
    assert world.published() is None and not world.deployed


def test_a_sync_during_the_scan_is_left_to_publish_itself(world: World) -> None:
    rc, out = world.run(MCPW_PUBLISH="1", FAKE_MOVE="main")
    assert rc == 0, out
    assert "a sync landed during the run" in out
    assert world.dev_log()[0].startswith("data"), "dev still gets the night's data"
    assert world.published() is None and not world.deployed


def test_a_sync_during_the_build_gets_the_last_build(world: World) -> None:
    world.cloud(sync_during_build=True)
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 0, out
    assert world.hook_calls == 2, "a slow build of the old commit could otherwise land last"
    assert "the synced commit lands last" in out
    assert _live(world) == {"a": 1, "b": 1}, "the new commit builds its own data"


def test_a_sync_whose_build_never_lands_is_not_a_success(world: World) -> None:
    """Asking for a build is not landing one, whoever's commit it builds."""
    world.cloud(sync_during_build=True, builds_fail_after_sync=True)
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 27, out
    assert world.hook_calls == 2
    assert "NOT CONFIRMED UPDATED" in out and "synced main's" in out


@pytest.mark.parametrize("field", ["repository_url", "package"])
def test_a_synced_correction_is_not_live_because_the_scan_times_match(
    world: World, field: str,
) -> None:
    """The live site shows main's older data, the sync corrects one field without
    a rescan, and its build fails."""
    main = f"{_main_sha(world)}:site/src/data/scans.json"
    rows = json.loads(world.git("--git-dir", str(world.origin), "show", main))
    (world.root / "live.json").write_text(json.dumps({"servers": rows}))
    world.git("push", "-q", "origin", "main:refs/heads/correction")
    world.git("fetch", "-q", "origin")
    world.commit_to("correction", "site/src/data/scans.json",
                    json.dumps([{**r, field: "https://github.com/acme/moved"} for r in rows]))
    tree = world.git("--git-dir", str(world.origin), "rev-parse", "correction^{tree}").strip()
    world.cloud(sync_during_build=True, builds_fail_after_sync=True, synced_tree=tree)
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 27, out
    assert "synced main's" in out


def test_devs_data_changing_mid_run_publishes_nothing(world: World) -> None:
    world.commit_to("main", "ops/scan_cohort.py", SCAN_STUB.replace(
        '"README.md", "moved\\n"', '"site/src/data/scans.json", "[]\\n"'))
    rc, out = world.run(MCPW_PUBLISH="1", FAKE_MOVE="data")
    assert rc == 14, out
    assert world.published() is None and not world.deployed


def test_no_hook_saves_the_data_and_fails_the_run(world: World) -> None:
    rc, out = world.run(MCPW_PUBLISH="1", MCPW_DEPLOY_HOOK="")
    assert rc == 25, out
    assert "THE SITE WAS NOT UPDATED" in out
    assert world.published() is not None and not world.deployed


def test_a_refused_hook_fails_without_printing_it(world: World) -> None:
    world.cloud(refuse=True)
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 16, out
    assert "HTTP 404" in out and "hook-sentinel" not in out


def test_a_redirecting_hook_is_not_an_accepted_request(world: World) -> None:
    """curl's `--fail` exits 0 on a 3xx, and nothing was asked to build."""
    world.cloud(hook_status="302")
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 16, out
    assert "HTTP 302" in out and "asked Cloudflare to build" not in out


def test_a_malformed_hook_is_refused_without_printing_it(world: World) -> None:
    rc, out = world.run(MCPW_PUBLISH="1", MCPW_DEPLOY_HOOK=HOOK + '"\noutput = "x')
    assert rc == 25, out
    assert "hook-sentinel" not in out and not world.deployed


def test_a_build_that_never_lands_is_never_called_published(world: World) -> None:
    """The hook answers 200 for a build that then fails."""
    world.cloud(build_fails=True)
    rc, out = world.run(MCPW_PUBLISH="1")
    assert rc == 27, out
    assert "NOT CONFIRMED UPDATED" in out
    assert not out.rstrip().endswith("published")
