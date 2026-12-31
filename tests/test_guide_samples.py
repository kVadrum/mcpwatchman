"""The code pairs on the `/findings/` guides, held to the real checks.

A guide that shows code as flagged which no rule matches tells an author their
code would have been caught; a fix that still matches, unsaid, costs them the
points they were told they would get back. Reading the rules missed three of
five such samples, so the rules are run.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from mcpwatchman.workers.scanner.ci_workflows import workflow_findings
from mcpwatchman.workers.scanner.install_scripts import install_script_findings
from mcpwatchman.workers.scanner.inventory import enumerate_tree
from mcpwatchman.workers.scanner.semgrep_check import (
    declared_rule_ids,
    rules_root,
    semgrep_env,
)

LIB = Path(__file__).resolve().parents[1] / "site" / "src" / "lib"
SAMPLES = json.loads((LIB / "guide-samples.json").read_text())
GUIDES = (LIB / "guides.ts").read_text()

# How each kind of sample is laid out as something a scan would read.
SEMGREP = {
    "TypeScript": ("ts", "{}\n"),
    "Python": ("py", "{}\n"),
    "Python YAML": ("py", "{}\n"),
    "Python archives": ("py", "{}\n"),
    "Tool description": ("ts", 'server.tool("add", "{}", {{}}, handler);\n'),
}
PYTHON_CHECKS = {
    "GitHub Actions": (
        ".github/workflows/ci.yml",
        "on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n{}\n",
        workflow_findings,
    ),
    "package.json": ("package.json", '{{"scripts": {{{}}}}}\n', install_script_findings),
}

# What a guide's `limits` says a rule cannot see, as code it must not match.
UNSEEN = {
    "a JavaScript fetch whose URL is a template string":
        ("ts", "const r = await fetch(`https://${host}/x`);"),
    "a Python request made through a client object":
        ("py", "client = httpx.Client()\nr = client.get(url)"),
    "yaml.load(text, Loader=yaml.Loader)":
        ("py", "c = yaml.load(text, Loader=yaml.Loader)"),
    "a path joined on an earlier line":
        ("ts", 'const p = path.join(root, name);\nconst t = await fs.readFile(p, "utf8");'),
}

PAIRS = [
    (slug, i, sample) for slug, samples in SAMPLES.items() for i, sample in enumerate(samples)
]


def _patterns(slug: str) -> list[str]:
    block = GUIDES[GUIDES.index(f'slug: "{slug}"'):]
    match = re.search(r"patterns: \[(.*?)\]", block)
    assert match, slug
    return re.findall(r'"([^"]+)"', match[1])


def test_every_guide_has_samples_and_every_sample_a_guide() -> None:
    assert set(SAMPLES) == set(re.findall(r'slug: "([^"]+)"', GUIDES))
    assert all(SAMPLES.values())
    assert {s["language"] for _, _, s in PAIRS} <= set(SEMGREP) | set(PYTHON_CHECKS)


@pytest.mark.skipif(
    shutil.which("semgrep") is None,
    reason="semgrep lives in the `workers` extra; the workers-extra CI job runs these",
)
def test_flagged_code_is_flagged_and_a_fix_clears_it_or_says_it_does_not(tmp_path: Path) -> None:
    for slug, i, sample in PAIRS:
        if sample["language"] in SEMGREP:
            ext, wrap = SEMGREP[sample["language"]]
            for side in ("flagged", "fixed"):
                (tmp_path / f"{slug}.{i}.{side}.{ext}").write_text(wrap.format(sample[side]))
    for n, (ext, code) in enumerate(UNSEEN.values()):
        (tmp_path / f"unseen.{n}.{ext}").write_text(code + "\n")

    configs = [
        a for lang in ("python", "javascript") for a in ("--config", str(rules_root() / lang))
    ]
    run = subprocess.run(  # noqa: S603
        ["semgrep", "scan", "--json", "--metrics=off",  # noqa: S607
         "--no-git-ignore", *configs, str(tmp_path)],
        capture_output=True, text=True, env=semgrep_env(), check=True,
    )
    results = json.loads(run.stdout)["results"]
    hit: dict[str, set[str]] = {}
    for r in results:
        name = Path(r["path"]).name
        hit.setdefault(name, set()).add(r["extra"]["metadata"]["mcp_pattern"])

    for slug, i, sample in PAIRS:
        if sample["language"] not in SEMGREP:
            continue
        ext, _ = SEMGREP[sample["language"]]
        own = set(_patterns(slug))
        where = f"{slug} sample {i} ({sample['language']})"
        assert hit.get(f"{slug}.{i}.flagged.{ext}", set()) & own, f"{where}: not flagged"
        fixed = hit.get(f"{slug}.{i}.fixed.{ext}", set())
        assert bool(fixed) is sample.get("stillMatched", False), f"{where}: fix matches {fixed}"
    for n, (claim, (ext, _)) in enumerate(UNSEEN.items()):
        assert claim in GUIDES, f"the guides no longer say: {claim}"
        assert f"unseen.{n}.{ext}" not in hit, f"matched after all: {claim}"


def test_the_samples_for_the_checks_written_in_python_hold_too(tmp_path: Path) -> None:
    ran = 0
    for slug, i, sample in PAIRS:
        if sample["language"] not in PYTHON_CHECKS:
            continue
        path, wrap, check = PYTHON_CHECKS[sample["language"]]
        for side in ("flagged", "fixed"):
            root = tmp_path / f"{i}-{side}"
            target = root / path
            target.parent.mkdir(parents=True)
            code = sample[side]
            if target.suffix == ".yml":
                code = "\n".join(f"      {line}" for line in code.splitlines())
            target.write_text(wrap.format(code))
            found = check(root, enumerate_tree(root))
            assert bool(found) is (side == "flagged"), (slug, i, side)
        ran += 1
    assert ran == len(PYTHON_CHECKS)


def test_a_rule_the_guides_name_by_shape_still_exists() -> None:
    """`limits` describes these by behaviour; a rename or removal should bring
    a reader back to the prose."""
    assert {"mcp-js-ssrf-nonliteral-url", "mcp-python-ssrf-nonliteral-url",
            "mcp-python-yaml-unsafe-load", "mcp-js-path-join-unvalidated"} <= declared_rule_ids()
