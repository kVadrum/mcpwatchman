"""Write `site/src/lib/rules.json`: every Code Safety rule, for `/findings/`.

Derived from the ruleset and `rules/_meta/severity-mapping.yaml` (canonical for
severity and confidence), because the site build has no YAML parser and a rule
described by hand on a page drifts from the rule that fires. Run after a rule
changes; `tests/test_site_findings.py` fails until it is.

    python ops/site_rules.py
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from mcpwatchman.workers.scanner import ci_workflows, install_scripts
from mcpwatchman.workers.scanner.semgrep_check import load_severity_mapping

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "site" / "src" / "lib" / "rules.json"
LANGUAGES = {"python": "Python", "javascript": "JavaScript, TypeScript", "go": "Go"}


def collect(root: Path = ROOT) -> list[dict[str, object]]:
    """Every Code Safety rule, by id."""
    rules = root / "rules"
    mapping = load_severity_mapping(rules)
    out: list[dict[str, object]] = []
    for folder, language in LANGUAGES.items():
        for path in sorted((rules / folder).glob("*.yaml")):
            for rule in yaml.safe_load(path.read_text())["rules"]:
                graded = mapping[rule["id"]]
                out.append({
                    "id": rule["id"],
                    "language": language,
                    "severity": graded["severity"],
                    "confidence": graded["confidence"],
                    "deducts": not graded.get("listed", False),
                    "pattern": rule["metadata"]["mcp_pattern"],
                    "cwe": rule["metadata"]["cwe"],
                    "matches": " ".join(rule["message"].split()),
                })
    # The checks that are Python rather than semgrep. Each is medium/low and
    # listed; `tests/test_site_findings.py` holds that against a real finding.
    for rule_id, language, cwe, message in (
        (install_scripts.RULE_ID, "npm manifest", "CWE-829",
         install_scripts.MESSAGE.format(hook="preinstall, install or postinstall")),
        (ci_workflows.INJECTION_RULE, "GitHub Actions", "CWE-94",
         ci_workflows.INJECTION_MESSAGE.format(expr="a title, body, comment or branch name")),
        (ci_workflows.PWN_REQUEST_RULE, "GitHub Actions", "CWE-829",
         ci_workflows.PWN_MESSAGE),
    ):
        out.append({
            "id": rule_id, "language": language, "severity": "medium",
            "confidence": "low", "deducts": False, "pattern": "supply-chain",
            "cwe": cwe, "matches": message,
        })
    return sorted(out, key=lambda r: str(r["id"]))


def render(rows: list[dict[str, object]]) -> str:
    return json.dumps(rows, indent=1, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    rows = collect()
    OUT.write_text(render(rows))
    print(f"{OUT.relative_to(ROOT)}: {len(rows)} rules")
