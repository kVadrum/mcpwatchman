"""The repository link a report publishes: the publisher's free text, made safe
to render without hiding a repository from the visibility gate."""

from __future__ import annotations

import pytest
from tests.test_registry import make_raw

from mcpwatchman.workers.crawler.registry import parse_entry
from mcpwatchman.workers.scanner import runner
from mcpwatchman.workers.scanner.runner import _repository_link


@pytest.mark.parametrize("declared,published", [
    ("https://github.com/acme/tool", "https://github.com/acme/tool"),
    ("https://gitlab.com/acme/tool", "https://gitlab.com/acme/tool"),
    ("HTTPS://github.com/acme/tool", "HTTPS://github.com/acme/tool"),
    (" https://github.com/acme/tool\n", "https://github.com/acme/tool"),
    # The scanner reads these as GitHub, so the gate must still be able to ask.
    ("git+https://github.com/acme/tool.git", "https://github.com/acme/tool"),
    ("ssh://git@github.com/acme/tool.git", "https://github.com/acme/tool"),
    ("git+https://gitlab.com/acme/tool", ""),
    ("git@github.com:acme/tool.git", ""),
    ("javascript:alert(1)", ""),
    ("", ""),
])
def test_only_a_followable_link_is_published(declared: str, published: str) -> None:
    assert _repository_link(declared) == published


def test_the_report_carries_the_made_safe_link(monkeypatch, tmp_path) -> None:
    def offline(*args, **kwargs):
        raise OSError("no network in tests")

    for name in ("fetch", "fetch_signals", "resolve_install"):
        monkeypatch.setattr(runner, name, offline)
    raw = make_raw(
        repository={"url": "git+https://github.com/acme/tool"},
        packages=[{"registryType": "npm", "identifier": "pkg", "version": "1.0.0"}],
    )
    report = runner.scan_entry(parse_entry(raw), tmp_path)
    assert report.repository_url == "https://github.com/acme/tool"
