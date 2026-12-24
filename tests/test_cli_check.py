"""`mcpwatchman check` against the static API (`07` §3).

The network is stubbed at `cli.api.get_json`, which every JSON read goes through, so
these pin what the CLI does with an answer: which URL it asks, what it prints,
and — the part a CI pipeline depends on — which `07` §3.5 exit code it returns.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from mcpwatchman.cli import api as cli_api
from mcpwatchman.cli import check as chk
from mcpwatchman.cli.main import cli

BASE = "https://example.test"


def _server(**overrides):
    axes = {
        "code_safety": {"score": 95, "assessed_weight": "1", "fault": None, "reason": ""},
        "auth_posture": {"score": 80, "assessed_weight": "0.25", "fault": None, "reason": ""},
        "dependency_health": {
            "score": None, "assessed_weight": "0", "fault": "publisher",
            "reason": "no lockfile in the fetched source",
        },
        "maintenance": {"score": 70, "assessed_weight": "0.45", "fault": None, "reason": ""},
        "transparency": {"score": 40, "assessed_weight": "1", "fault": None, "reason": ""},
    }
    record = {
        "name": "io.example/tool", "slug": "io-example-tool", "version": "1.2.0",
        "scanned_at": "2026-09-21T06:00:00+00:00", "methodology_version": "0.2.0",
        "registry_state": "listed", "registry_note": "", "axes": axes,
    }
    record.update(overrides)
    return {"server": record}


INDEX = {
    "servers": [
        {"name": "io.example/tool", "slug": "io-example-tool",
         "package": "npm:@example/tool@1.2.0", "repository_url": "https://github.com/Example/Tool"},
        {"name": "io.example/py", "slug": "io-example-py",
         "package": "pypi:Example_Py@0.3", "repository_url": ""},
    ]
}


@pytest.fixture
def api(monkeypatch):
    """A fake API: URL → document. Records every URL asked."""
    docs = {
        f"{BASE}/api/servers/io-example-tool.json": _server(),
        f"{BASE}/api/servers/io-example-py.json": _server(
            name="io.example/py", slug="io-example-py",
        ),
        f"{BASE}/api/index.json": INDEX,
    }
    asked: list[str] = []

    def get_json(url):
        asked.append(url)
        return docs.get(url)

    monkeypatch.setenv("MCPWATCHMAN_API_URL", BASE)
    monkeypatch.setattr(cli_api, "get_json", get_json)
    return asked


def run(*args):
    return CliRunner().invoke(cli, ["check", *args])


def test_a_registry_name_is_one_request_to_its_own_record(api) -> None:
    result = run("io.example/tool")
    assert result.exit_code == 0, result.output
    assert api == [f"{BASE}/api/servers/io-example-tool.json"]
    assert "Code Safety" in result.output
    assert "measured 25%" in result.output  # the weight travels with the score
    assert "not assessed — no lockfile" in result.output
    assert "No composite score" in result.output


def test_json_carries_no_score_without_its_weight(api) -> None:
    """`07` §3.3's sample had a bare `scores` map; CLAUDE.md's later rule wins."""
    result = run("io.example/tool", "--format", "json")
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["composite_score"] is None and payload["composite_published"] is False
    assert "scores" not in payload
    for axis in payload["axes"].values():
        assert set(axis) >= {"score", "assessed_weight"}
    assert payload["axes"]["auth_posture"] == {
        "score": 80, "assessed_weight": "0.25", "fault": None, "reason": "",
    }


def test_compact_is_one_line_with_weights(api) -> None:
    result = run("io-example-tool", "--format", "compact")
    assert result.exit_code == 0
    assert result.output.strip().count("\n") == 0
    assert "auth=80@0.25" in result.output and "deps=null" in result.output


@pytest.mark.parametrize(
    ("query", "slug"),
    [
        ("@example/tool", "io-example-tool"),              # npm name
        ("example-py", "io-example-py"),                   # PyPI, PEP 503-normalised
        ("https://github.com/example/tool.git", "io-example-tool"),  # repo URL
    ],
)
def test_package_names_and_repo_urls_resolve_through_the_index(api, query, slug) -> None:
    result = run(query, "--format", "compact")
    assert result.exit_code == 0, result.output
    assert api[-1] == f"{BASE}/api/servers/{slug}.json"
    assert f"{BASE}/api/index.json" in api


def test_not_published_is_exit_1_and_says_absence_is_not_a_judgement(api) -> None:
    result = run("io.example/unknown")
    assert result.exit_code == chk.EXIT_NOT_FOUND
    assert "not a judgement" in result.output


def test_a_version_we_do_not_hold_is_not_found(api) -> None:
    result = run("io.example/tool", "--version", "9.9.9")
    assert result.exit_code == chk.EXIT_NOT_FOUND
    assert "is for version 1.2.0" in result.output


def test_a_package_name_is_checked_at_the_packages_version(monkeypatch) -> None:
    """13 published registry entries name a version their package does not
    carry; asked by package, the registry's would vouch for an unread release."""
    docs = {f"{BASE}/api/servers/io-example-tool.json": _server(
        package="npm:@example/tool@1.1.9"), f"{BASE}/api/index.json": INDEX}
    monkeypatch.setenv("MCPWATCHMAN_API_URL", BASE)
    monkeypatch.setattr(cli_api, "get_json", docs.get)
    for asked, version, code in (
        ("@example/tool", "1.1.9", 0), ("@example/tool", "1.2.0", chk.EXIT_NOT_FOUND),
        ("io.example/tool", "1.2.0", 0), ("io.example/tool", "1.1.9", chk.EXIT_NOT_FOUND),
    ):
        assert run(asked, "--version", version).exit_code == code, (asked, version)
    shown = run("@example/tool")
    assert "Scanned package: npm:@example/tool@1.1.9" in shown.output
    assert run("@example/tool", "--format", "compact").output.rstrip().endswith(
        "package=npm:@example/tool@1.1.9")
    assert json.loads(run("@example/tool", "--format", "json").output)["package"] == (
        "npm:@example/tool@1.1.9")


def test_threshold_is_a_noop_with_a_notice_until_the_composite_ships(api) -> None:
    """`07` §14.1 — never a silent pass that reads as a real comparison."""
    result = run("io.example/tool", "--threshold", "99")
    assert result.exit_code == 0
    assert "--threshold is disabled" in result.output


def test_a_usage_error_is_5_never_2(api) -> None:
    """Exit 2 means "below threshold" to a CI pipeline; a typo must not look like it."""
    result = run("io.example/tool", "--format", "bogus")
    assert result.exit_code == 5


def test_a_network_failure_is_4(monkeypatch) -> None:
    def down(url):
        raise chk.CheckError(f"could not reach {url}", chk.EXIT_NETWORK)

    monkeypatch.setattr(cli_api, "get_json", down)
    result = run("io.example/tool")
    assert result.exit_code == chk.EXIT_NETWORK


def test_a_non_listed_server_shows_its_registry_note(api, monkeypatch) -> None:
    """Anything other than `listed` explains itself — on this surface too."""
    record = _server(registry_state="delisted", registry_note="no longer listed since 2026-09-20")
    monkeypatch.setattr(cli_api, "get_json", lambda url: record)
    result = run("io.example/tool")
    assert "Registry: delisted — no longer listed since 2026-09-20" in result.output


def test_the_bar_draws_three_regions() -> None:
    """Scored, lost, never measured — the site's meter in text."""
    assert chk._bar(50, 0.5, unicode_ok=False) == "#####-----" + "/" * 10
    assert chk._bar(None, 0.0, unicode_ok=False) == "/" * 20


def test_the_api_override_refuses_a_non_http_scheme(monkeypatch) -> None:
    """`urlopen` honours `file:`; an override must not turn scans into local reads."""
    monkeypatch.setenv("MCPWATCHMAN_API_URL", "file:///etc")
    result = run("io.example/tool")
    assert result.exit_code == 5
    assert "http(s)" in result.output


def test_a_repository_shared_by_several_servers_is_refused_not_guessed(api, monkeypatch) -> None:
    """A monorepo declares one repository for many servers; answering with the
    first match prints one stranger's scores as the answer for the rest."""
    shared = {"servers": [
        {"name": "io.example/a", "slug": "io-example-a", "package": "",
         "repository_url": "https://github.com/example/mono"},
        {"name": "io.example/b", "slug": "io-example-b", "package": "",
         "repository_url": "https://github.com/example/mono"},
    ]}
    monkeypatch.setattr(
        cli_api, "get_json", lambda url: shared if url.endswith("/index.json") else None
    )
    result = run("https://github.com/example/mono")
    assert result.exit_code == chk.EXIT_USAGE
    assert "matches 2 published servers" in result.output
    assert "io.example/a, io.example/b" in result.output


@pytest.mark.parametrize("fmt", ["pretty", "compact"])
def test_third_party_text_cannot_drive_the_terminal(monkeypatch, fmt) -> None:
    """A registry name or a reason is somebody else's text: an ESC sequence in
    it would rewrite the reader's terminal, a bidi override reorder the line."""
    hostile = _server(name="io.evil/\x1b]0;pwned\x07tool‮", registry_state="deprecated",
                      registry_note="see \x1b[2Jhere")
    hostile["server"]["axes"]["dependency_health"]["reason"] = "gone\x1b[31m red"
    monkeypatch.setenv("MCPWATCHMAN_API_URL", BASE)
    monkeypatch.setattr(cli_api, "get_json", lambda url: hostile)
    result = run("io.evil/tool", "--format", fmt)
    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.output and "‮" not in result.output
    assert "\x07" not in result.output


_BRANCH = (
    "scored on the declared repository, because the published package carries its code "
    "only as build output; no tag matched this version, so the repository's default "
    "branch was read and the findings describe that code"
)


@pytest.mark.parametrize(("record", "token", "words"), [
    ({"ref_matched_version": False}, "source=default-branch", "No tag matched this version"),
    ({"reason": _BRANCH}, "code_source=default-branch", "Code Safety describes the"),
    ({"reason": "scored on the declared repository at version 1.2.0, because x"},
     "code_source=repository", "read from the repository, not the package"),
    ({"ref_matched_version": True}, None, None),
    ({}, None, None),
])
def test_a_score_not_read_from_the_release_says_so(record, token, words) -> None:
    server = _server(ref_matched_version=record.get("ref_matched_version"))["server"]
    server["axes"]["code_safety"]["reason"] = record.get("reason", "")
    compact, pretty = chk.render_compact(server), chk.render_pretty(server, "u")
    if token is None:
        assert "source=" not in compact and "default branch" not in pretty
    else:
        assert token in compact.split("  ") and words in pretty


def test_the_words_the_cli_looks_for_are_the_ones_the_scanner_writes() -> None:
    """The CLI cannot import the scanner, so the shared wording is pinned here."""
    import inspect

    from mcpwatchman.workers.scanner import runner

    source = "".join(inspect.getsource(runner._code_from_supplement).split())
    for words in (cli_api.FROM_REPOSITORY, cli_api.FROM_BRANCH):
        assert "".join(words.split()) in source.replace('""', "")
