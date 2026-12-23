# Ruleset changelog

Versioned in lockstep with the scoring methodology (`04` §4.3).
The first `## <version>` heading in this file is what `semgrep_check.ruleset_version()` records on every scan, so the newest release goes at the top.

`04` §4.3 on what a version change costs: a patch bump (rule fixes, new rules) re-scans affected servers on the next daily crawl; a minor bump (a new rule category) re-scans everything.

## 0.1.5 — 2026-12-23

**`mcp-js-prototype-pollution-merge-loop` no longer matches a loop over a list.**
semgrep's `for (… in …)` pattern also matches `for (… of …)`, so writing under a fixed list of names (`for (const k of ["setImage", "restart"]) out[k] = …`) was published as keys a caller controls.
In the published data of 2026-12-20, 116 of the 256 matches whose excerpt was examined showed a `for…of` header and 20 a `for…in`.
A `for…of` now counts only over `Object.keys`, `Object.getOwnPropertyNames` or `Reflect.ownKeys`; a `for…in` counts as before.
A key list held in a variable first (`const keys = Object.keys(x)`) is no longer found: a narrower rule costs a missed finding, never a false accusation.
`tests/fixtures/semgrep/receivers/merge_loop.ts` pins both directions.

A patch bump: a rule fix, no weight or formula change.

## 0.1.4 — 2026-11-03

**SQL built by string, in JavaScript, TypeScript and Go.**
`mcp-python-sql-string-built` has existed since the first ruleset; nothing looked for the same defect in the other two languages, which is where most of the registry's database bridges are written.
`mcp-js-sql-string-built` and `mcp-go-sql-string-built` find a statement assembled by a template literal with interpolation, `fmt.Sprintf` or concatenation and passed straight to a query method (pg, mysql2, better-sqlite3, sqlite, postgres.js, knex, Prisma's `$queryRawUnsafe`; database/sql, pgx, sqlx).
Each is pinned twice, because its receiver cannot be: the METHOD must be a query method, and the STRING must read as SQL (`SELECT … FROM`, `INSERT INTO`, `UPDATE … SET`, `DELETE FROM`, a table DDL) — a REST call through `.get` with `/select/from/` in its path is not SQL.
A tagged template (``sql`… ${x}` ``, Prisma's ``$queryRaw`…` ``) is how the parameterised form is written and never matches.
Concatenated literals and constants (`"INSERT … " + "ON CONFLICT …"`, `const TABLE = "users"`) fold to one string and never match either: the first regeneration under a draft without that exclusion found 34 JS findings, mostly statements wrapped across lines.
The message does not claim more than a pattern can see: a built-in VALUE can always be a parameter, an IDENTIFIER (a table or column name) cannot and must be validated or quoted, and the check cannot tell which it found — one more reason it is listed.
`tests/fixtures/semgrep/receivers/sql.{ts,go}` pins both directions.
Listed, not deducted, like every new check.
The regeneration of 2026-11-03 found 24: 11 in JavaScript/TypeScript on 7 servers and 13 in Go on 2, every one a statement built from a value or an identifier (WHERE-clause builders, placeholder lists, table names quoted by hand). No score moved.

A patch bump: rules added, no weight or formula change.

## 0.1.3 — 2026-11-03

**A new check: instructions to the model hidden in a tool's description.**
`mcp-{python,js,go}-tool-description-injection` reads the text a client places in the model's context as tool metadata — a tool's description, a Python tool's docstring, a parameter's `.describe()` / `Field(description=…)` / `mcp.Description(…)` — for wording shaped like an instruction to the model rather than a description for it: a hidden-instruction tag (`<IMPORTANT>`, `<SYSTEM>`), a request to keep something from the user, an override of earlier instructions, a step required before using a tool, or an invisible character (zero-width, bidi, tag characters, raw or escaped).
That is how a tool-poisoning attack is carried, and no other check here looks at it.
The marker regex is one regex in all three languages (`tests/test_ruleset.py` holds them equal); an override phrase in quotes is excluded, since a security tool quotes the phrases it detects.
`tests/fixtures/semgrep/receivers/tool_descriptions.*` pins both directions.
A finding points at the description itself (`focus-metavariable`), so the excerpt shows the words that matched rather than the registration call around them.
The first regeneration under this rule found one match, and it was wrong: "do not tell the user it is done until check_edit confirms it" is about timing, not concealment; a concealment marker followed closely by `until` or `unless` no longer matches, and the receivers fixture keeps that sentence as a look-alike.

**New checks are listed, not deducted.**
The severity mapping gains an optional `listed: true`: the rule's findings are published as evidence, marked "listed, not deducted", and change no score.
A new check's precision has never been measured, and the 2026-10-28 ruling lets unratified evidence narrow what we claim, never raise it; one that deducted on its first night would raise it.
Making a listed rule deduct is a methodology change.

**`mcp-*-ssrf-metadata-endpoint` is narrowed and moved to listed.**
It was a bare text match on `169.254.169.254` / `metadata.google.internal`, so it matched comments too, deducted as critical, and said the endpoint "is contacted directly".
In the published data of 2026-11-03 it carried 29 findings on 7 servers, and every one was an SSRF defence (a denylist, a guard), a comment explaining one, or a test — none contacted the endpoint.
It now matches string literals only, never comments, says only what a literal shows, and is listed.
Found in the published data alone, like 0.1.2.
Code Safety rises on those of the 7 servers it deducted on; no server gains a deduction.

A patch bump: rules added and narrowed, no weight or formula change.

## 0.1.2 — 2026-10-28

**An interpolated template literal is `mcp-js-shell-exec-template-literal`'s alone.**
`mcp-js-shell-exec-nonliteral` excluded only string literals, so a command built from a template with interpolation matched both rules, and one sink deducted twice — critical, -20 and then -15 under `03` §3's stacking.
Measured on the published data of 2026-10-28: 67 of the 80 deducting JavaScript shell lines carried both findings, on 15 of the 17 servers with any; no other pair of rules shares a line anywhere in that data.
`mcp-js-shell-exec-nonliteral` now excludes the sibling's own template pattern, and the sibling gains the `spawn`/`spawnSync` with `shell: true` sinks it lacked, so the two partition by the argument's shape and no sink falls to neither.
A template joined with `+` is a binary expression and stays with `-nonliteral`; a template with no interpolation matches neither, as before.
`tests/fixtures/semgrep/receivers/` pins both directions, and the 0.1.1 rules fail those fixtures.

Found while triaging the gold-set drafts, but it rests on the published data alone, not on any draft label (`evals/gold-set/README.md` → *Unratified labels may narrow a rule, never raise one*).
No server gains a deduction; each of the 15 loses one finding per double-counted line.
The regeneration of 2026-10-29 bears it out: no line carries both findings, and Code Safety rose on 13 servers and fell on none — the other two were already at 0 with deductions to spare.
`ai.palmyr/palmyr`'s evidence list, capped at 50, now shows 19 template findings that were there before behind the duplicates (151 findings became 108), so its page lists more shell findings without having gained one.

Not changed: `mcp-js-tool-arg-to-shell` still fires beside `-nonliteral` on the same sink by construction (`receivers/tool_handler.js`), the same double count; it fires on no published server today.

A patch bump: a rule fix, so affected servers are re-scanned on the next run.

## 0.1.1 — 2026-09-29

**The three JavaScript shell rules now require the receiver to be `child_process`.**
`mcp-js-shell-exec-nonliteral`, `mcp-js-shell-exec-template-literal` and `mcp-js-tool-arg-to-shell` matched `$CP.exec(...)` with `$CP` unconstrained, so `re.exec(line)` — the ordinary `RegExp` method — was published as a critical-severity "a shell is spawned" finding.
Found by the gold-set audits; measured on the 2026-09-29 regeneration: 273 of the 456 shown findings of `mcp-js-shell-exec-nonliteral` had a RegExp-looking receiver, across 52 servers (a lower bound — the heuristic only recognised pattern-like names).
`db.exec(sql)` and a local function named `exec` matched too.

Two halves, because neither alone reaches every binding form: semgrep's import resolution (`child_process.exec(...)`) follows a require-bound name and a named import, alias included; explicit `pattern-inside` branches catch destructured requires, namespace and default imports, and an inline `require`, each constrained to `^(node:)?child_process$`.
`tests/fixtures/semgrep/receivers/` pins both directions with `// FIRE:` markers, and the old rules produce 9 findings on its look-alikes.
The first cut dropped inline `require("child_process").spawn(…, {shell: true})` (and `spawnSync`), which the free `$CP` had matched — caught by the Codex leg before release and restored; `main`'s published data held no such finding, so nothing published under the first cut changes.
It also dropped every dynamic `import()` of `child_process` — awaited and bound (`const cp = await import(…)`), destructured, used inline, or bound in a `.then` callback — in all three rules; caught by the next `/qaa`'s review and restored before release.
`dev`'s data rows stamped 0.1.1 were scanned under the first cut: none of the 490 shell findings shown across `main`'s and `dev`'s data carries a dynamic `child_process` import in its excerpt, but evidence is capped and excerpts are five lines, so that bounds the effect rather than excluding it — the regeneration after this release is what brings those rows to the final 0.1.1.

**The JS and Python SSRF rules now require a request method.**
`axios.$M(...)`, `requests.$M(...)`, `httpx.$M(...)` and the aiohttp session method matched any attribute, so `axios.create(config)`, `axios.isAxiosError(err)` and `httpx.BasicAuth(user, pw)` were published as "an outbound request is made to a URL that is not a literal".
`$M` is now pinned to request verbs; the Go rule already named its methods and is unchanged.
The unfixed rules produce 5 findings on the SSRF look-alikes in `receivers/`.

A patch bump: rule fixes, so affected servers are re-scanned on the next run.

## 0.1.0 — 2026-09-17

First shipped ruleset. 32 rules across python, javascript/typescript and go, replacing four empty `.gitkeep` files.

**Coverage.**
Per language: shell execution, SSRF, unsafe deserialization and dynamic code execution, path traversal, plus SQL injection (python), prototype pollution (javascript), and an `mcp-specific.yaml` in each carrying the rules that key on an MCP tool handler rather than on a generic sink.

**Every rule is positive-controlled.**
`tests/test_ruleset.py` runs the whole ruleset over `tests/fixtures/semgrep/vulnerable` and requires all 32 to fire, then over `tests/fixtures/semgrep/safe` and requires zero findings.
A rule that cannot be made to fire does not ship — which is not hypothetical: `mcp-js-prototype-pollution-assignment` was written with a `pattern-not` whose metavariable matched its own positive pattern, so it was **dead on arrival** and looked fine.
It is gone, replaced by two narrower rules that each fire.

**No rule claims `high` confidence.**
`03` §3 defines that tier as a measured false-positive rate on a gold set that does not exist yet.
See `_meta/severity-mapping.yaml` and `weights.ruleset_calibrated()`.

**Known gaps, recorded rather than implied.**

- No taint analysis, per `03` §3's explicit v0.1 decision.
  Rules match shapes, not flows, so "a tool argument reaches a sink" is approximated by "a sink appears inside a tool handler".
- Rust, Ruby, Java and C# are inventoried by `inventory.py` and have no rules.
  A server written in them returns `UNAVAILABLE` for Code Safety, not 100.
- The false-positive rates `04` §4.2 requires per rule are unmeasured; the safe-fixture control is a floor, not a corpus.
