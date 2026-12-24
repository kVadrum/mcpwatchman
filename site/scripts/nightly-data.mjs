// Workers Builds only: put the nightly's gated data in place before the build.
//
// The nightly (`ops/nightly.sh`) scans and gates `main`'s code over fresh data,
// saves that data to `refs/data/published`, and asks Cloudflare to rebuild
// `main`. This is the other half: it runs first in `npm run build`.
//
// ⚠ ONE RULE: the ref's data is used only if its manifest names the exact
// commit being built; otherwise the tree builds as committed. Never "newest scan
// wins" — a correction synced after a nightly changes no scan time, and the
// older nightly data would undo it.
//
// ⚠ Called from `build` itself, NEVER as `prebuild`: `site/.npmrc` sets
// `ignore-scripts=true`, under which npm skips pre and post scripts without a word.
//
// A missing ref is the ordinary state before the first nightly. A ref we cannot
// READ, or matching data we cannot accept, fails the build, which leaves the
// live site as it was. Nothing from the ref is ever run.
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REF = "refs/data/published";
const REMOTE = process.env.MCPW_DATA_REMOTE || "https://github.com/kVadrum/mcpwatchman.git";
const RETRY_MS = Number(process.env.MCPW_DATA_RETRY_MS ?? 5000);
const ATTEMPTS = 4;
const REPORTS = "site/src/data/reports/";
const HISTORY = "site/src/data/history.json";
const MANIFEST = "manifest.json";
// Largest today: a 72 KB report, a 5.7 MB history, 9 MB in all (2026-12-23).
const MAX_REPORT = 4 << 20;
const MAX_TOTAL = 256 << 20;

const say = (line) => console.log(`[nightly-data] ${line}`);
const site = dirname(dirname(fileURLToPath(import.meta.url)));

function git(args, options = {}) {
  const done = spawnSync("git", args, {
    maxBuffer: MAX_TOTAL * 2,
    timeout: 180_000,
    ...options,
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
  });
  if (done.error) throw done.error;
  return done;
}

function gitOk(args, options) {
  const done = git(args, options);
  if (done.status !== 0) throw new Error(`git ${args.join(" ")}: ${String(done.stderr).trim()}`);
  return done.stdout;
}

/** The checkout itself says what is being built; the variable is the fallback. */
function commitBeingBuilt() {
  const head = git(["rev-parse", "HEAD"], { cwd: site });
  if (head.status === 0) return String(head.stdout).trim();
  return process.env.WORKERS_CI_COMMIT_SHA ?? "";
}

async function retrying(what, attempt) {
  for (let n = 1; ; n++) {
    try {
      return attempt();
    } catch (error) {
      if (n === ATTEMPTS) throw new Error(`${what} failed ${ATTEMPTS} times: ${error.message}`);
      say(`${what} failed (${n} of ${ATTEMPTS}), trying again`);
      await new Promise((resolve) => setTimeout(resolve, RETRY_MS * n));
    }
  }
}

function refExists() {
  const done = git(["ls-remote", "--exit-code", REMOTE, REF]);
  if (done.status === 0) return true;
  if (done.status === 2) return false; // `--exit-code`: reached, and no such ref
  throw new Error(String(done.stderr).trim());
}

/** path → {mode, type, oid, size} for everything the ref holds. */
function listing(store) {
  const entries = new Map();
  for (const line of String(gitOk(["-C", store, "ls-tree", "-r", "-l", "-z", "FETCH_HEAD"])).split("\0")) {
    if (!line) continue;
    const tab = line.indexOf("\t");
    const [mode, type, oid, size] = line.slice(0, tab).split(/ +/);
    entries.set(line.slice(tab + 1), { mode, type, oid, size: Number(size) });
  }
  return entries;
}

function readBlobs(store, wanted) {
  const out = gitOk(["-C", store, "cat-file", "--batch"], {
    input: wanted.map(([, e]) => `${e.oid}\n`).join(""),
  });
  const blobs = new Map();
  let at = 0;
  for (const [path, e] of wanted) {
    const start = out.indexOf(10, at) + 1;
    if (String(out.subarray(at, start)) !== `${e.oid} blob ${e.size}\n`) {
      throw new Error(`git returned something else for ${path}`);
    }
    blobs.set(path, out.subarray(start, start + e.size));
    at = start + e.size + 1;
  }
  return blobs;
}

/** Every link a page may render: a field named `url` or `…_url`, at any depth. */
function badLink(value) {
  if (Array.isArray(value)) return value.map(badLink).find(Boolean);
  if (value === null || typeof value !== "object") return undefined;
  for (const [key, v] of Object.entries(value)) {
    if (/(^|_)url$/.test(key)) {
      if (v !== null && v !== "" && !(typeof v === "string" && /^https?:\/\//i.test(v))) return key;
    } else {
      const found = badLink(v);
      if (found) return found;
    }
  }
  return undefined;
}

/** The reports and history to install, or a throw naming what was refused.
 *  The report names it allows are `slug.py`'s output shape; keep them in step. */
function accept(store, entries) {
  let total = 0;
  for (const [path, e] of entries) {
    const name = path.startsWith(REPORTS) ? path.slice(REPORTS.length) : null;
    if (name === null ? path !== HISTORY && path !== MANIFEST
                      : !/^[\p{L}\p{N}]+(-[\p{L}\p{N}]+)*\.json$/u.test(name)) {
      throw new Error(`unexpected path ${JSON.stringify(path)}`);
    }
    if (e.mode !== "100644" || e.type !== "blob") throw new Error(`${path} is not a regular file`);
    if (name !== null && e.size > MAX_REPORT) throw new Error(`${path} is ${e.size} bytes`);
    total += e.size;
  }
  if (total > MAX_TOTAL) throw new Error(`the data is ${total} bytes`);
  if (!entries.has(HISTORY)) throw new Error(`${HISTORY} is missing`);

  const reports = new Map();
  let history;
  for (const [path, blob] of readBlobs(store, [...entries])) {
    let value;
    try {
      value = JSON.parse(String(blob));
    } catch {
      throw new Error(`${path} is not JSON`);
    }
    if (path === MANIFEST) continue;
    if (path === HISTORY) {
      history = blob;
      continue;
    }
    const name = path.slice(REPORTS.length);
    if (typeof value?.name !== "string" || `${value.slug}.json` !== name) {
      throw new Error(`${path} does not hold the report its name says`);
    }
    const link = badLink(value);
    if (link) throw new Error(`${path} carries a ${link} that is not http or https`);
    reports.set(name, blob);
  }
  if (reports.size === 0) throw new Error("it holds no reports");
  return { reports, history };
}

/** `reports/` is REPLACED, never overlaid: the site globs the directory, so an
 *  overlay would publish the union of two nights. */
function install({ reports, history }) {
  const data = join(site, "src", "data");
  const target = join(data, "reports");
  const staged = join(data, "reports.new");
  rmSync(staged, { recursive: true, force: true });
  mkdirSync(staged, { recursive: true });
  for (const [name, blob] of reports) writeFileSync(join(staged, name), blob);
  rmSync(target, { recursive: true, force: true });
  renameSync(staged, target);
  rmSync(join(data, "scans.json"), { force: true }); // the other layout, if it is there
  writeFileSync(join(data, "history.json"), history);
}

function manifestCommit(store, entries) {
  const entry = entries.get(MANIFEST);
  if (!entry || entry.type !== "blob" || entry.size > 65536) return null;
  // Outside the `try`: a read that fails is a fault, never "names another commit",
  // which would put the tree's older data over what is live.
  const text = String(readBlobs(store, [[MANIFEST, entry]]).get(MANIFEST));
  try {
    const { main_commit } = JSON.parse(text);
    return typeof main_commit === "string" ? main_commit : null;
  } catch {
    return null;
  }
}

async function main() {
  const own = (why) => say(`building the data committed in this tree: ${why}`);
  if (!(await retrying(`asking for ${REF}`, refExists))) return own(`${REF} does not exist`);

  const store = mkdtempSync(join(tmpdir(), "nightly-data-"));
  try {
    gitOk(["init", "-q", "--bare", store]);
    await retrying(`fetching ${REF}`, () =>
      gitOk(["-C", store, "fetch", "-q", "--no-tags", "--depth=1", REMOTE, REF]));
    const entries = listing(store);
    const building = commitBeingBuilt();
    const gated = manifestCommit(store, entries);
    say(`building ${building || "an unknown commit"} (WORKERS_CI_COMMIT_SHA ${process.env.WORKERS_CI_COMMIT_SHA ?? "unset"})`);
    if (!/^[0-9a-f]{40}$/.test(building) || gated !== building) {
      return own(`${REF} was gated against ${JSON.stringify(gated)}`);
    }
    const accepted = accept(store, entries);
    install(accepted);
    say(`building the nightly's data: ${accepted.reports.size} reports gated against this commit`);
  } finally {
    rmSync(store, { recursive: true, force: true });
  }
}

if (process.env.WORKERS_CI === "1") {
  await main().catch((error) => {
    console.error(`[nightly-data] REFUSED, so the live site stays as it is: ${error.message}`);
    process.exitCode = 1;
  });
}
