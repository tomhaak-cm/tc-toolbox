#!/usr/bin/env node
// Builds the browser scripts for the Auditing Tool and turns collected rows into a rating plan.
// Usage: node rat.mjs <collect|plan|ratings|save|record> [options]. Run without a command for help.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { findPaths, format, SCOPES, splitAt } from "./lock-paths.mjs";

/**
 * @typedef {import("./lock-paths.mjs").PathResult} PathResult
 * @typedef {(args: string[]) => string} Git Runs a git command in one repository.
 * @typedef {(dir: string, args: string[]) => string} GitIn Runs a git command in `dir`.
 * @typedef {{ summary: string, ranges: string[], patched: string[] }} Advisory
 * @typedef {(ghsa: string) => Advisory | null} AdvisoryIn
 * @typedef {{ prefixes: string[], subfolder: string, lockfile: string }} Scope
 * @typedef {{ project: string, version: string, snapshot?: boolean, subfolder: string }} Row
 * @typedef {{ state: string, justification?: string, response?: string }} Rating
 * @typedef {Rating & { details: string, rows: string[] }} SavedGroup
 * @typedef {{ id: string, severity: string, components: string, overview: string, references: string[], rows: Row[], saved?: SavedGroup[] }} Cve
 * @typedef {{ cve: string, project?: string, version?: string, reason: string }} Skipped
 * @typedef {{ error?: "login", guideCommit?: string | null, cves: Cve[], skipped: Skipped[] }} Collected
 * @typedef {{ id: string, subfolder: string, ref: string, lockfile: string, git: Git }} Checkout
 * @typedef {{ checkout: Checkout, name: string, versions: Set<string> }} Tree
 * @typedef {{ cve: string, rows: string[], components: string[], evidence: string }} Receipt
 * @typedef {{ cve: string, ok: boolean, unverified?: boolean, saved?: string[], mismatches?: unknown[] }} GroupResult
 */

const here = path.dirname(fileURLToPath(import.meta.url));
const EVIDENCE_DIR = path.join(process.env.XDG_STATE_HOME || path.join(homedir(), ".local", "state"), "tc-toolbox", "rate-audittool");
const EVIDENCE = path.join(EVIDENCE_DIR, "evidence.md");
const runDir = () => mkdtempSync(path.join(tmpdir(), "rat-"));

function readEvidence() {
  const file = existsSync(EVIDENCE) ? EVIDENCE : path.join(here, "evidence.md");
  return existsSync(file) ? readFileSync(file, "utf8") : "# Evidence\n";
}

// The triage guide commit whose field rules STATES, JUSTIFICATIONS, and RESPONSES follow.
export const GUIDE_COMMIT = "dba53909d70b9fd4ee0652db90268c4f4646f79e";

/** @type {Scope[]} */
export const SCOPE = [
  { prefixes: ["studio-client-"], subfolder: "cms", lockfile: "apps/studio-client/pnpm-lock.yaml" },
  { prefixes: ["component-foundation-"], subfolder: "component-foundation", lockfile: "pnpm-lock.yaml" },
  { prefixes: ["kio-studio-"], subfolder: "kio-studio", lockfile: "plugins/studio-client/pnpm-lock.yaml" },
  // The tool lists some persoplugin projects with the misspelled prefix "perso-plguin-".
  { prefixes: ["perso-plugin-", "perso-plguin-"], subfolder: "persoplugin", lockfile: "studio-client/pnpm-lock.yaml" },
];

/** @param {string} project @returns {Scope | undefined} */
export const scopeOf = (project) => SCOPE.find((s) => s.prefixes.some((prefix) => project.startsWith(prefix)));

// Field rules of the tool: which fields each state requires or disables.
/** @type {Record<string, { justification: string, response: string }>} */
export const STATES = {
  NOT_AFFECTED: { justification: "required", response: "optional" },
  FALSE_POSITIVE: { justification: "optional", response: "disabled" },
  EXPLOITABLE: { justification: "disabled", response: "required" },
  IN_TRIAGE: { justification: "disabled", response: "optional" },
};
export const JUSTIFICATIONS = [
  "CODE_NOT_PRESENT", "CODE_NOT_REACHABLE", "REQUIRES_CONFIGURATION", "REQUIRES_DEPENDENCY", "REQUIRES_ENVIRONMENT",
  "PROTECTED_BY_COMPILER", "PROTECTED_AT_RUNTIME", "PROTECTED_AT_PERIMETER", "PROTECTED_BY_MITIGATING_CONTROL",
];
export const RESPONSES = ["CAN_NOT_FIX", "WILL_NOT_FIX", "UPDATE", "ROLLBACK", "WORKAROUND_AVAILABLE"];

/** @param {string} text */
const sentences = (text) => text.split(/(?<=[.!?])\s+/).filter((s) => s.trim()).length;

/**
 * Checks one rating group against the field rules of the tool. Throws with all errors.
 * @param {Partial<Rating> & { cve?: string, rows?: string[], details?: string, approved?: boolean }} options
 */
export function validateSave(options) {
  /** @type {string[]} */
  const errors = [];
  const { cve, state, justification, response, details = "" } = options;
  if (!cve) errors.push("--cve is required");
  const rows = (options.rows ?? []).map((row) => {
    const { name, version } = splitAt(row);
    return [name, version];
  });
  if (!rows.length) errors.push("--row is required, for example --row studio-client-workspace@2512.1.3");
  for (const [project, version] of rows) {
    if (!version) errors.push(`row "${project}" needs @<version>`);
    if (!scopeOf(project)) errors.push(`row "${project}" is out of scope`);
  }
  const rules = Object.hasOwn(STATES, state) ? STATES[state] : null;
  if (!rules) errors.push(`--state must be one of ${Object.keys(STATES).join(", ")}`);
  else {
    if (rules.justification === "required" && !justification) errors.push(`${state} needs --justification`);
    if (rules.justification === "disabled" && justification) errors.push(`${state} does not take --justification`);
    if (rules.response === "required" && !response) errors.push(`${state} needs --response`);
    if (rules.response === "disabled" && response) errors.push(`${state} does not take --response`);
  }
  if (justification && !JUSTIFICATIONS.includes(justification)) errors.push(`--justification must be one of ${JUSTIFICATIONS.join(", ")}`);
  if (response && !RESPONSES.includes(response)) errors.push(`--response must be one of ${RESPONSES.join(", ")}`);
  const count = sentences(details.trim());
  if (count < 2 || count > 4) errors.push(`--details needs 2 to 4 sentences, found ${count}`);
  if (state === "EXPLOITABLE" && options.approved !== true) errors.push("EXPLOITABLE needs --approved after the user approved the rating");
  if (errors.length) throw new Error(errors.join("\n"));
  return { cve, rows, state, justification, response, details: details.trim() };
}

/** @param {string} command @param {unknown} args @returns {string} */
export function buildScript(command, args) {
  const lib = readFileSync(path.join(here, "browser", "lib.js"), "utf8");
  const main = readFileSync(path.join(here, "browser", `${command}.js`), "utf8").replace(/^\/\/.*\n/, "");
  return `async () => {\n${lib}\nreturn (${main.trim()})(${JSON.stringify(args)});\n}\n`;
}

/** @param {string} command @param {unknown} args @returns {string} */
function writeScript(command, args, dir = runDir()) {
  const file = path.join(dir, `${command}.js`);
  writeFileSync(file, buildScript(command, args));
  return file;
}

// Maps a project version from the tool to a Git ref. `git` runs a git command in the subfolder.
/** @param {Pick<Row, "version" | "snapshot" | "subfolder">} row @param {Git} git @returns {string | null} */
export function resolveRef(row, git) {
  let ref = `origin/${row.version}`;
  if (row.subfolder === "cms") {
    const [yymm, minor] = row.version.split(".");
    if (yymm === "9999") ref = "origin/master";
    else if (row.snapshot) ref = `origin/maintenance-${yymm}.${minor}`;
    else {
      const tag = git(["ls-remote", "--tags", "origin", `*-${row.version}`])
        .split("\n")
        .map((line) => line.split("refs/tags/")[1])
        .find((name) => name && name.endsWith(`-${row.version}`));
      if (!tag) return null;
      git(["fetch", "--quiet", "origin", "tag", tag]);
      ref = tag;
    }
  }
  try {
    git(["rev-parse", "--verify", "--quiet", `${ref}^{commit}`]);
    return ref;
  } catch {
    return null;
  }
}

/** @type {GitIn} */
const defaultGit = (dir, args) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

/** @type {AdvisoryIn} */
const defaultAdvisory = (ghsa) => JSON.parse(execFileSync("gh", ["api", `advisories/${ghsa}`, "--jq",
  "{summary, ranges: [.vulnerabilities[].vulnerable_version_range], patched: [.vulnerabilities[].first_patched_version]}"],
{ encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));

// A dependency trace without versions: the scope and package chain of each root, sorted.
/** @param {PathResult[]} results @returns {string} */
export function traceKey(results) {
  /** @param {string} step */
  const plain = (step) => splitAt(step).name;
  const keys = results.flatMap((result) => result.roots.map((root) => `${SCOPES[root.group] ?? root.group}: ${root.path.split(" > ").map(plain).join(" > ")}`));
  return [...new Set(keys)].sort().join("\n");
}

// The lines of each evidence.md section whose heading names `name` in backticks.
/** @param {string} text @param {string} name @returns {string[]} */
export function evidenceFor(text, name) {
  /** @type {string[]} */
  const lines = [];
  let inside = false;
  for (const line of text.split("\n")) {
    if (line.startsWith("## ")) inside = line.includes(`\`${name}\``);
    else if (inside && line.trim()) lines.push(line);
  }
  return lines;
}

// Adds `line` as a bullet at the end of the evidence.md section for `name`, or in a new section.
/** @param {string} text @param {string} name @param {string} line @returns {string} */
export function appendEvidence(text, name, line) {
  const bullet = `- ${line.trim().replace(/^- /, "")}`;
  if (evidenceFor(text, name).includes(bullet)) return text;
  const lines = text.replace(/\n+$/, "").split("\n");
  const start = lines.findIndex((l) => l.startsWith("## ") && l.includes(`\`${name}\``));
  if (start < 0) return `${lines.join("\n")}\n\n## \`${name}\`\n\n${bullet}\n`;
  let end = lines.findIndex((l, i) => i > start && l.startsWith("## "));
  if (end < 0) end = lines.length;
  while (end > start + 1 && !lines[end - 1].trim()) end -= 1;
  lines.splice(end, 0, bullet);
  return `${lines.join("\n")}\n`;
}

// Records evidence for verified groups. Returns the count and the CVEs saved without verification.
/** @param {string} file @returns {{ recorded: number, unverified: string[] }} */
function recordEvidence(file) {
  /** @type {{ runId: string, groups: Receipt[] }} */
  const { runId, groups } = JSON.parse(readFileSync(path.join(path.dirname(file), "receipt.json"), "utf8"));
  /** @type {{ runId?: string, results?: GroupResult[] }} */
  const result = readResult(readFileSync(file, "utf8"));
  if (result.runId !== runId || result.results?.length !== groups.length) {
    throw new Error("The browser result does not match this save run");
  }
  const unverified = groups.filter((group, i) => result.results[i]?.unverified === true).map((group) => group.cve);
  const verified = groups.filter((group, i) => {
    const outcome = result.results[i];
    if (outcome?.cve !== group.cve) throw new Error("The browser result does not match this save run");
    if (outcome.ok !== true) return false;
    if (outcome.mismatches?.length !== 0 || !Array.isArray(outcome.saved)
      || outcome.saved.length !== group.rows.length || group.rows.some((row) => !outcome.saved.includes(row))) {
      throw new Error("The browser result does not verify every row in the group");
    }
    return true;
  });
  if (!verified.length) return { recorded: 0, unverified };

  mkdirSync(EVIDENCE_DIR, { recursive: true, mode: 0o700 });
  const lock = `${EVIDENCE}.lock`;
  writeFileSync(lock, "", { flag: "wx", mode: 0o600 });
  try {
    const current = readEvidence();
    const updated = verified.reduce((text, group) => (
      group.components.reduce((facts, name) => appendEvidence(facts, name, group.evidence), text)
    ), current);
    if (updated !== current) {
      const temp = `${EVIDENCE}.tmp`;
      writeFileSync(temp, updated, { mode: 0o600 });
      renameSync(temp, EVIDENCE);
    }
  } finally {
    unlinkSync(lock);
  }
  return { recorded: verified.length, unverified };
}

/** @param {string} text */
const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Lists the source lines that import `name` at `ref` below `dir`. Lockfiles are excluded.
/** @param {Git} git @param {string} ref @param {string} dir @param {string} name @returns {string[]} */
export function findImports(git, ref, dir, name, limit = 10) {
  const pattern = `(from[[:space:]]+|require\\(|import\\()['"]${escapeRegex(name)}(/[^'"]*)?['"]`;
  let output = "";
  try {
    output = git(["grep", "-n", "-E", pattern, ref, "--", dir, ":(exclude)**/pnpm-lock.yaml", ":(exclude)**/package-lock.json"]);
  } catch {
    // git grep exits with 1 when nothing matches.
  }
  const lines = output.split("\n").filter(Boolean).map((line) => line.slice(ref.length + 1));
  return lines.length > limit ? [...lines.slice(0, limit), `... ${lines.length - limit} more`] : lines;
}

/** @param {any} error @returns {string} */
const firstLine = (error) => String(error?.stderr || error?.message || error).trim().split("\n")[0];

// Caches the Git ref and lockfile of each subfolder and version, so each network call runs once.
// A checkout is { id, subfolder, ref, lockfile, git }. `problems` collects Git errors.
/** @param {string} root @param {GitIn} gitIn @param {string[]} problems */
function checkouts(root, gitIn, problems) {
  /** @type {Set<string>} */
  const fetched = new Set();
  /** @type {Map<string, Checkout | null>} */
  const refs = new Map();
  /** @type {Map<string, string | null>} */
  const locks = new Map();
  /** @param {Row} row @returns {Checkout | null | undefined} */
  const find = (row) => {
    const { lockfile } = SCOPE.find((s) => s.subfolder === row.subfolder);
    /** @type {Git} */
    const git = (args) => gitIn(path.join(root, row.subfolder), args);
    if (!fetched.has(row.subfolder)) {
      fetched.add(row.subfolder);
      try { git(["fetch", "--prune", "--quiet", "origin"]); } catch (error) { problems.push(`${row.subfolder}: git fetch failed: ${firstLine(error)}`); }
    }
    const key = `${row.subfolder} ${row.version} ${Boolean(row.snapshot)}`;
    if (!refs.has(key)) {
      let ref = null;
      try { ref = resolveRef(row, git); } catch (error) { problems.push(`${row.subfolder} ${row.version}: ref lookup failed: ${firstLine(error)}`); }
      refs.set(key, ref && { id: `${row.subfolder} ${ref}`, subfolder: row.subfolder, ref, lockfile, git });
    }
    return refs.get(key);
  };
  /** @param {Checkout} checkout @returns {string | null | undefined} */
  const lockOf = (checkout) => {
    if (!locks.has(checkout.id)) {
      try { locks.set(checkout.id, checkout.git(["show", `${checkout.ref}:${checkout.lockfile}`])); } catch { locks.set(checkout.id, null); }
    }
    return locks.get(checkout.id);
  };
  return { find, lockOf };
}

/** @param {Rating} rating */
const ratingLabel = ({ state, justification, response }) => [state, justification, response].filter(Boolean).join(" / ");

/** @param {Cve} cve @param {AdvisoryIn} advisoryIn @returns {string[]} */
function cveHeader(cve, advisoryIn) {
  const out = [`${cve.id}  ${cve.severity}  ${cve.components}`, `  overview: ${cve.overview.replace(/\s+/g, " ").slice(0, 500)}`];
  const ghsa = cve.references.join(" ").match(/GHSA(-[0-9a-z]{4}){3}/i)?.[0];
  let advisory = null;
  if (ghsa) {
    try { advisory = advisoryIn(ghsa); } catch { advisory = null; }
  }
  if (advisory) out.push(`  advisory: ${ghsa} vulnerable ${advisory.ranges.join(", ")}, patched ${advisory.patched.join(", ") || "none"}: ${advisory.summary}`);
  else for (const url of cve.references.filter((u) => /advisories|GHSA|nvd\.nist/.test(u)).slice(0, 3)) out.push(`  advisory: ${url}`);
  for (const group of cve.saved ?? []) {
    out.push(`  saved: ${ratingLabel(group)}: ${group.rows.join(" ")}`, `    details: ${group.details}`);
  }
  return out;
}

/** @param {Tree} tree @param {(checkout: Checkout) => string | null | undefined} lockOf @returns {string[]} */
function treeLines(tree, lockOf) {
  const { checkout } = tree;
  const out = [`  ${checkout.subfolder} ${checkout.ref} [${checkout.lockfile}] ${tree.name}`];
  const lock = lockOf(checkout);
  if (lock === null) return [...out, "    no lockfile at this ref"];
  const results = findPaths(lock, tree.name).filter((result) => tree.versions.has(result.target));
  if (!results.length) out.push("    no listed version in lockfile");
  else out.push(...format(results).trimEnd().split("\n").map((line) => `    ${line}`));
  const dir = path.dirname(checkout.lockfile);
  const names = new Set([tree.name]);
  for (const { target, roots } of results) {
    for (const { alias, key } of roots) {
      if (alias && (key === target || key.startsWith(`${target}(`))) names.add(alias);
    }
  }
  for (const name of names) {
    const imports = findImports(checkout.git, checkout.ref, dir, name);
    if (!imports.length) out.push(`    imports of ${name} below ${dir}: none`);
    else out.push(`    imports of ${name} below ${dir}:`, ...imports.map((line) => `      ${line}`));
  }
  return out;
}

/** @param {Skipped[]} skipped @param {string[]} problems @returns {string[]} */
function skippedLines(skipped, problems) {
  /** @type {Map<string, { versions: Set<string>, count: number }>} */
  const reasons = new Map();
  for (const s of skipped) {
    const key = s.project ? `${s.project}: ${s.reason}` : `${s.cve}: ${s.reason}`;
    if (!reasons.has(key)) reasons.set(key, { versions: new Set(), count: 0 });
    const entry = reasons.get(key);
    entry.count += 1;
    if (s.version) entry.versions.add(s.version);
  }
  if (!reasons.size && !problems.length) return [];
  const out = ["", "Skipped:"];
  for (const [key, { versions, count }] of reasons) out.push(`  ${key}${versions.size ? ` (${count} row${count === 1 ? "" : "s"}: ${[...versions].join(", ")})` : ""}`);
  return [...out, ...problems.map((p) => `  ${p}`)];
}

// Prints the plan. Fills `options.components` (CVE to package names) for `save`.
/**
 * @param {Collected} collected
 * @param {string} root
 * @param {GitIn} [gitIn]
 * @param {AdvisoryIn} [advisoryIn]
 * @param {{ components?: Record<string, string[]>, evidence?: string }} [options]
 * @returns {string}
 */
export function plan(collected, root, gitIn = defaultGit, advisoryIn = defaultAdvisory, options = {}) {
  if (collected.error === "login") throw new Error("The page shows the login. Ask the user to sign in, then run collect again.");
  const components = options.components ?? {};
  const evidence = options.evidence ?? readEvidence();
  /** @type {string[]} */
  const problems = [];
  const { find, lockOf } = checkouts(root, gitIn, problems);
  /** @param {Checkout} checkout @param {string[]} names @param {Set<string>} versions @returns {string | null} */
  const signature = (checkout, names, versions) => {
    const lock = lockOf(checkout);
    if (lock === null) return null;
    const traces = names.map((name) => traceKey(findPaths(lock, name).filter((r) => versions.has(r.target))));
    return traces.some(Boolean) ? `${checkout.subfolder}\n${traces.join("\n--\n")}` : null;
  };
  const out = [];
  if (collected.guideCommit && collected.guideCommit !== GUIDE_COMMIT) {
    out.push(`Triage guide changed to ${collected.guideCommit}. Read it, update the field rules and GUIDE_COMMIT in rat.mjs.`, "");
  }
  /** @type {Map<string, Tree>} */
  const trees = new Map();
  /** @type {Map<string, string>} */
  const cveWithSameRows = new Map();
  for (const cve of collected.cves) {
    out.push(...cveHeader(cve, advisoryIn));
    const versions = new Set(cve.components.split(/,\s*/));
    const names = [...new Set([...versions].map((c) => splitAt(c).name).filter(Boolean))];
    components[cve.id] = names;
    /** @type {Map<string, { checkout: Checkout, rows: string[] }>} */
    const groups = new Map();
    for (const row of cve.rows) {
      const checkout = find(row);
      if (!checkout) {
        problems.push(`${cve.id} ${row.project}@${row.version}: no Git ref, ask the user`);
        continue;
      }
      if (!groups.has(checkout.id)) groups.set(checkout.id, { checkout, rows: [] });
      groups.get(checkout.id).rows.push(`${row.project}@${row.version}`);
      for (const component of versions) {
        const { name } = splitAt(component);
        if (!name) continue;
        const treeKey = `${checkout.id}\t${name}`;
        if (!trees.has(treeKey)) trees.set(treeKey, { checkout, name, versions: new Set() });
        trees.get(treeKey).versions.add(component);
      }
    }
    /** @type {{ key: string, group: SavedGroup, row: string }[]} */
    const savedTraces = [];
    for (const group of cve.saved ?? []) {
      for (const saved of group.rows) {
        const { name: project, version } = splitAt(saved);
        const scope = scopeOf(project);
        if (!scope) continue;
        const row = { project, version, subfolder: scope.subfolder };
        const checkout = find({ ...row, snapshot: false }) ?? find({ ...row, snapshot: true });
        const key = checkout && signature(checkout, names, versions);
        if (key) savedTraces.push({ key, group, row: saved });
      }
    }
    const rowsKey = JSON.stringify([...groups.values()].map(({ checkout, rows }) => [checkout.id, rows]));
    if (cveWithSameRows.has(rowsKey)) out.push(`  rows: same as ${cveWithSameRows.get(rowsKey)}`);
    else {
      cveWithSameRows.set(rowsKey, cve.id);
      for (const [id, { rows }] of groups) out.push(`  ${id}: ${rows.join(" ")}`);
    }
    for (const [id, { checkout }] of groups) {
      const key = signature(checkout, names, versions);
      const match = key && savedTraces.find((trace) => trace.key === key);
      if (match) out.push(`  ${id} suggested rating: ${ratingLabel(match.group)} from ${match.row} (same dependency path, verify reachability at this ref)`);
    }
  }
  for (const name of new Set([...trees.values()].map((tree) => tree.name))) {
    const lines = evidenceFor(evidence, name);
    if (lines.length) out.push("", `Evidence for ${name} (evidence.md):`, ...lines.map((line) => `  ${line}`));
  }
  if (trees.size) out.push("", "Dependency paths of the listed versions, for each repository and ref:");
  for (const tree of trees.values()) out.push(...treeLines(tree, lockOf));
  out.push(...skippedLines(collected.skipped, problems));
  return `${out.join("\n")}\n`;
}

// evaluate_script can save its result with extra text around the JSON.
/** @param {string} text @returns {any} */
export function readResult(text) {
  return JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1));
}

const HELP = `Usage:
  node rat.mjs collect [--cve <id>] [--include-set]
                                           Collect ticked Not Set rows. --include-set also collects saved VENUS rows.
  node rat.mjs plan <collect-result> [--root <dir>]
                                           Resolve Git refs and print the dependency paths of each row.
  node rat.mjs ratings --cve <id>          Write the script that reads the saved ratings of a CVE.
  node rat.mjs save --plan <file> --cve <id> --row <project>@<version> [--row ...] --state <STATE>
                    [--justification <J>] [--response <R>] (--details <text> | --details-file <file>)
                    --evidence <line> [--approved]
                                           Check one rating group and write the save script.
  node rat.mjs save --plan <file> --groups <file>
                                           Same for a JSON array of groups. Keys: cve, rows, state, justification,
                                           response, details or detailsFile, evidence, approved.
  node rat.mjs record <save-result>         Record evidence for verified groups only.
Each script command prints the script path. Run it with evaluate_script and sourcePath.
For collect and save, also pass the printed result path as filePath.`;

/** @param {string[]} argv */
function main(argv) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      cve: { type: "string" }, row: { type: "string", multiple: true }, state: { type: "string" },
      justification: { type: "string" }, response: { type: "string" }, details: { type: "string" },
      "details-file": { type: "string" }, approved: { type: "boolean" }, root: { type: "string" },
      evidence: { type: "string" }, groups: { type: "string" }, plan: { type: "string" },
      "include-set": { type: "boolean" },
    },
  });
  const [command, file] = positionals;
  if (command === "collect") {
    const dir = runDir();
    const script = writeScript("collect", { cve: values.cve, includeSet: values["include-set"], scope: SCOPE.map(({ prefixes, subfolder }) => ({ prefixes, subfolder })) }, dir);
    console.log(`script: ${script}\nresult: ${path.join(dir, "result.json")}`);
  } else if (command === "plan" && file) {
    const components = {};
    const output = plan(readResult(readFileSync(file, "utf8")), path.resolve(values.root ?? "."), defaultGit, defaultAdvisory, { components });
    const planFile = path.join(runDir(), "plan.json");
    writeFileSync(planFile, JSON.stringify({ components }));
    process.stdout.write(`${output}\nplan: ${planFile}\n`);
  } else if (command === "ratings" && values.cve) {
    console.log(`script: ${writeScript("ratings", { cve: values.cve, scope: SCOPE })}`);
  } else if (command === "save") {
    if (!values.plan) throw new Error("--plan is required. Pass the file printed by plan.");
    const input = values.groups
      ? JSON.parse(readFileSync(values.groups, "utf8"))
      : [{ ...values, rows: values.row, detailsFile: values["details-file"] }];
    const savedPlan = JSON.parse(readFileSync(values.plan, "utf8"));
    if (!Array.isArray(input) || !input.length) throw new Error("Provide at least one rating group");
    const errors = [];
    const groups = [];
    const receipt = [];
    for (const group of input) {
      try {
        const details = group.detailsFile ? readFileSync(group.detailsFile, "utf8") : group.details;
        const rating = validateSave({ ...group, details });
        const components = savedPlan.components?.[rating.cve];
        if (!Array.isArray(components) || !components.length) throw new Error(`${rating.cve}: no components in this plan`);
        if (typeof group.evidence !== "string" || !group.evidence.trim() || /[\r\n]/.test(group.evidence)) {
          throw new Error(`${rating.cve}: provide one evidence line`);
        }
        groups.push(rating);
        receipt.push({ cve: rating.cve, rows: [...new Set(rating.rows.map((row) => row.join("@")))], components, evidence: group.evidence });
      } catch (error) {
        errors.push(error.message);
      }
    }
    if (errors.length) throw new Error(errors.join("\n"));
    const dir = runDir();
    const runId = path.basename(dir);
    writeFileSync(path.join(dir, "receipt.json"), JSON.stringify({ runId, groups: receipt }));
    const script = writeScript("save", { runId, groups }, dir);
    console.log(`script: ${script}\nresult: ${path.join(dir, "result.json")}`);
  } else if (command === "record" && file) {
    const { recorded, unverified } = recordEvidence(file);
    console.log(`Verified groups recorded: ${recorded}`);
    for (const cve of unverified) console.log(`Saved but not verified: ${cve}. Run ratings --cve ${cve} and check the rows.`);
  } else {
    console.log(HELP);
    process.exit(command ? 2 : 0);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
