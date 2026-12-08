#!/usr/bin/env node
// Builds the browser scripts for the Auditing Tool and turns collected rows into a rating plan.
// Usage: node rat.mjs <collect|plan|ratings|save> [options]. Run without a command for help.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { findPaths, format } from "./lock-paths.mjs";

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

export const SCOPE = [
  { prefixes: ["studio-client-"], subfolder: "cms", lockfile: "apps/studio-client/pnpm-lock.yaml" },
  { prefixes: ["component-foundation-"], subfolder: "component-foundation", lockfile: "pnpm-lock.yaml" },
  { prefixes: ["kio-studio-"], subfolder: "kio-studio", lockfile: "plugins/studio-client/pnpm-lock.yaml" },
  { prefixes: ["perso-plugin-", "perso-plguin-"], subfolder: "persoplugin", lockfile: "studio-client/pnpm-lock.yaml" },
];

// Field rules of the tool: which fields each state requires or disables.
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

const sentences = (text) => text.split(/(?<=[.!?])\s+/).filter((s) => s.trim()).length;

export function validateSave(options) {
  const errors = [];
  const { cve, state, justification, response, details = "" } = options;
  if (!cve) errors.push("--cve is required");
  const rows = (options.rows ?? []).map((row) => {
    const at = row.lastIndexOf("@");
    return at > 0 ? [row.slice(0, at), row.slice(at + 1)] : [row, ""];
  });
  if (!rows.length) errors.push("--row is required, for example --row studio-client-workspace@2512.1.3");
  for (const [project, version] of rows) {
    if (!version) errors.push(`row "${project}" needs @<version>`);
    if (!SCOPE.some((s) => s.prefixes.some((prefix) => project.startsWith(prefix)))) errors.push(`row "${project}" is out of scope`);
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

export function buildScript(command, args) {
  const lib = readFileSync(path.join(here, "browser", "lib.js"), "utf8");
  const main = readFileSync(path.join(here, "browser", `${command}.js`), "utf8").replace(/^\/\/.*\n/, "");
  return `async () => {\n${lib}\nreturn (${main.trim()})(${JSON.stringify(args)});\n}\n`;
}

function writeScript(command, args, dir = runDir()) {
  const file = path.join(dir, `${command}.js`);
  writeFileSync(file, buildScript(command, args));
  return file;
}

// Maps a project version from the tool to a Git ref. `git` runs a git command in the subfolder.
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

const defaultGit = (dir, args) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

const defaultAdvisory = (ghsa) => JSON.parse(execFileSync("gh", ["api", `advisories/${ghsa}`, "--jq",
  "{summary, ranges: [.vulnerabilities[].vulnerable_version_range], patched: [.vulnerabilities[].first_patched_version]}"],
{ encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));

// A dependency trace without versions: the scope and package chain of each root, sorted.
export function traceKey(results) {
  const scope = { dependencies: "prod", devDependencies: "dev", optionalDependencies: "optional" };
  const plain = (step) => (step.lastIndexOf("@") > 0 ? step.slice(0, step.lastIndexOf("@")) : step);
  const keys = results.flatMap((result) => result.roots.map((root) => `${scope[root.group] ?? root.group}: ${root.path.split(" > ").map(plain).join(" > ")}`));
  return [...new Set(keys)].sort().join("\n");
}

// The lines of each evidence.md section whose heading names `name` in backticks.
export function evidenceFor(text, name) {
  const lines = [];
  let inside = false;
  for (const line of text.split("\n")) {
    if (line.startsWith("## ")) inside = line.includes(`\`${name}\``);
    else if (inside && line.trim()) lines.push(line);
  }
  return lines;
}

// Adds `line` as a bullet at the end of the evidence.md section for `name`, or in a new section.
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

function recordEvidence(file) {
  const { runId, groups } = JSON.parse(readFileSync(path.join(path.dirname(file), "receipt.json"), "utf8"));
  const result = readResult(readFileSync(file, "utf8"));
  if (result.runId !== runId || result.results?.length !== groups.length) {
    throw new Error("The browser result does not match this save run");
  }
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
  if (!verified.length) return 0;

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
  return verified.length;
}

const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Lists the source lines that import `name` at `ref` below `dir`. Lockfiles are excluded.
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

// Fills `state.components` (CVE to package names) for `save`.
export function plan(collected, root, gitIn = defaultGit, advisoryIn = defaultAdvisory, options = {}) {
  const state = options.state ?? {};
  state.components ??= {};
  const evidence = options.evidence ?? readEvidence();
  const locks = new Map();
  const lockAt = (subfolder, ref, git) => {
    const key = `${subfolder} ${ref}`;
    if (!locks.has(key)) {
      const { lockfile } = SCOPE.find((s) => s.subfolder === subfolder);
      try { locks.set(key, git(["show", `${ref}:${lockfile}`])); } catch { locks.set(key, null); }
    }
    return locks.get(key);
  };
  const signature = (subfolder, ref, git, names, versions) => {
    const lock = lockAt(subfolder, ref, git);
    if (lock === null) return null;
    const traces = names.map((name) => traceKey(findPaths(lock, name).filter((r) => versions.has(r.target))));
    return traces.some(Boolean) ? `${subfolder}\n${traces.join("\n--\n")}` : null;
  };
  if (collected.error === "login") throw new Error("The page shows the login. Ask the user to sign in, then run collect again.");
  const out = [];
  if (collected.guideCommit && collected.guideCommit !== GUIDE_COMMIT) {
    out.push(`Triage guide changed to ${collected.guideCommit}. Read it, update the field rules and GUIDE_COMMIT in rat.mjs.`, "");
  }
  const problems = [];
  const fetched = new Set();
  const refs = new Map();
  const trees = new Map();
  const seenRows = new Map();
  for (const cve of collected.cves) {
    out.push(`${cve.id}  ${cve.severity}  ${cve.components}`);
    out.push(`  overview: ${cve.overview.replace(/\s+/g, " ").slice(0, 500)}`);
    const ghsa = cve.references.join(" ").match(/GHSA(-[0-9a-z]{4}){3}/i)?.[0];
    let advisory = null;
    if (ghsa) {
      try { advisory = advisoryIn(ghsa); } catch { advisory = null; }
    }
    if (advisory) out.push(`  advisory: ${ghsa} vulnerable ${advisory.ranges.join(", ")}, patched ${advisory.patched.join(", ") || "none"}: ${advisory.summary}`);
    else for (const url of cve.references.filter((u) => /advisories|GHSA|nvd\.nist/.test(u)).slice(0, 3)) out.push(`  advisory: ${url}`);
    for (const group of cve.saved ?? []) {
      out.push(`  saved: ${[group.state, group.justification, group.response].filter(Boolean).join(" / ")}: ${group.rows.join(" ")}`);
      out.push(`    details: ${group.details}`);
    }
    const names = [...new Set(cve.components.split(/,\s*/).map((c) => c.slice(0, c.lastIndexOf("@"))).filter(Boolean))];
    const versions = new Set(cve.components.split(/,\s*/));
    state.components[cve.id] = names;
    const groups = new Map();
    for (const row of cve.rows) {
      const dir = path.join(root, row.subfolder);
      const git = (args) => gitIn(dir, args);
      if (!fetched.has(dir)) {
        try { git(["fetch", "--prune", "--quiet", "origin"]); } catch (error) { problems.push(`${row.subfolder}: git fetch failed: ${String(error.stderr ?? error).trim().split("\n")[0]}`); }
        fetched.add(dir);
      }
      const refKey = `${row.subfolder} ${row.version} ${row.snapshot}`;
      if (!refs.has(refKey)) refs.set(refKey, resolveRef(row, git));
      const ref = refs.get(refKey);
      if (!ref) {
        problems.push(`${cve.id} ${row.project}@${row.version}: no Git ref, ask the user`);
        continue;
      }
      const id = `${row.subfolder} ${ref}`;
      if (!groups.has(id)) groups.set(id, []);
      groups.get(id).push(`${row.project}@${row.version}`);
      for (const component of cve.components.split(/,\s*/)) {
        const name = component.slice(0, component.lastIndexOf("@"));
        if (!name) continue;
        const treeKey = `${id}\t${name}`;
        if (!trees.has(treeKey)) trees.set(treeKey, { subfolder: row.subfolder, ref, name, git, versions: new Set() });
        trees.get(treeKey).versions.add(component);
      }
    }
    const savedTraces = [];
    for (const group of cve.saved ?? []) {
      for (const saved of group.rows) {
        const at = saved.lastIndexOf("@");
        const project = saved.slice(0, at);
        const scope = SCOPE.find((s) => s.prefixes.some((prefix) => project.startsWith(prefix)));
        if (!scope) continue;
        const git = (args) => gitIn(path.join(root, scope.subfolder), args);
        const row = { project, version: saved.slice(at + 1), subfolder: scope.subfolder };
        let ref = null;
        try { ref = resolveRef({ ...row, snapshot: false }, git) ?? resolveRef({ ...row, snapshot: true }, git); } catch { ref = null; }
        const key = ref && signature(scope.subfolder, ref, git, names, versions);
        if (key) savedTraces.push({ key, group, row: saved });
      }
    }
    const suggestions = new Map();
    for (const id of groups.keys()) {
      const [subfolder, ref] = id.split(" ");
      const git = (args) => gitIn(path.join(root, subfolder), args);
      const key = signature(subfolder, ref, git, names, versions);
      const match = key && savedTraces.find((trace) => trace.key === key);
      if (!match) continue;
      const { state, justification, response } = match.group;
      suggestions.set(id, `${[state, justification, response].filter(Boolean).join(" / ")} from ${match.row}`);
    }
    const rowsKey = JSON.stringify([...groups]);
    if (seenRows.has(rowsKey)) out.push(`  rows: same as ${seenRows.get(rowsKey)}`);
    else {
      seenRows.set(rowsKey, cve.id);
      for (const [id, rows] of groups) {
        out.push(`  ${id}: ${rows.join(" ")}`);
      }
    }
    for (const [id, rating] of suggestions) {
      out.push(`  ${id} suggested rating: ${rating} (same dependency path, verify reachability at this ref)`);
    }
  }
  const evidenceNames = [...new Set([...trees.values()].map((tree) => tree.name))];
  for (const name of evidenceNames) {
    const lines = evidenceFor(evidence, name);
    if (lines.length) out.push("", `Evidence for ${name} (evidence.md):`, ...lines.map((line) => `  ${line}`));
  }
  if (trees.size) out.push("", "Dependency paths of the listed versions, for each repository and ref:");
  for (const tree of trees.values()) {
    const { lockfile } = SCOPE.find((s) => s.subfolder === tree.subfolder);
    out.push(`  ${tree.subfolder} ${tree.ref} [${lockfile}] ${tree.name}`);
    const lock = lockAt(tree.subfolder, tree.ref, tree.git);
    if (lock === null) { out.push("    no lockfile at this ref"); continue; }
    const results = findPaths(lock, tree.name).filter((result) => tree.versions.has(result.target));
    if (!results.length) out.push("    no listed version in lockfile");
    else out.push(...format(results).trimEnd().split("\n").map((line) => `    ${line}`));
    const dir = path.dirname(lockfile);
    const names = new Set([tree.name]);
    for (const { target, roots } of results) {
      for (const { alias, key } of roots) {
        if (alias && (key === target || key.startsWith(`${target}(`))) names.add(alias);
      }
    }
    for (const name of names) {
      const imports = findImports(tree.git, tree.ref, dir, name);
      if (!imports.length) out.push(`    imports of ${name} below ${dir}: none`);
      else out.push(`    imports of ${name} below ${dir}:`, ...imports.map((line) => `      ${line}`));
    }
  }
  const skippedRows = new Map();
  for (const s of collected.skipped) {
    const key = s.project ? `${s.project}: ${s.reason}` : `${s.cve}: ${s.reason}`;
    if (!skippedRows.has(key)) skippedRows.set(key, { versions: new Set(), count: 0 });
    const entry = skippedRows.get(key);
    entry.count += 1;
    if (s.version) entry.versions.add(s.version);
  }
  if (skippedRows.size || problems.length) {
    out.push("", "Skipped:");
    for (const [key, { versions, count }] of skippedRows) out.push(`  ${key}${versions.size ? ` (${count} row${count === 1 ? "" : "s"}: ${[...versions].join(", ")})` : ""}`);
    out.push(...problems.map((p) => `  ${p}`));
  }
  return `${out.join("\n")}\n`;
}

// evaluate_script can save its result with extra text around the JSON.
export function readResult(text) {
  return JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1));
}

const HELP = `Usage:
  node rat.mjs collect [--cve <id>]        Write the collect script. Omit --cve to read the whole triage list.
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

function main(argv) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      cve: { type: "string" }, row: { type: "string", multiple: true }, state: { type: "string" },
      justification: { type: "string" }, response: { type: "string" }, details: { type: "string" },
      "details-file": { type: "string" }, approved: { type: "boolean" }, root: { type: "string" },
      evidence: { type: "string" }, groups: { type: "string" }, plan: { type: "string" },
    },
  });
  const [command, file] = positionals;
  if (command === "collect") {
    const dir = runDir();
    const script = writeScript("collect", { cve: values.cve, scope: SCOPE.map(({ prefixes, subfolder }) => ({ prefixes, subfolder })) }, dir);
    console.log(`script: ${script}\nresult: ${path.join(dir, "result.json")}`);
  } else if (command === "plan" && file) {
    const state = {};
    const output = plan(readResult(readFileSync(file, "utf8")), path.resolve(values.root ?? "."), defaultGit, defaultAdvisory, { state });
    const planFile = path.join(runDir(), "plan.json");
    writeFileSync(planFile, JSON.stringify(state));
    process.stdout.write(`${output}\nplan: ${planFile}\n`);
  } else if (command === "ratings" && values.cve) {
    console.log(`script: ${writeScript("ratings", { cve: values.cve })}`);
  } else if (command === "save") {
    if (!values.plan) throw new Error("--plan is required. Pass the file printed by plan.");
    const input = values.groups
      ? JSON.parse(readFileSync(values.groups, "utf8"))
      : [{ ...values, rows: values.row, detailsFile: values["details-file"] }];
    const state = JSON.parse(readFileSync(values.plan, "utf8"));
    if (!Array.isArray(input) || !input.length) throw new Error("Provide at least one rating group");
    const errors = [];
    const groups = [];
    const receipt = [];
    for (const group of input) {
      try {
        const details = group.detailsFile ? readFileSync(group.detailsFile, "utf8") : group.details;
        const rating = validateSave({ ...group, details });
        const components = state.components?.[rating.cve];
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
    console.log(`Verified groups recorded: ${recordEvidence(file)}`);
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
