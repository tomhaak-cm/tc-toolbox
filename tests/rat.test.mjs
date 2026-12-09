import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { appendEvidence, buildScript, evidenceFor, findImports, plan, readResult, resolveRef, validateSave } from "../skills/rate-audittool/rat.mjs";

const details = "The workspace resolves tar only through build tooling. The product does not ship it.";
const valid = { cve: "CVE-1", rows: ["studio-client-workspace@2512.1.3"], state: "NOT_AFFECTED", justification: "CODE_NOT_PRESENT", details };

test("accepts a complete rating and splits the rows", () => {
  assert.deepEqual(validateSave(valid).rows, [["studio-client-workspace", "2512.1.3"]]);
});

test("rejects ratings that break the field rules", () => {
  assert.throws(() => validateSave({ ...valid, justification: undefined }), /needs --justification/);
  assert.throws(() => validateSave({ ...valid, rows: ["kio-plugin-workspace@main"] }), /out of scope/);
  assert.throws(() => validateSave({ ...valid, details: "One sentence." }), /2 to 4 sentences/);
  assert.throws(() => validateSave({ ...valid, state: "IN_TRIAGE" }), /does not take --justification/);
  const exploitable = { ...valid, state: "EXPLOITABLE", justification: undefined, response: "UPDATE" };
  assert.throws(() => validateSave(exploitable), /--approved/);
  assert.equal(validateSave({ ...exploitable, approved: true }).response, "UPDATE");
});

test("maps project versions to Git refs", () => {
  const calls = [];
  const git = (args) => {
    calls.push(args.join(" "));
    if (args[0] === "ls-remote") return "abc\trefs/tags/cmcc-13-2512.1.3\nabd\trefs/tags/cmcc-13-2512.1.3^{}\n";
    if (args[0] === "rev-parse" && args[3].startsWith("origin/missing")) throw new Error("unknown");
    return "";
  };
  assert.equal(resolveRef({ subfolder: "cms", version: "9999.1", snapshot: true }, git), "origin/master");
  assert.equal(resolveRef({ subfolder: "cms", version: "2512.2.0", snapshot: true }, git), "origin/maintenance-2512.2");
  assert.equal(resolveRef({ subfolder: "cms", version: "2512.1.3", snapshot: false }, git), "cmcc-13-2512.1.3");
  assert.ok(calls.includes("fetch --quiet origin tag cmcc-13-2512.1.3"));
  assert.equal(resolveRef({ subfolder: "persoplugin", version: "main", snapshot: true }, git), "origin/main");
  assert.equal(resolveRef({ subfolder: "persoplugin", version: "missing", snapshot: true }, git), null);
});

test("builds browser scripts that compile", () => {
  for (const command of ["collect", "ratings", "save"]) {
    assert.doesNotThrow(() => new vm.Script(`(${buildScript(command, { cve: "CVE-1" })})`), command);
  }
});

test("collects ticked unrated VENUS rows and optionally all rated VENUS rows", async () => {
  const source = readFileSync(new URL("../skills/rate-audittool/browser/collect.js", import.meta.url), "utf8");
  const rows = [
    { project: "studio-client-a", version: "main", state: "Not Set", ticked: true },
    { project: "studio-client-b", version: "main", state: "Not Set", ticked: false },
    { project: "component-foundation-a", version: "main", state: "Not Affected", ticked: false },
    { project: "perso-plguin-a", version: "main", state: "", ticked: true },
    { project: "kio-plugin-workspace", version: "main", state: "Not Set", ticked: true },
    { project: "kio-plugin-other", version: "main", state: "Not Affected", ticked: false },
  ];
  const scope = [
    { prefixes: ["studio-client-"], subfolder: "cms" },
    { prefixes: ["component-foundation-"], subfolder: "component-foundation" },
    { prefixes: ["perso-plugin-", "perso-plguin-"], subfolder: "persoplugin" },
  ];
  const collect = vm.runInNewContext(`(${source})`, {
    document: { body: { innerText: "" }, querySelector: () => null },
    closeCve: async () => {},
    openCve: async () => ({ querySelectorAll: () => [{}, { innerText: "HIGH" }] }),
    dialog: () => ({ innerText: "OVERVIEW\nText\nAFFECTED COMPONENTS\ntar@1\nREFERENCES", querySelectorAll: () => [] }),
    projectRows: () => rows,
    parseRow: (row) => row,
    savedRatings: async (include) => [{ rows: rows.filter((row) => row.state !== "Not Set" && include(row)).map((row) => row.project) }],
    restoreFilters: async () => {},
  });
  const run = async (includeSet) => JSON.parse(JSON.stringify(await collect({ cve: "CVE-1", scope, includeSet })));
  const normal = await run(false);
  assert.deepEqual(normal.cves[0].rows.map((row) => row.project), ["studio-client-a"]);
  assert.deepEqual(normal.cves[0].saved[0].rows, ["component-foundation-a", "perso-plguin-a"]);
  assert.deepEqual(normal.skipped, []);
  const reassess = await run(true);
  assert.deepEqual(reassess.cves[0].rows.map((row) => row.project), [
    "studio-client-a", "component-foundation-a", "perso-plguin-a",
  ]);
});

test("prints rows, dependency roots, and skipped rows", () => {
  const lock = "importers:\n\n  .:\n    devDependencies:\n      build:\n        specifier: ^1\n        version: 1.0.0\n\nsnapshots:\n\n  build@1.0.0:\n    dependencies:\n      tar: 7.5.24\n\n  tar@7.5.24: {}\n";
  const collected = {
    guideCommit: "0".repeat(40),
    cves: [{
      id: "CVE-1", severity: "HIGH", components: "tar@7.5.24", overview: "Text.",
      references: ["https://github.com/isaacs/node-tar/security/advisories/GHSA-xm6h-2993-3ch9"],
      rows: [{ project: "kio-studio-workspace", version: "main", snapshot: true, subfolder: "kio-studio" }],
      saved: [{ state: "NOT_AFFECTED", justification: "CODE_NOT_PRESENT", response: "", details: "Saved text.", rows: ["kio-studio-workspace@9999.1"] }],
    }],
    skipped: [{ cve: "CVE-1", project: "kio-plugin-workspace", version: "main", reason: "out of scope" }],
  };
  const git = (dir, args) => {
    if (args[0] === "show") return lock;
    if (args[0] === "grep") return "origin/main:plugins/studio-client/tools/pack.js:3:import tar from \"tar\";\n";
    return "";
  };
  const advisory = (ghsa) => ({ summary: `Summary of ${ghsa}`, ranges: ["< 8.0.0"], patched: ["8.0.0"] });
  const output = plan(collected, "/repos", git, advisory);
  assert.match(output, /Triage guide changed to 0{40}/);
  assert.match(output, /advisory: GHSA-xm6h-2993-3ch9 vulnerable < 8\.0\.0, patched 8\.0\.0: Summary of GHSA-xm6h-2993-3ch9/);
  assert.match(output, /saved: NOT_AFFECTED \/ CODE_NOT_PRESENT: kio-studio-workspace@9999\.1\n    details: Saved text\./);
  assert.match(output, /kio-studio origin\/main: kio-studio-workspace@main/);
  assert.match(output, /kio-studio origin\/main \[plugins\/studio-client\/pnpm-lock.yaml\] tar/);
  assert.match(output, /dev \(\.\): build@1\.0\.0 > tar@7\.5\.24/);
  assert.match(output, /imports of tar below plugins\/studio-client:\n {6}plugins\/studio-client\/tools\/pack\.js:3:import tar from "tar";/);
  assert.match(output, /kio-plugin-workspace: out of scope \(1 row: main\)/);
});

test("stops the plan when the collect result shows the login", () => {
  assert.throws(() => plan({ error: "login" }, "/repos"), /sign in/);
});

test("finds imports of a scoped package but not of a name that only starts the same", () => {
  let pattern;
  const git = (args) => { pattern = new RegExp(args[3].replace("[[:space:]]", "\\s")); return ""; };
  assert.deepEqual(findImports(git, "origin/main", ".", "@jangaroo/core"), []);
  assert.ok(pattern.test("import { x } from '@jangaroo/core/lib/archives'"));
  assert.ok(pattern.test('require("@jangaroo/core")'));
  assert.ok(!pattern.test("import x from '@jangaroo/core-extra'"));
  findImports(git, "origin/main", ".", "tar");
  assert.ok(!pattern.test("import x from 'tarball'"));
});

test("reads a result file with text around the JSON", () => {
  assert.deepEqual(readResult('Script ran on page and returned:\n```json\n{"cves":[]}\n```'), { cves: [] });
});

test("suggests the saved rating of the same trace without overriding current evidence", () => {
  const lock = (jangaroo) => `importers:\n\n  .:\n    devDependencies:\n      '@jangaroo/core':\n        specifier: ^4\n        version: ${jangaroo}\n\nsnapshots:\n\n  '@jangaroo/core@${jangaroo}':\n    dependencies:\n      tar: 7.5.24\n\n  tar@7.5.24: {}\n`;
  const collected = {
    cves: [{
      id: "CVE-1", severity: "HIGH", components: "tar@7.5.24", overview: "Text.", references: [],
      rows: [{ project: "studio-client-workspace", version: "2512.1.4", snapshot: true, subfolder: "cms" }],
      saved: [{ state: "NOT_AFFECTED", justification: "CODE_NOT_REACHABLE", details: "Saved.", rows: ["studio-client-workspace@9999.1"] }],
    }],
    skipped: [],
  };
  const git = (dir, args) => {
    if (args[0] === "show") return lock(args[1].startsWith("origin/master") ? "4.1.1" : "4.1.2");
    return "";
  };
  const components = {};
  const output = plan(collected, "/repos", git, () => null, { components, evidence: "" });
  assert.match(output, /suggested rating: NOT_AFFECTED \/ CODE_NOT_REACHABLE from studio-client-workspace@9999\.1 \(same dependency path, verify reachability at this ref\)/);
  assert.deepEqual(components, { "CVE-1": ["tar"] });
  const noTrace = plan(collected, "/repos", () => "", () => null, { evidence: "" });
  assert.doesNotMatch(noTrace, /suggested rating/);
});

test("shows source imports of an aliased affected package", () => {
  const collected = {
    cves: [{ id: "CVE-1", severity: "HIGH", components: "target@1.2.3", overview: "", references: [],
      rows: [{ project: "kio-studio-workspace", subfolder: "kio-studio", version: "main" }] }],
    skipped: [],
  };
  const lock = "importers:\n  .:\n    dependencies:\n      alias:\n        specifier: npm:target@1.2.3\n        version: target@1.2.3\n";
  const git = (_, args) => {
    if (args[0] === "show") return lock;
    if (args[0] === "grep" && args[3].includes("alias")) return 'origin/main:app.js:1:import value from "alias";';
    return "";
  };
  const output = plan(collected, "/repos", git, () => null, { evidence: "" });
  assert.match(output, /target@1\.2\.3 \(via alias alias\)/);
  assert.match(output, /imports of alias[^\n]*:\n      app\.js:1:import/);
});

test("saves only exact selections and verifies every requested row after reopening", async () => {
  const source = readFileSync(new URL("../skills/rate-audittool/browser/save.js", import.meta.url), "utf8");
  const group = { cve: "CVE-1", rows: [["studio-client-target", "main"]], state: "IN_TRIAGE", details };
  const run = async ({ wrongSelection = false, missingOnReopen = false, reopenFails = false } = {}) => {
    const makeRow = (project) => {
      const box = { checked: false, click() { this.checked = !this.checked; } };
      return { project, version: "main", box, get ticked() { return box.checked; }, element: { querySelector: () => box } };
    };
    const target = makeRow("studio-client-target");
    const other = makeRow("studio-client-other");
    const fields = Object.fromEntries(["state", "details"].map((name) => [name, { value: "" }]));
    let opens = 0;
    let writes = 0;
    const save = vm.runInNewContext(`(${source})`, {
      openCve: async () => (++opens === 2 && reopenFails ? null : opens),
      restoreFilters: async () => {},
      projectRows: () => (opens === 2 && missingOnReopen ? [other] : [target, other]),
      parseRow: (row) => row,
      wait: async (ms) => {
        if (ms === 300 && wrongSelection) {
          target.box.checked = false;
          other.box.checked = true;
        }
      },
      setValue: (field, value) => { field.value = value; },
      field: (name) => fields[name],
      button: () => ({ disabled: false, click() { writes += 1; } }),
      dialog: () => null,
      until: async (check) => check(),
      closeCve: async () => {},
      loadRating: async () => ({ state: group.state, details }),
    });
    const result = await save({ runId: "test", groups: [group] });
    return { writes, result: JSON.parse(JSON.stringify(result.results[0])) };
  };
  const wrong = await run({ wrongSelection: true });
  assert.equal(wrong.writes, 0);
  assert.equal(wrong.result.error, "selection mismatch");
  const missing = await run({ missingOnReopen: true });
  assert.equal(missing.writes, 1);
  assert.equal(missing.result.ok, false);
  assert.deepEqual(missing.result.mismatches, [{ row: "studio-client-target@main", error: "missing project row" }]);
  const unverified = await run({ reopenFails: true });
  assert.equal(unverified.writes, 1);
  assert.equal(unverified.result.unverified, true);
  const success = await run();
  assert.equal(success.writes, 1);
  assert.equal(success.result.ok, true);
  assert.deepEqual(success.result.saved, ["studio-client-target@main"]);
});

test("isolates runs and records only verified evidence after saving", (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "rat-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const rat = fileURLToPath(new URL("../skills/rate-audittool/rat.mjs", import.meta.url));
  const env = { ...process.env, TMPDIR: dir, TMP: dir, TEMP: dir, XDG_STATE_HOME: dir };
  const cli = (...args) => execFileSync(process.execPath, [rat, ...args], { encoding: "utf8", env });
  const outputPath = (output, label) => output.match(new RegExp(`^${label}: (.+)$`, "m"))[1];
  const writeJson = (file, value) => writeFileSync(file, JSON.stringify(value));
  const collectA = outputPath(cli("collect"), "result");
  const collectB = outputPath(cli("collect"), "result");
  assert.notEqual(path.dirname(collectA), path.dirname(collectB));
  const reassess = outputPath(cli("collect", "--include-set", "--cve", "CVE-1"), "script");
  assert.match(readFileSync(reassess, "utf8"), /"cve":"CVE-1","includeSet":true/);
  const planFor = (file, component) => {
    const cves = [{ id: valid.cve, severity: "HIGH", components: `${component}@1.0.0`, overview: "", references: [], rows: [] }];
    writeJson(file, { cves, skipped: [] });
    return outputPath(cli("plan", file), "plan");
  };
  const planA = planFor(collectA, "fixture-a");
  const planB = planFor(collectB, "fixture-b");
  assert.notEqual(planA, planB);
  const file = path.join(dir, "groups.json");
  const good = { ...valid, evidence: "Fixture fact." };
  const bad = { ...valid, rows: ["studio-client-workspace@2512.1.4"], evidence: "Unverified fact." };
  writeJson(file, [good, bad]);
  const save = (plan) => outputPath(cli("save", "--plan", plan, "--groups", file), "result");
  const resultA = save(planA);
  const resultB = save(planB);
  assert.notEqual(path.dirname(resultA), path.dirname(resultB));

  const evidenceFile = path.join(dir, "tc-toolbox", "rate-audittool", "evidence.md");
  assert.equal(existsSync(evidenceFile), false);
  const browserResult = {
    runId: path.basename(path.dirname(resultA)), ok: false,
    results: [{ cve: good.cve, ok: true, saved: good.rows, mismatches: [] }, { cve: bad.cve, ok: false, unverified: true }],
  };
  writeJson(resultB, browserResult);
  const wrongRun = spawnSync(process.execPath, [rat, "record", resultB], { encoding: "utf8", env });
  assert.equal(wrongRun.status, 1);
  assert.match(wrongRun.stderr, /does not match this save run/);
  assert.equal(existsSync(evidenceFile), false);
  writeJson(resultA, browserResult);
  assert.match(cli("record", resultA), /Saved but not verified: CVE-1\. Run ratings --cve CVE-1/);
  cli("record", resultA);
  const evidence = readFileSync(evidenceFile, "utf8");
  assert.deepEqual(evidenceFor(evidence, "fixture-a"), ["- Fixture fact."]);
  assert.deepEqual(evidenceFor(evidence, "fixture-b"), []);
  assert.doesNotMatch(evidence, /Unverified fact/);
});

test("reads and extends the evidence section of a component", () => {
  const text = "# Evidence\n\n## `tar` (node-tar)\n\n- Old fact.\n\n## Other\n\n- Other fact.\n";
  assert.deepEqual(evidenceFor(text, "tar"), ["- Old fact."]);
  assert.deepEqual(evidenceFor(appendEvidence(text, "tar", "New fact."), "tar"), ["- Old fact.", "- New fact."]);
  assert.match(appendEvidence(text, "ws", "Ws fact."), /## `ws`\n\n- Ws fact\.\n$/);
});

test("reports a failed ref lookup and asks Git once for each version", () => {
  const row = { project: "studio-client-workspace", version: "2512.1.3", snapshot: false, subfolder: "cms" };
  const cve = (id) => ({ id, severity: "HIGH", components: "tar@7.5.24", overview: "", references: [], rows: [row],
    saved: [{ state: "NOT_AFFECTED", justification: "CODE_NOT_PRESENT", details: "Saved.", rows: ["studio-client-workspace@2512.1.3"] }] });
  let lsRemote = 0;
  const git = (_, args) => {
    if (args[0] !== "ls-remote") return "";
    lsRemote += 1;
    throw Object.assign(new Error("failed"), { stderr: "fatal: unable to access origin\nmore" });
  };
  const output = plan({ cves: [cve("CVE-1"), cve("CVE-2")], skipped: [] }, "/repos", git, () => null, { evidence: "" });
  assert.equal(lsRemote, 1);
  assert.match(output, /cms 2512\.1\.3: ref lookup failed: fatal: unable to access origin\n/);
  assert.match(output, /CVE-2 studio-client-workspace@2512\.1\.3: no Git ref, ask the user/);
});

const loadLib = (buttons = []) => {
  const lib = readFileSync(new URL("../skills/rate-audittool/browser/lib.js", import.meta.url), "utf8");
  const document = { querySelector: () => null, querySelectorAll: (selector) => (selector === "main button" ? buttons : []) };
  return vm.runInNewContext(`${lib}\n({ parseRow, widenSteps, restoreFilters })`, { document, setTimeout: (done) => done() });
};

test("reads the state of a project row only from the row", () => {
  const { parseRow } = loadLib();
  const element = (text, { badge = false, box = { checked: true } } = {}) => ({
    innerText: text, querySelector: (selector) => (selector === "button" ? (badge ? {} : null) : box),
  });
  assert.equal(parseRow(element("studio-client-a\n1.0 (SNAPSHOT)")).state, "Not Set");
  assert.equal(parseRow(element("studio-client-a\n1.0", { badge: true })).state, "");
  assert.equal(parseRow(element("studio-client-a\n1.0\nNot Affected", { badge: true })).state, "Not Affected");
  const unticked = parseRow(element("studio-client-a\n1.0", { box: null }));
  assert.equal(unticked.ticked, false);
});

test("restores the filters that openCve widened", async () => {
  const filter = (label, on) => ({
    textContent: label,
    on,
    getAttribute() { return String(this.on); },
    click() {
      this.on = !this.on;
      if (this.on && label.endsWith("udited")) buttons.find((b) => b !== this && b.textContent.endsWith("udited")).on = false;
    },
  });
  const buttons = [filter("New", true), filter("Aging", false), filter("Unaudited", true), filter("Audited", false)];
  const { widenSteps, restoreFilters } = loadLib(buttons);
  for (const widen of widenSteps) widen();
  assert.deepEqual(buttons.map((b) => b.on), [false, false, false, true]);
  await restoreFilters();
  assert.deepEqual(buttons.map((b) => b.on), [true, false, true, false]);
});
