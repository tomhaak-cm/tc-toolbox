// Saves each rating group in turn, reopens its CVE, and compares the stored fields with the input.
/**
 * @param {{ runId: string, groups: { cve: string, rows: string[][], state: string, justification?: string, response?: string, details: string }[] }} input
 */
async ({ runId, groups }) => {
  /** @param {{ project: string, version: string }} row */
  const key = ({ project, version }) => `${project}@${version}`;
  const readRows = () => projectRows().map(parseRow);

  /** @param {typeof groups[number]} args */
  const saveGroup = async (args) => {
    const wanted = new Set(args.rows.map((row) => row.join("@")));
    if (!(await openCve(args.cve))) return { ok: false, error: `could not open ${args.cve}` };
    const rows = readRows();
    const unmatched = [...wanted].filter((id) => rows.filter((row) => key(row) === id).length !== 1);
    if (unmatched.length) return { ok: false, error: "missing or duplicate project rows", unmatched };
    for (const row of rows) {
      const box = row.element.querySelector("input");
      if (box && box.checked !== wanted.has(key(row))) box.click();
    }
    await wait(200);

    /** @type {Record<string, string>} */
    const expected = { state: args.state, details: args.details };
    setValue(field("state"), args.state);
    for (const name of /** @type {const} */ (["justification", "response"])) {
      if (!args[name]) continue;
      if (!(await until(() => !field(name).disabled, 3000))) {
        return { ok: false, error: `${name} is disabled` };
      }
      setValue(field(name), args[name]);
      expected[name] = args[name];
    }
    setValue(field("details"), args.details);
    await wait(300);
    const form = Object.fromEntries(Object.keys(expected).map((name) => [name, field(name).value]));
    if (Object.keys(expected).some((name) => form[name] !== expected[name])) {
      await closeCve();
      return { ok: false, error: "the form did not take the values", form };
    }

    const ticked = readRows().filter((row) => row.ticked).map(key);
    const selected = new Set(ticked);
    if (ticked.length !== wanted.size || [...wanted].some((id) => !selected.has(id))) {
      await closeCve();
      return { ok: false, error: "selection mismatch", ticked };
    }
    const save = button(dialog(), "Save");
    if (!save || save.disabled) return { ok: false, error: "Save is missing or disabled" };
    save.click();
    if (!(await until(() => !dialog(), 8000))) {
      const message = dialog()?.innerText.match(/[^\n]*(missing|error|failed)[^\n]*/i)?.[0] ?? "the dialog did not close";
      await closeCve();
      return { ok: false, error: message };
    }

    await wait(1000);
    if (!(await openCve(args.cve))) return { ok: false, unverified: true, error: "saved, but could not reopen the CVE to verify" };
    const reopened = readRows();
    const mismatches = [];
    const verified = [];
    for (const id of wanted) {
      const matching = reopened.filter((row) => key(row) === id);
      if (matching.length !== 1) {
        mismatches.push({ row: id, error: matching.length ? "duplicate project row" : "missing project row" });
        continue;
      }
      const saved = await loadRating(matching[0]);
      const wrong = Object.keys(expected).filter((name) => saved?.[/** @type {keyof SavedRating} */ (name)] !== expected[name]);
      if (wrong.length) mismatches.push({ row: id, wrong, saved });
      else verified.push(id);
    }
    await closeCve();
    return { ok: mismatches.length === 0, saved: verified, mismatches };
  };
  const results = [];
  for (const group of groups) {
    try {
      results.push({ cve: group.cve, ...(await saveGroup(group)) });
    } catch (error) {
      results.push({ cve: group.cve, ok: false, error: String(error.message ?? error) });
    }
  }
  await restoreFilters();
  return { runId, ok: results.every((result) => result.ok), results };
}
