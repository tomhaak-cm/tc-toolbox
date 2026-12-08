// Returns the in-scope ticked "Not Set" rows of each CVE in the triage list, with the saved ratings of the CVE.
/** @param {{ cve?: string, scope: { prefixes: string[], subfolder: string }[] }} args */
async (args) => {
  if (document.body.innerText.includes("Sign in with Microsoft")) return { error: "login" };
  const guideCommit = /** @type {HTMLAnchorElement | null} */ (document.querySelector('a[href*="triage-guide.md"]'))?.href.match(/blob\/([0-9a-f]{40})\//)?.[1] ?? null;
  await closeCve();
  if (!args.cve) await search("");
  const ids = args.cve ? [args.cve] : listRows().map(cveId);
  const cves = [];
  const skipped = [];
  for (const id of ids) {
    const listRow = await openCve(id);
    if (!listRow) {
      skipped.push({ cve: id, reason: "could not open the CVE" });
      continue;
    }
    const text = dialog().innerText;
    /** @param {string} from @param {string} to */
    const section = (from, to) => text.split(`${from}\n`)[1]?.split(`\n${to}`)[0]?.trim() ?? "";
    const rows = [];
    for (const row of projectRows().map(parseRow)) {
      if (!row.ticked || row.state !== "Not Set") continue;
      const scope = args.scope.find((s) => s.prefixes.some((prefix) => row.project.startsWith(prefix)));
      const entry = { project: row.project, version: row.version, snapshot: row.snapshot };
      if (scope) rows.push({ ...entry, subfolder: scope.subfolder });
      else skipped.push({ cve: id, ...entry, reason: "out of scope" });
    }
    if (rows.length) {
      const references = [.../** @type {NodeListOf<HTMLAnchorElement>} */ (dialog().querySelectorAll("a[href^='http']"))].map((a) => a.href).filter((href) => !href.includes("dependency-track"));
      cves.push({
        id,
        severity: listRow.querySelectorAll("td")[1]?.innerText.trim(),
        components: section("AFFECTED COMPONENTS", "REFERENCES"),
        overview: section("OVERVIEW", "AFFECTED COMPONENTS"),
        references: [...new Set(references)],
        rows,
        saved: await savedRatings(),
      });
    }
    await closeCve();
  }
  await restoreFilters();
  return { guideCommit, cves, skipped };
}
