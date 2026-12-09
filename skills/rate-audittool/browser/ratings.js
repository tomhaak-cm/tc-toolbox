// Returns the saved ratings of one CVE, grouped by state, justification, and Details.
/** @param {{ cve: string, scope: { prefixes: string[] }[] }} args */
async (args) => {
  if (!(await openCve(args.cve))) {
    await restoreFilters();
    return { error: `could not open ${args.cve}` };
  }
  const inScope = (row) => args.scope.some((s) => s.prefixes.some((prefix) => row.project.startsWith(prefix)));
  const groups = await savedRatings(inScope);
  const unrated = projectRows().map(parseRow).filter((row) => inScope(row) && row.state === "Not Set").map((row) => `${row.project}@${row.version}`);
  await closeCve();
  await restoreFilters();
  return { cve: args.cve, groups, unrated };
}
