// Returns the saved ratings of one CVE, grouped by state, justification, and Details.
async (args) => {
  if (!(await openCve(args.cve))) return { error: `could not open ${args.cve}` };
  const groups = await savedRatings();
  const unrated = projectRows().map(parseRow).filter((row) => row.state === "Not Set").map((row) => `${row.project}@${row.version}`);
  await closeCve();
  return { cve: args.cve, groups, unrated };
}
