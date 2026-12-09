# Browser scripts

`rat.mjs` creates a private folder in the OS temp directory for each command that produces files. Use the printed paths:

1. Pass `script:` as `sourcePath` to `evaluate_script`. Do not paste the script.
2. For `collect` and `save`, also pass `result:` as `filePath`.
3. Keep the results at their printed paths. For `save`, the result and its receipt must stay in the same folder.

| Command | Result |
|---|---|
| `node rat.mjs collect [--cve <id>] [--include-set]` | Collects ticked `Not Set` VENUS rows. `--include-set` also collects rated VENUS rows, whether ticked or not. Returns `{ error: "login" }` if the page asks for login. |
| `node rat.mjs plan <collect-result> --root <parent>` | Prints the Git ref and dependency paths for each row and a `plan:` file path. |
| `node rat.mjs ratings --cve <id>` | Reads saved ratings for one CVE. Returns `{ groups, unrated }`. |
| `node rat.mjs save --plan <plan-file> --groups <file>` | Creates a script to submit and verify each rating group. Returns `{ runId, ok, results }`. |
| `node rat.mjs record <save-result>` | Adds evidence for each verified group to the local evidence file. Lists the CVEs that were saved but not verified. Repeating the command does not add duplicate facts. |

A group result has `{ cve, ok, saved, mismatches }` or `{ cve, ok: false, error }`. If the save worked but the CVE did not open again, the result also has `unverified: true`. `record` lists these CVEs. The `saved` array lists only verified rows. The `mismatches` array lists requested rows that are missing, ambiguous, or do not have the requested fields.

For one group, pass `--cve`, `--row`, `--state`, and its fields instead of `--groups`. Pass `--details-file` to avoid shell quoting. Run `node rat.mjs` for all options.

The evidence file is at `${XDG_STATE_HOME:-$HOME/.local/state}/tc-toolbox/rate-audittool/evidence.md`, outside Git. If it does not exist, the script can read a local `evidence.md` next to `rat.mjs` as a starting point.

The shared helpers are in `browser/lib.js`. The scripts set back the page filters that they changed. If the tool changes its page, update the selectors there. Save ratings through the dialog so the tool applies its field rules.
