---
name: rate-audittool
description: Rate unrated CVE findings in the CoreMedia Auditing Tool. Opens the triage page in a browser, collects the ticked projects with state "Not Set", analyzes each finding in the local repository checkout, and saves state, justification, and details. Use when asked to rate, triage, or audit CVEs in the auditing tool.
---

# Rate findings in the Auditing Tool

Run this skill in a parent folder that contains one subfolder for each repository. The skill reads the repositories and changes no code.

## Scope

Rate every row that is ticked in the `Affected projects` list of a CVE, has state `Not Set`, and belongs to one of these projects. Rate snapshot rows and release rows the same way.

| Project name | Subfolder |
|---|---|
| `studio-client-*` | `cms` |
| `component-foundation-*` | `component-foundation` |
| `kio-studio-*` | `kio-studio` |
| `perso-plugin-*` | `persoplugin` |

The tool lists some `persoplugin` projects as `perso-plguin-*`. `SCOPE` accepts this spelling too.

`SCOPE` in `rat.mjs` holds this table with the lockfile of each repository. Change the scope there.

Record every other ticked row as skipped with the reason "out of scope". The in-app triage guide asks for a dependency update instead of a snapshot rating. That rule does not apply to this skill.

## Facts

Use the triage URL the user supplies. If the user does not supply a URL and the triage page is not open, ask for the URL.

`rat.mjs plan` maps each project version to a Git ref. CMS snapshot versions map to `origin/master` (`9999.*`) or `origin/maintenance-<YYMM>.<N>`. CMS release versions map to a tag such as `cmcc-13-2512.1.3`. Other versions are branch names. If `plan` finds no ref, ask the user for the ref.

`<skill-dir>` is the folder of this file. [`browser.md`](browser.md) lists the commands and the location of the local evidence file.

## Token economy

- Run the browser scripts from `rat.mjs` with `sourcePath`. Never paste script code. Take an a11y snapshot only when a script returns an error about a missing control, and never pass `includeSnapshot: true`.
- Pass the printed `result:` path as `filePath`. `node <skill-dir>/rat.mjs` with no arguments prints the commands.
- `plan` prints the advisory summary, the saved ratings, and suggested ratings. It also prints local evidence, dependency paths, and imports at each ref. Use this output before you search by hand.
- Rating reads repositories and changes nothing. Read only the files that the evidence needs: the plan output, the Dockerfile, and the files that a dependency path names. Repository instruction files and handbooks govern code changes, so leave them unread.
- Trace a package with `rat.mjs plan` or `lock-paths.mjs`, not with `pnpm install` or hand-written lockfile parsing.

## 1. Open the browser

The tool needs an SSO login. The user must see the browser window and log in by hand.

1. Use the Chrome DevTools MCP tools (`chrome-devtools`). If they are not available, use a Playwright MCP server. If no browser tool is available, stop and tell the user to enable `chrome-devtools-mcp`.
2. Use a visible browser window. If the MCP server runs with `--headless`, stop and tell the user to remove the flag.
3. Open the triage URL. If you use the default scope, set Severity to Critical and High, enable New, and include snapshots.
4. If `collect` returns `{ "error": "login" }`, or the page shows `Sign in with Microsoft`, tell the user to click it in the browser window and finish the SSO login. Never click it yourself and never type credentials. Wait until the user confirms, then run `collect` again.

If `plan` prints `Triage guide changed`, open the guide link on the triage page. Update the field rules and `GUIDE_COMMIT` in `rat.mjs` to match the guide.

If the session expires during the run, stop, ask the user to log in again, and then continue with the same CVE.

## 2. Collect the work

1. Run `node <skill-dir>/rat.mjs collect`. Add `--cve <id>` when the user names one CVE. The command prints the script path and the result path.
2. Run `evaluate_script` with `sourcePath` set to the script path and `filePath` set to the result path.
3. Run `node <skill-dir>/rat.mjs plan <result path> --root <parent folder>`. Keep the printed `plan:` path for `save`.

Show the user the plan summary before you rate: the CVEs, the rows for each repository and ref, and the skipped rows.

## 3. Read each ref

1. Read files at the ref with `git show <ref>:<path>` and search with `git grep <pattern> <ref> -- <path>`. These commands leave the working tree as it is.
2. Switch the working tree only when a tool needs a checkout, for example `mvn dependency:tree`. Before you switch, run `git status --porcelain`. If the working tree has changes, skip the ref and tell the user. Never stash or discard changes.

## 4. Rate each CVE

For each CVE, examine each ref:

1. Read the advisory summary in the plan: the vulnerable versions, the vulnerable function or feature, and the attack condition. Open the advisory only when the summary does not give the attack condition.
2. Read the suggested rating and local evidence, if present. A matching dependency path does not show that the code ships or that the affected feature is reachable. Check these facts at the target ref before you reuse a rating.
3. Read how the component enters the build in the plan. Each line gives the scope (`prod`, `dev`, or `optional`), the workspace packages, and the shortest path. If the plan says that no listed version is in the lockfile, the finding is a false positive candidate. For another package, run `git show <ref>:<lockfile> | node <skill-dir>/lock-paths.mjs - <package>`. For Maven, use `mvn dependency:tree`.
4. Find what ships. A development, test, or build dependency does not ship unless the build bundles its code into the product, for example a startup installer.
5. Read the `imports of` lines in the plan for calls to the vulnerable function or feature. Search by hand only for a different package or a call that the import lines do not show.
6. Pick the rating:

| Finding | State | Justification |
|---|---|---|
| The vulnerable version is not in the resolved tree | `False Positive` | none |
| The vulnerable code does not ship | `Not Affected` | `Code Not Present` |
| The code ships, but no path calls the vulnerable function | `Not Affected` | `Code Not Reachable` |
| The attack needs a setting that the product does not use | `Not Affected` | `Requires Configuration` |
| The code is reachable and the attack condition is possible | `Exploitable` | none |
| You cannot decide with the evidence | `In Triage` | none |

Write the Details in 2 to 4 sentences. Give the evidence: the dependency path, the scope that the plan prints for this ref, and the file or the search that shows the use or the missing use. A Details text that says `dev` for a path that the plan marks `prod` is wrong. Never write internal secrets or customer data.

If the evidence at the target ref supports the saved rating, reuse it. Update the Details to match the evidence and versions at that ref.

7. Continue with the next ref.

## 5. Save

1. Group rows only when the plan shows the same dependency trace for them. Normally that is one group for each repository. Every row in a group gets the same state, justification, and Details. Save each group once.
2. If a group has the state `EXPLOITABLE`, stop before you write the save script for that group. Tell the user the CVE, the rows, the evidence, and the full Details text. Wait for the user's approval, because customers can read the Details. Then set `"approved": true` for that group. If the user changes the rating, save the changed rating instead.
3. Write all groups into one JSON file in the OS temp directory. Run `node <skill-dir>/rat.mjs save --plan <plan path> --groups <file>`:
   ```json
   [{ "cve": "<id>", "rows": ["<project>@<version>"], "state": "<STATE>", "justification": "<JUSTIFICATION>",
      "details": "<2 to 4 sentences>", "evidence": "<one fact verified at the target ref, with the scope from the plan>" }]
   ```
   Include `response` when the rating requires it. If the command prints errors, fix the groups and run the command again.
4. Run `evaluate_script` with the printed `script:` as `sourcePath` and the printed `result:` as `filePath`. The script saves the groups in turn. It reopens each CVE and verifies all requested rows. A saved rating can move the CVE out of the filtered list. Then the script turns off `New` and `Aging`, and switches between `Unaudited` and `Audited`. At the end, it sets the filters back. A group is done only when its entry in `results` has `"ok": true`.
5. Run `node <skill-dir>/rat.mjs record <save result path>` to store the evidence for verified groups. If groups have `mismatches`, retry only those groups once and record the new result. If a group still has `"ok": false`, report the error. If `record` prints `Saved but not verified`, run `ratings --cve <id>` and compare the rows with the group. Report the result to the user.

## 6. Report

Give one table for each repository: CVE, project versions, state, justification, and the first sentence of the Details. List the skipped rows with the reason.
