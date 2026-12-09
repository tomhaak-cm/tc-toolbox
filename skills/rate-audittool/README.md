# rate-audittool

This skill rates or reassesses VENUS CVE findings in the CoreMedia Auditing Tool.
It opens the triage page in a browser and finds the affected projects.
It analyzes each finding in the local checkout and saves state, justification, and details.

## Requirements

- The Chrome DevTools MCP server (`chrome-devtools-mcp`) or a Playwright MCP server.
- Your triage URL and a Microsoft account with access to the Auditing Tool. You finish the SSO login in the browser. The agent never types credentials.
- A browser MCP server that does not run with `--headless`. Without the `--isolated` flag, `chrome-devtools-mcp` keeps its profile, so the login can stay valid for the next run.
- A parent folder with one subfolder for each repository: `cms`, `component-foundation`, `kio-studio`, and `persoplugin`.
- Node.js, for `rat.mjs` and `lock-paths.mjs`.
- `git`, with read access to the `origin` remote of each repository.
- The GitHub CLI (`gh`), signed in, for the advisory summaries. Without it, the plan shows only the advisory links.

## Usage

1. Open the parent folder.
2. Invoke `/tc:rate-audittool` with the triage URL.
3. When the skill asks, click `Sign in with Microsoft` in the browser window, finish the SSO login, and tell the agent.
4. Read the collected list of findings.
5. Approve each `Exploitable` rating before the skill saves it, because customers can read the details.

VENUS projects are `studio-client-*`, `component-foundation-*`, `kio-studio-*`, and `perso-plugin-*`. The tool also lists some `perso-plugin-*` projects as `perso-plguin-*`. The skill ignores all other projects.
By default, the skill rates ticked `Not Set` rows, snapshots included. When asked to reassess saved ratings, it also collects rated VENUS rows, whether ticked or not.
It reads the CVEs with a script. It reads each project version at its Git ref with `git show` and `git grep`. Thus it does not switch branches. It switches a branch only when a tool needs a checkout. It does this only in a clean working tree.
The skill puts rows into one rating group only when their evidence supports the same rating. It reopens the CVE after each save, verifies each row, and records verified evidence outside Git.

## Files

| File | Content |
|---|---|
| `SKILL.md` | The steps |
| `rat.mjs` | Builds the browser scripts, prints the plan, and records verified evidence. Run `node rat.mjs` for help. |
| `browser/` | The browser scripts. `lib.js` holds the page selectors. |
| `browser.md` | How to run the scripts and where to find local evidence |
| `lock-paths.mjs` | Prints how a package enters a pnpm lockfile |

Tests: `node --test tests/rat.test.mjs tests/lock_paths.test.mjs` in the repository root.

The browser scripts and results use separate folders in the OS temp directory. You do not need to change the MCP configuration.
