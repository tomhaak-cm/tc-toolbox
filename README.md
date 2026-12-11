# tc toolbox

This repository contains the `tc` agent plugin.
Each skill folder contains its documentation:

| Skill | Purpose |
|---|---|
| [commit](skills/commit/README.md) | Write commit messages with a `Models:` trailer |
| [claude-delegate](skills/claude-delegate/README.md) | Orchestrate tasks to subagents, token-efficiently |
| [copilot-delegate](skills/copilot-delegate/README.md) | Delegate tasks across available Copilot models |
| [fix-cves](skills/fix-cves/SKILL.md) | Triage dependency advisories and review upgrade decisions |
| [improve-codebase-general](skills/improve-codebase-general/README.md) | Find opportunities to improve code structure |
| [rate-audittool](skills/rate-audittool/README.md) | Rate or reassess VENUS CVE findings in the Auditing Tool from the local checkouts |
| [ste-focus](skills/ste-focus/README.md) | Write short, clear, scannable answers in Simple English without AI slop |

The `tools/` folder contains standalone scripts. They are not skills:

| Tool | Purpose |
|---|---|
| [fix-cves](tools/fix-cves/README.md) | Repair npm and pnpm audit findings (default: all severities) and write an HTML report |

The `hooks/` folder contains Copilot CLI hooks:

| Hook | Purpose |
|---|---|
| [require-tc-commit](hooks/require-tc-commit.mjs) | Block a `git commit` that has no `Models:` trailer, so that agents use `/tc:commit` |

To install a hook in all repositories, copy its `.json` and `.mjs` files into `~/.copilot/hooks/`:

```sh
rm -f ~/.copilot/hooks/require-tc-commit.json ~/.copilot/hooks/require-tc-commit.mjs
cp hooks/require-tc-commit.json hooks/require-tc-commit.mjs ~/.copilot/hooks/
```

`plugin.json` and `skills/` preserve the installed plugin layout.
This repository is the source of truth.
The installed plugin remains unchanged until you update it from this repository.
The imported skills can refer to other skills that you must install separately.

## Load the plugin in Copilot CLI

Start Copilot from your working folder. Pass the absolute path to your checkout of this repository:

```sh
copilot --plugin-dir /path/to/tc-toolbox
```

Use the flag each time you start Copilot. Copilot loads the plugin from the checkout, so you do not need to install or update a copy.

## Other tools

We also use these external tools and skills:

| Tool | Purpose |
|---|---|
| [ponytail](https://github.com/DietrichGebert/ponytail) | Guides agents toward simple solutions and less code |
| [Matt Pocock skills](https://www.skills.sh/mattpocock/skills) | Provides agent skills for code review, debugging, and testing |
| [Modern Web Guidance](https://github.com/GoogleChrome/modern-web-guidance) | Gives agents current web platform guidance and browser compatibility data |
| [RTK](https://github.com/rtk-ai/rtk) | Reduces token use by filtering command output for coding agents |
