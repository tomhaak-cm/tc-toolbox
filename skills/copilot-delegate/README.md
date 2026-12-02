# copilot-delegate

This skill puts GitHub Copilot CLI into delegate mode.
The main conversation coordinates tasks.
Subagents investigate, edit, run tests, and commit changes.

## Usage

Invoke `/tc:copilot-delegate`, then describe the tasks.
To leave the mode, say `stop delegating`, `normal mode`, or `exit delegate`.

The skill selects models per task across available providers.
It uses the current delegation tool schema instead of a fixed list of model versions.
Fast tasks use lightweight candidates.
Implementation uses coding candidates.
Ambiguous tasks use deep-reasoning candidates.
Known prices decide between equally capable candidates.
Unknown prices remain unknown.

User choices and configured model policies take precedence.
The skill preserves the parent model and persistent configuration.
Copilot CLI lists available models through `/model` and per-agent configuration through `/subagents`.

Independent tasks run in parallel, with at most three subagents.
Shared-worktree commits run one at a time.
Each completed edit task requires a commit and passing relevant checks.
Read-only tasks return evidence without a commit.
Reports contain at most five lines.

## Requirements

The environment must expose Copilot subagent tools.
The account must have access to the selected models.
Edit tasks require permission to create commits.
Repository instructions, hooks, and tool restrictions remain binding.

[SKILL.md](SKILL.md) contains the agent instructions.
