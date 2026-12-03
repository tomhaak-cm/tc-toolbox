# claude-delegate

This skill puts the main conversation into delegate mode.
The main conversation only orchestrates. Subagents do all the work.
The goal is token efficiency: the main context stays small.

## Usage

Invoke `/tc:claude-delegate`, then describe the tasks.
To leave the mode, say `stop delegating`, `normal mode`, or `exit delegate`.

In delegate mode, the orchestrator:

- Groups small related tasks into one subagent and splits large ones.
- Picks the cheapest model that fits each subagent.
- Runs independent subagents in parallel, at most three at a time.
- Gives each editing subagent its own git worktree, so parallel agents never share a working tree.
- Requires one commit for each finished task, fast-forwarded into the local target branch; the worktree and branch are then deleted.
- Pushes once, with one push subagent, after all tasks finish. The push gate runs one time.
- Fixes flaky tests and regressions first, before other work continues.
- Keeps each subagent report to five lines or fewer.
- At the end of each request, tells you what you can change so that future runs use fewer tokens.

## Requirements

The agent environment must support subagents.
The target repository must permit commits and git worktrees.
Repository hooks and instructions remain binding.

[SKILL.md](SKILL.md) contains the agent instructions.
