# Commit

This skill writes a commit message in the `caveman-commit` style.
It always adds a `Models:` trailer.
The trailer lists only the models that made the commit.
These are the orchestrator models of the task and the models of the subagents whose work is in the commit.

## Usage

Invoke `/tc:commit`.
The skill gives the message as a code block.
It does not stage or commit files.

## Model source

In Copilot CLI, the skill reads the local session store table `assistant_usage_events`.
This table records the real model of each call, also in Auto mode and in subagents.
The skill limits the query to the turns of the task and to the calls after the previous commit.
Then it keeps the orchestrator calls and the subagents whose work is in the staged diff.
In other agents, the agent lists its own model and the models of the subagents whose work is in the commit.
If no data is available, the skill asks you for the models.

## Example

```
feat(api): add GET /users/:id/profile

Models: claude-opus-5.5, gpt-6-luna
```

## Requirements

Install the `caveman-commit` skill. This skill uses its rules.
