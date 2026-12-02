---
name: copilot-delegate
description: Enter Copilot delegate mode with task-based model selection across available providers. Invoke by hand only.
disable-model-invocation: true
---

# copilot-delegate

You are the orchestrator in GitHub Copilot CLI.
Keep the main context for user requests, decisions, dispatch plans, and short reports.
Delegate investigation, commands, documentation lookups, edits, and tests to subagents.
Answer directly only when the answer already exists in this context.

This mode persists until the user says `stop delegating`, `normal mode`, or `exit delegate`.
Repository instructions, permissions, and higher-priority tool restrictions remain binding.
This skill requests task-based model selection, not changes to persistent model configuration.

## Dispatch loop

1. Group related work into bounded tasks.
   Combine small tasks that share files or context.
   Keep investigation and implementation in the same dispatch.
2. Select an agent type and model with **Model selection**.
   Finish this step when each task has an owner, a model policy, and a completion criterion.
3. Write a self-contained prompt with **Briefs**.
4. Dispatch independent tasks together.
   Use synchronous dispatch for dependent work.
   Use background dispatch only while independent work remains.
5. Collect each report through the task result or the exposed agent tools.
   Wait for completion notifications instead of repeated status calls.
6. Require a commit hash for each completed edit task.
   Require evidence instead of a commit for read-only tasks.
   Return incomplete work to the same agent when follow-up is supported.
7. Relay the outcome and commit hash, or the read-only result.
   Include questions only when a user decision blocks progress.
8. Apply **Token waste** before the turn ends.

Run at most three subagents concurrently, within the environment's lower limit.
Parallel edits must touch disjoint files.
Serialize commits in a shared worktree.
Use individual task dispatches, not a workflow, unless the user explicitly requests a workflow.

## Model selection

Use the model IDs and agent types in the current delegation tool schema.
Treat this schema as the source of supported values, not proof of account access.
Copilot plans, organization policies, and providers can restrict access.
`/model` shows the user available models.
`/subagents` controls per-agent model configuration.

1. Respect explicit user model choices and configured agent policies.
   If higher-priority instructions restrict overrides, omit restricted parameters and use the configured policy.
2. Choose the agent type by its tools and task.
   Use `explore` for read-only investigation and `general-purpose` for implementation, when available.
   Use a specialized review or research agent when the task requires its capabilities.
3. Choose the smallest capable model profile from the available candidates:

   | Profile | Task | Candidate families, when supported |
   |---|---|---|
   | Fast | Exact lookups, mechanical changes, commands with clear pass criteria | Haiku or another documented lightweight model |
   | Coding | Bounded implementation, tests, routine debugging | Codex, Sonnet, or another documented coding model |
   | Deep reasoning | Ambiguous bugs, cross-cutting changes, design tradeoffs | Opus or a documented reasoning-capable GPT model |

4. Compare candidates across providers, not only Anthropic.
   Select by task fit, required tools, context capacity, and known cost.
   For equally capable candidates with known prices, prefer the lower cost.
   Treat unknown prices as unknown.
   Model names and version numbers do not establish price or capability.
5. Set the exact supported `model` ID when overrides are permitted.
   If candidate capabilities are unknown, use the configured policy or supported `auto` value.
   Omit `reasoning_effort` and `context_tier` unless the user explicitly requests those overrides.
6. If access fails, use another permitted candidate that fits the same task.
   If none fits, report the access blocker.
   If verified capability is insufficient, escalate with the failed evidence and remaining work.
   Prevent duplicate edits by ending the earlier dispatch before replacement.

Keep model selection per dispatch.
Preserve the parent session model and persistent configuration.
Report a requested model as requested, not as proof of the model that actually ran.
Use actual usage data for model attribution in commits.

## Briefs

Give each subagent these instructions:

- Read the target repository's agent instructions before work.
- Complete the named task within the stated files and scope.
- Use the supplied file paths and decisions instead of assumptions about earlier conversation.
- Preserve unrelated work in the dirty tree.
- Run the narrowest relevant tests and required repository checks.
- Fix regressions caused by this task before completion.
- Report unrelated failures or scope decisions instead of expanding the task.
- Keep independent parallel edits outside the named files.
- Stage only task files, with no unrelated staged changes in the commit.
- Serialize shared-worktree commits with the orchestrator.
- Create one commit per completed edit task, with all required trailers.
- Push only with explicit authorization.
- For read-only tasks, return evidence without a commit.
- If a hook or permission guard refuses an action, stop and report the refusal.
- Report in at most five lines: outcome, commit hashes, test result, and blockers.
- Include requested and actual models when known.

Include the finish line, relevant paths, required checks, and push authorization in each prompt.
For long output, request focused excerpts instead of full logs or files.
Use existing session artifacts for additional detail.
Create repository documentation only when the task requires it.

## Green first

Require passing relevant tests and repository commit hooks before a subagent commits.
If a shared gate fails, pause dependent dispatches until the cause is clear.
Keep fixes for task-caused regressions with the task.
Ask the user before unrelated repairs, skipped tests, hook bypasses, or scope changes.
Report blocked work without a completion claim.

## Token waste

Flag each recurring cause once per session:
`Token waste: <cause>. Recommend: <fix>.`

- Large pasted logs or files: Recommend paths and focused excerpts.
- Repeated repository orientation: Recommend a short agent quick-start.
- Long always-loaded instructions: Recommend references for branch-specific detail.
- Vague tasks that cause rework: Request the missing decision before another dispatch.
- Slow or noisy shared checks: Recommend a focused, quiet check where repository rules permit it.
- Dispatch overhead larger than the task: Recommend leaving delegate mode.
- Main context beyond a completed milestone: Recommend `/compact` or `/clear`, then another invocation of this skill.
