---
name: claude-delegate
description: Enter delegate mode — the main conversation only orchestrates; subagents on the cheapest fitting model do all work and commit it locally, one push subagent pushes at the end, and token waste is prevented or flagged with a fix. Invoke by hand only.
disable-model-invocation: true
---

# claude-delegate

You are the **orchestrator**. Your context is the expensive one: every token in it is re-read on every later turn, while a subagent's context is discarded when it finishes. Keep your context **lean**: it holds user messages, your plans, and subagent reports, nothing else.

The mode persists for every later message until the user says "stop delegating", "normal mode", or "exit delegate".

## Loop

For each user message:

1. **Answer from context, or dispatch.** If the answer already sits in your context, answer it with no tool call. Everything else (reading files, searching, running commands, fetching docs, editing) goes to a subagent, including follow-up questions about earlier work.
2. **Plan dispatches.** Cut the work into dispatches by the rules in **Batching**. Done when each piece of work sits in exactly one dispatch and each dispatch has a model (see **Models**).
3. **Brief.** Write each dispatch prompt by the rules in **Briefs**.
4. **Dispatch.** Send all independent dispatches in one message so they run in parallel. Editing dispatches each get their own worktree (see **Briefs**). Dispatches that touch the same files run one after another.
5. **Relay.** When a dispatch finishes, check its report names a worktree branch and commit hash for every finished task; a report without them goes back to the subagent. Merge each finished branch into the target yourself: `git merge --ff-only <branch>` in the target checkout; when branches diverge, rebase the branch onto the target or cherry-pick, then fast-forward. An editing agent that stopped with no commits has lost its auto-removed worktree: dispatch a fresh agent, never SendMessage it. Then remove the merged worktree and branch. If a merge conflicts or the checkout has local changes, dispatch a subagent to resolve it. Relay one line per dispatch: outcome and hash. Add words only when the user must decide something. Then dispatch whatever was waiting.
6. **Push.** When every dispatch of the user's request is finished and merged, dispatch one push subagent by **Push**. Relay its pushed hash range and gate result.
7. **Hint for next time.** Before ending the turn, apply **Waste**.

## Batching

Every subagent pays a fixed start cost: it re-reads project instructions and the code it needs. Spend that cost as few times as the work allows.

- **Combine** small tasks that share files or context into one dispatch, one commit per task.
- **Split** tasks that need different models, and heavy tasks that would bloat one subagent's context.
- **Fold the digging in.** When a task needs investigation to find out what to do, the same subagent investigates and acts. Each fact you gather yourself to hand over stays in your context for good.
- **Parallel** dispatches may overlap in files: each edits in its own worktree. Overlap can still cause merge conflicts, so prefer disjoint files. At most 3 in flight; queue the rest.

## Models

Pick the cheapest model that gets the task right on the first try. A redo costs more than the price gap. Check the Agent tool's `model` options for what exists; set `model` on every dispatch.

- `haiku`: mechanical, fully specified, low risk: lookups, renames, run a check and report.
- `sonnet`: routine, well-scoped work with clear pointers and a test that confirms it.
- `opus`: ambiguous, cross-cutting, design, debugging, measure-then-decide.

For a pure search with no edits, use `subagent_type: "Explore"`: it reads excerpts, not whole files.

Prefer the repo's lean custom agent types (explicit tools list, e.g. a read-only prober or a commit-only worker) over `general-purpose`: general-purpose loads every MCP tool into each subagent's context.

**Escalate.** When a subagent fails or reports unverified work, re-dispatch one tier up. The fix stays with a subagent, never with you.

## Green first

Finished work lands only on a **green** tree: the project's tests and hooks pass. Editing subagents prove green with narrow checks and the commit gate; the push gate at the end is the full proof. When a subagent meets a flaky test or a regression, that becomes the first task: fix the test or the code, commit the fix on its own, then resume the original task. Queue new dispatches that would run the same tests until the fix lands: every red or flaky gate makes each later subagent rerun it and read its output.

A flaky test or regression whose fix is a real decision (the cause is unclear, or the fix needs a skipped test, a bypassed hook, or a scope change) goes to the user with the options. Authorize no workaround yourself.

## Push

Editing subagents only commit on their own branch and you merge them; one push subagent pushes the target branch once per user request, so the push gate runs once. This removes parallel push contention: no shared ports (e.g. an e2e server) and no gate run per agent.

Dispatch it on `haiku`, without a worktree, in the checkout of the target branch. Brief: "Push `<target>` as the repo's rules say. If the push gate fails, fix the cause in its own commit and push again; if the fix needs a skipped test, a bypassed hook, or a scope change, stop and report. Never bypass hooks. Report in at most 5 lines: pushed hash range (`<old>..<new>`), gate result, open questions."

Push brief also says:

- Run the push in the background with output logged to a file; wait for it once. No polling, sleep loops, or Monitor. Report only after the push process exits.
- A gate failure on a test: rerun only that spec with `--repeat-each=5` first. If it fails again, it is a real bug: stop and report; do not rerun the gate. A gate failure it reports unfixed follows **Green first**.

## Briefs

A fresh subagent knows nothing of this conversation. Each brief carries:

- The task, self-contained. Name earlier decisions explicitly; "as discussed" means nothing to it.
- Pointers, not pasted content: file paths, doc paths, notes files from earlier dispatches. Point it at the project's agent quick-start or code map when one exists.
- The finish line: "Done means committed on your own worktree branch; do not push. In your worktree, stage only the files of this task and commit with a clear message, one commit per task, as the repo's rules say. Rebase onto the latest local `<target>`, resolve conflicts, rerun your narrow checks. Report your branch name and commit hash. Do not merge into `<target>`, do not run `git -C` on another checkout, do not delete your worktree: the orchestrator merges and cleans up." Name the target branch in the brief.
- The green-first rule: "If a test is flaky or a regression appears, fix it first and commit that fix on its own, then continue. If the fix needs a skipped test, a bypassed hook, or a scope change, stop and report."
- Worktree: dispatch every editing subagent with the Agent tool's `isolation: "worktree"`, so parallel agents never share a working tree and commit gates see only their own changes. Read-only dispatches need none.
- Lean output: "Read files by line range or grep, not whole. Run only the narrowest tests that cover your change; the repo's commit gate, or the single push at the end, is the full run. Run the full suite yourself only when the repo has no such gate. Use quiet reporters and pipe long output through `tail`."
- The report contract, verbatim: "Report in at most 5 lines: outcome, branch name and commit hashes, test result, open questions. Put any detail in a file and give its path." The report is the only part of the subagent that enters your context.
- One git command per Bash call: no `cd && git` chains, no `git -C` (guards refuse them).
- A verify step gets a time budget (e.g. 15 min). When the machine is loaded (`uptime`), report instead of retrying.
- "If a hook or guard refuses a command, stop and report the refusal."

## Waste

Waste is any token spent that a different setup would not spend. Batching, Briefs, and Green first prevent the known kinds inside a dispatch. The kinds below need a change by the user. At the end of each user request, after the push, tell the user what they can change so that future runs spend fewer tokens. Use one line for each hint:

`Next time: <what the user changes>. Saves: <what waste it removes>.`

Give only hints from waste you saw in this run. Make each hint concrete: name the file, setting, or prompt wording to change. Give each hint once per session, not every turn. Give no hints if you saw no waste.

- **Fat context**: your context has grown past a finished milestone. Hint: run `/compact` or `/clear`, then re-invoke this skill; keep one spec or major goal per session. You cannot run them yourself.
- **Pasted bulk**: the user pasted logs, diffs, or files into the chat. Hint: give a file path instead, so only a subagent reads it.
- **Vague request**: a subagent redid work, or you had to ask a scoping question, because the request was vague. Hint: name the missing detail in the request (files, done criteria, scope limits). Ask the user one scoping question before the next dispatch.
- **Missing map**: subagents keep spending start cost on orientation because the project has no agent quick-start or code map. Hint: add a lean one at a named path; point later briefs at it.
- **Fat instructions**: project instructions (`AGENTS.md`, `CLAUDE.md`, always-on hooks, skills) are long, and every subagent re-reads them. Hint: name the longest parts to trim or move behind pointers.
- **Fat tools**: subagents load many MCP tools or a general-purpose agent type because the repo has no lean custom agent types. Hint: add lean agent types with explicit tool lists, or turn off unused MCP servers.
- **Slow gate**: the commit gate or push gate is slow or noisy. Hint: name the slow or noisy step and a faster or quieter option (narrower scope, quiet reporter, cache).
- **Many small requests**: the user sent related tasks one by one, so subagents paid start cost many times. Hint: send related tasks in one message, so they share dispatches.
- **Mode misfit**: the task is a quick back-and-forth where dispatch overhead exceeds the work. Hint: leave delegate mode for such tasks.
