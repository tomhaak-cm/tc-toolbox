---
name: commit
description: Write a short Conventional Commits message and always add a `Models:` trailer that lists the models that made the commit (the orchestrator and the subagents whose work it contains), including Auto-mode picks. Use when the user invokes /tc:commit or asks for a commit message with models.
---

# commit

Write the commit message with these rules:

- Use Conventional Commits: `type(scope): subject`.
- Write the subject in the imperative mood, in 50 characters or fewer, with no period.
- Make the subject say what changed. Never write "address review feedback".
- Add a body only when the subject does not show why. Wrap it at 72 characters.
- Add no AI attribution except the trailers below.

Add exactly one extra trailer:

```
Models: <model-a>, <model-b>
```

## Get the models

The trailer lists only the models that made this commit: the orchestrator
calls of the task, plus each subagent whose work is in the staged diff.
Models of earlier, unrelated tasks in the same session stay out.

Use real usage data. Never guess a model from memory or from the mode name
("Auto" is not a model).

**Copilot CLI.**

1. Take the session id from the session folder path
   (`~/.copilot/session-state/<session-id>`).
2. Find the task window:
   - `<task-turn>`: the first turn of the user request that this commit
     delivers. Earlier turns (reviews, other tasks) are out of the window.
   - `<previous-commit>`: the UTC time of `HEAD`, from
     `TZ=UTC git log -1 --date=iso-strict-local --format=%cd`. For
     `--amend`, use `HEAD~1`.
3. Query the local session store (`session_store_sql`, `source: "local"`):

   ```sql
   SELECT model, agent_id, count(*) AS calls,
          min(created_at) AS first_call, max(created_at) AS last_call
   FROM assistant_usage_events
   WHERE session_id = '<session-id>'
     AND turn_index >= <task-turn>
     AND julianday(created_at) > julianday('<previous-commit>')
   GROUP BY model, agent_id
   ORDER BY first_call
   ```

4. Keep every row where `agent_id` is NULL: these are orchestrator calls.
5. Keep a subagent row only when that subagent's work is in the staged diff.
   Match it by the model and the time window of the subagent you started
   for that work. Drop subagents of parallel commits and subagents whose
   work you discarded.

The `model` column holds the concrete model per call, also in Auto mode.
Do not use cloud `session_usage`: it lags behind the live session.

**Claude Code or other agents without a session store.** List your own
model ID and the model of each subagent whose work is in the staged diff.

**No data.** Ask the user for the model list. Do not write the trailer
with a guess.

## Format

- Dedupe and sort the models. Separate them with `, `.
- Always add the trailer, also for a subject-only commit.
- Put a blank line between subject/body and the trailers.
- Put `Models:` first in the trailer block, before `Co-authored-by:`.

Subject-only example:

```
fix(fix-cves): skip lockfile-only advisories

Models: claude-opus-5.5, gpt-6-luna
Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>
```

## Boundaries

Output only the message, as a code block ready to paste. Do not stage,
commit, or amend unless the user asks for it.
