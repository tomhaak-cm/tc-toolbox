# ste-focus

Use `ste-focus` for clear, actionable writing. It applies to docs, plans, PR bodies, review comments, and commits.
Caveman mode controls chat style, not persisted text.

The skill draws on [ASD-STE100](https://www.asd-ste100.org/), [Zonder Labs](https://zonderlabs.com/slop), and [i-have-adhd](https://github.com/ayghri/i-have-adhd/blob/main/skills/i-have-adhd/SKILL.md).

## Usage

The agent loads the skill when it writes one of the text types above.
You can also invoke `/tc:ste-focus`.

To load the skill for every reply, add this line to `~/.copilot/copilot-instructions.md` and `~/.claude/CLAUDE.md`:

```
Use the `tc:ste-focus` skill for every PR body, review comment, commit body, plan, and document. If caveman mode is off, also use it for every final reply.
```

## Replaces

This skill replaces the `ste-write` and `simple-english` skills.
