# ste-write

This skill makes agent text short and easy to read.
It applies to chat replies, PR bodies, review comments, documentation, and commit bodies.

The skill combines three sources:

- [ASD-STE100](https://www.asd-ste100.org/) Simplified Technical English: short sentences, active voice, one word for one meaning.
- The three faults of AI slop from [zonderlabs.com/slop](https://zonderlabs.com/slop): hidden actors and actions, vague wording, and empty statements.
- The brevity rules of caveman. The skill cuts content, not grammar, so that the text stays complete English.

## Usage

The agent loads the skill when it writes one of the text types above.
You can also invoke `/tc:ste-write`.

To load the skill for every reply, add this line to `~/.copilot/copilot-instructions.md` and `~/.claude/CLAUDE.md`:

```
Use the `tc:ste-write` skill for every final reply, PR body, review comment, and document.
```

## Replaces

This skill replaces the `simple-english` skill and caveman for prose.
The `commit` skill still uses `caveman-commit` for the commit subject.
