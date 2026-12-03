# ste-focus

This skill makes agent text short, clear, and fast to read.
It applies to chat replies, PR bodies, review comments, documentation, and commit bodies.
When the skill starts, it stays on for the full conversation until the user switches it off.

The skill combines three sources and adds brevity rules:

- [ASD-STE100](https://www.asd-ste100.org/) Simplified Technical English: short sentences, active voice, one word for one meaning.
- The three faults of AI slop from [zonderlabs.com/slop](https://zonderlabs.com/slop): hidden actors and actions, vague wording, and empty statements.
- Rules for low reading effort: key point first, small chunks, no references back to earlier text, and diagrams, tables, and a fixed, sparse set of highlights and icons.

## Usage

The agent loads the skill when it writes one of the text types above.
You can also invoke `/tc:ste-focus`.

To load the skill for every reply, add this line to `~/.copilot/copilot-instructions.md` and `~/.claude/CLAUDE.md`:

```
Use the `tc:ste-focus` skill for every final reply, PR body, review comment, and document.
```

## Replaces

This skill replaces the `ste-write` and `simple-english` skills.
