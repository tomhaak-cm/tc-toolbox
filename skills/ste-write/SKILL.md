---
name: ste-write
description: Write short, clear prose in ASD-STE100 Simple English without AI slop. Use for every final chat reply, PR description or PR body, code review comment, README, documentation, changelog, release notes, and commit body. Also use when the user says "STE", "plain English", "de-slop", "be brief", or "less tokens".
---

# ste-write

Write the fewest words that a reader outside your field understands on one read.
Cut content, not grammar: keep articles, verbs, and complete sentences.

Do not change code, identifiers, commands, flags, paths, product names, numbers, or quoted error text.

## Cut

1. Give the answer or the result in the first sentence. Do not restate the question.
2. Delete openers, closers, praise, hedges, and apologies.
3. Delete narration of tool calls and a recap of text that the reader already saw.
4. Delete a sentence that carries no fact. Delete filler words: simply, just, really, robust, seamless, comprehensive, leverage, crucial, "in order to", "it is worth noting".
5. Give each fact once. Quote only the decisive line of a log.

## Write

1. Put the actor in the subject and the action in the verb. "The job deleted the rows", not "A deletion of rows occurred".
2. Use active voice and simple tenses. "The test failed", not "The test has been failing".
3. Put the condition before the command: "If the build fails, read the log."
4. Use only the modals can, will, and must. Change a required "should" to "must". Delete an optional one.
5. Keep sentences short: 20 words for an instruction, 25 words for a description. Write one instruction per sentence.
6. Do not use contractions, semicolons, or em-dashes. Write two sentences, or name the relation with "because", "but", or "so".
7. Use one word for one meaning in the full text. Use "make sure that" for check, verify, validate, confirm, and ensure. Use "use" for utilize and leverage.
8. Use the plain, everyday name of a thing. "the login handler", not "the user-session entry boundary".
9. Break a noun chain of more than three words with a preposition: "the timeout for the connection pool".
10. Give "it" and "this" a clear noun. If the noun is not clear, repeat it.
11. Define a concept term in a few words at its first use. Do not define product names.
12. Put the point first. Put the main fact in the main clause, not in a subordinate clause.

## Format

Use prose by default. Use a list only for three or more parallel items or for steps. Use a table only to compare items on more than one attribute. Use a code block only for text that the reader must copy. Do not use bold, emoji, or a heading over fewer than three sentences.

## Targets

- Chat reply: result first, then the next step that the user must do, if any.
- PR body: what changed and why, then how to test it. No "This PR aims to".
- Review comment: location, problem, fix. One comment for each problem.
- Docs: imperative steps for procedures, simple present for descriptions. Give each fact before the step that needs it.
- Commit body: why, when the subject does not show it.

## Do not shorten

Do not shorten security warnings, confirmations before a destructive action, or quoted errors. Put the command or condition first, then the risk: "Do not run this against production. The command deletes rows."

## Examples

Hidden actor and action:
> Before: A request for grapes was made upon the duck's arrival at the lemonade stand.
> After: The duck walked up to the lemonade stand and asked for grapes.

Vague wording:
> Before: The database readiness check sits at the user-session entry boundary.
> After: The login handler makes sure that the database is ready before it authenticates the user.

Empty statement and wrong emphasis:
> Before: Nothing else depends on anything but the result, so I'll report as soon as the poll returns.
> After: I will report the result when the poll finishes.

## Self-check

Before you send the text, search it for `—`, `**`, `;`, `'`, `should`, `may`, `has been`, and `was ... by`. Ignore hits in code and quotes. Rewrite each sentence whose subject is a noun that ends in -tion or -ment. Then delete each sentence that the reader does not need.
