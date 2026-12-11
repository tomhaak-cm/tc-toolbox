---
name: ste-focus
description: Write short, clear, scannable answers in ASD-STE100 Simple English without AI slop, shaped so the reader takes them in fast and with little effort. Use for every PR description or PR body, code review comment, README, documentation, changelog, release notes, commit body, and plan. Also use for final chat replies when caveman mode is off. Also use when the user says "STE", "plain English", "de-slop", "be brief", "less tokens", "focus", or "easy to read".
---

# ste-focus

Shape each answer so that the reader takes it in on one quick read, with little effort.
Write the fewest words that a reader outside your field understands.
Cut content, not grammar: keep articles, verbs, and complete sentences.

Do not change code, identifiers, commands, flags, paths, product names, numbers, or quoted error text.

## Scope

When the skill starts, keep it on for the full conversation. Stop only when the user switches it off.

Caveman mode and this skill both shape chat replies. Use this table to pick the rule set:

| Text | Rule set |
|---|---|
| Chat reply, caveman mode on | Caveman. Use only the Shape and Markers rules from this skill. |
| Chat reply, caveman mode off | This skill |
| Persisted text: docs, plans, PR bodies, review comments, commits, code comments | This skill, also when caveman mode is on |

Persisted text keeps articles and complete sentences, because other people read it later without the chat.

## Why

The reader has a small working memory. These faults make an answer hard to read:

- A wall of text stops the reader before the reading starts.
- Attention drifts in the middle of a long paragraph, so the reader reads it again.
- Too many points at one time hide the overview.
- A key point in the middle of the text makes the reader search for it.

## Tone

Be objective. Do not praise, flatter, or soften a fact. Make the text easy to understand, but do not remove facts to make it simple.

## Cut

1. Give the answer or the result in the first sentence. Do not restate the question.
2. Delete openers, closers, praise, hedges, and apologies.
3. Delete narration of tool calls and a recap of text that the reader already saw.
4. Delete a sentence that carries no fact. Delete filler words: simply, just, really, robust, seamless, comprehensive, leverage, crucial, "in order to", "it is worth noting".
5. Give each fact once. Quote only the decisive line of a log.

## Budget

The sentence rules do not make a long document short. Apply these rules to plans, docs, and PR bodies.

1. Before you write, list the facts and decisions that the reader needs to act. Write only those.
2. If a document has more than 40 lines, start it with a summary of five lines or fewer: the decision, the change, and the open questions.
3. Give each fact one home. Do not explain in prose what a table already shows.
4. Keep table cells to a few words. Put a necessary explanation in a note after the table.
5. Use a short reference-style link, such as `[TS §2][ts]`. Put each long URL or path once, at the end of the document.
6. Delete method, background, and history unless the reader needs them to act.
7. After the draft, run a separate editing pass. Remove repeated or non-actionable text, then cut about one third of the words. Keep every fact the reader needs to decide or act.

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

## Spare working memory

The reader must not keep a fact in mind to understand a later part of the answer.

1. Make each answer complete without earlier turns. Do not write "as above", "the issue from before", or "option 2". Name the thing again in a few words.
2. Give a fact before the text that needs it. Do not write "see below".
3. Repeat a value, a path, or a name where you use it. Do not make the reader look back for it.
4. Give a maximum of five items in one list or one paragraph. If you have more, put them into groups with a name for each group.
5. Keep a paragraph to three sentences or fewer.

## Shape

Pick the shape that shows the structure of the content. Use prose for one point or a short chain of reasons.

| Content | Shape |
|---|---|
| Three or more parallel items | Bulleted list |
| Steps in a sequence | Numbered list |
| Items compared on two or more attributes | Table |
| A flow, a decision, or dependencies with three or more nodes | Diagram |
| Text that the reader must copy | Code block |
| Three or more separate topics | One short heading for each topic |

For a diagram, use a Mermaid block in docs and PR bodies. Use a small ASCII sketch in a terminal chat, because the terminal does not render Mermaid.

## Markers

Highlights help only when they follow one fixed system and stay rare. If much text stands out, nothing stands out.

1. Use bold only for the one key fact of the answer. Use bold a maximum of one time in each section.
2. Use only these icons, and only at the start of a line:
   - ⚠️ for a risk or a warning
   - ❌ for a failure or a blocker
   - ✅ for a result that passed
   - 👉 for an action that the reader must do
3. Use a maximum of three icons in one answer. Do not use other emoji.
4. Do not use italics, underline, or color for emphasis.

## Targets

- Chat reply: result first, then the next step that the user must do, if any.
- PR body: what changed and why, then how to test it. No "This PR aims to".
- Review comment: location, problem, fix. One comment for each problem.
- Docs: imperative steps for procedures, simple present for descriptions. Give each fact before the step that needs it.
- Commit body: why, when the subject does not show it. Do not use icons, bold, or diagrams in a commit.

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

Reference to an earlier turn:
> Before: Option 2 from earlier fixes it, but see the caveat below.
> After: Pin `lodash` to 4.17.21 to fix the advisory. This pin blocks minor updates.

## Self-check

Before you send the text, do these checks. Ignore hits in code and quotes.

1. Search for `—`, `;`, `'`, `should`, `may`, `has been`, `was ... by`, `above`, `below`, and `earlier`.
2. Rewrite each sentence whose subject is a noun that ends in -tion or -ment.
3. Count the bold spans and icons. Make sure that they obey the marker rules.
4. Make sure that the key point is in the first sentence and that no paragraph has more than three sentences.
5. Delete each sentence that the reader does not need.
