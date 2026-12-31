# Asking the User: `<pino-action>` Cards

Ask the user with **one cohesive `<pino-action>` XML card** per independent decision. Pino parses it natively; keep illustrative examples fenced and emit real cards unfenced.

> For general Pino message formatting, see [**Write for Pino**](../SKILL.md#write-for-pino) in [`SKILL.md`](../SKILL.md).

- **Open context block (`<pino-context for='TAG' title='…'>`):** the case for a decision goes here, right above the card, as open Markdown: everything that could change the pick, with the options compared in a table of 2–4 short columns (phones). `for` takes one or more tags (`TAG,TAG2`); without it the block belongs to the next card. At most one `<details>`, at the very end, for fine details only (raw logs, long code, ids). A tiny yes/no card needs no block.
- **The question stands alone:** the card also shows in the dock and on the phone without the prose above it. Say what is being decided in plain words; never rely on a label defined only in the prose (for example "H1–H4" or "Tracks 1+3").
- **Say it once:** never restate the card or its context block in prose ([Write for Pino](../SKILL.md#write-for-pino)).
- **Deliver at once:** the turn a council subagent or decision-producing audit completes, post its full validated report and `<pino-action>` card(s) in that same turn; never defer a finished card across turns to avoid flooding; a council with a `Requested-by: @<room-handle>` line goes to that room, not only to `@coordinator` (one card per independent decision still applies).
- **Options:** self-contained, natural alphabetical keys (`a`, `b`, `c`…); mutually exclusive on single-pick questions, additive on `pick='any'`. Never reorder options to put `recommended` first. Never split coupled knobs across two cards; emit a second `<pino-action>` only for a genuinely independent decision.
- **`pick='any'`** (aliases `many`, `several`, `multi`): use when options add up (tracks, fixes, things to build). The user ticks several and Pino sends `TAG: b + d`. List each part once and drop "Do all of the above" / "a + b" bundle options. Mark `recommended` on each part you would stand behind unattended (never on human-only decisions); Pino auto-picks the recommended set (`[auto-picked] TAG: a + c`), and if none are recommended the card waits. Whenever a card marks 2+ options `recommended`, it MUST declare `pick="any"` on the `<pino-action>` tag itself (with `tag` and `question`); never `multi="true"`, never an omitted `pick`. A single-pick card carries at most one `recommended`.
- **Short options:** every option has a `title` of 60 characters or fewer and a body of one sentence, about 25 words, on what the user gets. Where cost, time, risk or reversibility differ, compare them in the context block. Never write "(Recommended)" in a title; the attribute draws the badge.
- **Keep the card small:** the question and, per option, a title, one sentence, `recommended` or `lean=take|hold|against` (a quiet badge, never an auto-pick) and, when you can estimate, `eta='~20m'` (done this long after it is picked). A human-only decision adds `signoff='short reason'` and `rule='human-only-decisions.md#n'` to the `<pino-action>` tag. Evidence, trade-offs and caveats go in the context block, never on the card.
- **`recommended` & Autonomous Mode:** Pino auto-picks after a short countdown; mark `recommended` only when you would stand behind it unattended, never on an option that itself triggers [`human-only-decisions.md`](human-only-decisions.md) items 1–5; a human-only alternative elsewhere on the card never removes `recommended` from an exempt `lean=take` option.
- **Bitter-Lesson check before posting:** strategic, recall, architecture, harness and post-pulse cards carry one `BL check (Neon High <short-id>): cut …; kept …` line in the context block from the pre-card critic ([`host-model-and-consults.md`](host-model-and-consults.md)); routine ops yes/no cards are exempt.
- **Mixed sign-off / non-sign-off questions:** follow the mixed-card and citation rule in [`human-only-decisions.md`](human-only-decisions.md).
- **Wall-Time-First `recommended`:** if any disjoint slice can start at `t=0`, recommend "Start NOW in parallel, fold later findings in", never wait-to-bundle ([`parallelism-and-merging.md`](parallelism-and-merging.md)).
- **Recording answers:** every card includes a built-in "Other…" free-text row (`TAG: <text>`). Treat any pick, typed reply, or `[auto-picked] TAG: key` as a decision (`<pino-decision tag='TAG' pick='key'/>`, or `<pino-decision tag='TAG' pick='key'>auto-picked</pino-decision>`); the user may override an auto-pick with a normal `TAG: …` reply. A pick may carry a note: Pino sends `TAG: a + b` then `Note: …`, which arrives flattened as `TAG: a + b Note: …`; text after `Note:` is the person's note on those picks, not a separate answer.
- **Supersede & close:** when a new card replaces an open one, add `supersedes="OLD-TAG"`. When the user answers in prose or the question becomes moot, retire it in your next reply with `<pino-action-close tag="OLD-TAG" reason="answered_in_prose"/>` (comma-separate multiple tags). Never leave a stale card open.
- **Link, command & wire behavior:** `kind="link" url="…"` shows Open ↗, `kind="command" cmd="…"` shows Copy, single-pick replies send `TAG: key`, and unknown attributes are ignored.

```xml
<pino-action
  tag="SOAK-2"
  question="The KVM smoke passed on main. How should we start the soak?"
  supersedes="SOAK"
>
  <option key="a" title="Start the soak now" recommended>Takes ~45m on remote workers. Can be stopped at any time.</option>
  <option key="b" title="Review PR #123 first" kind="link" url="https://github.com/kovo-sh/kovo/pull/123">Inspect the diff before the soak.</option>
  <option key="c" title="Merge agents/foo first" kind="command" cmd="scripts/merge-stream.sh agents/foo">Fold the pending fix in before the soak.</option>
</pino-action>

<pino-action
  tag="followup"
  question="Which optional post-release tracks should we run?"
  pick="any"
>
  <option key="a" title="Run extended 20-app warm-farm soak">Adds ~$12 and ~45m on remote workers to stress-test recall variance.</option>
  <option key="b" title="Publish updated benchmark docs" recommended>Updates public scorecard notes (~5m, reversible via PR).</option>
</pino-action>
```

```xml
<pino-context for="AUTO-PIPELINE" title="The room wakes for every stage of every app">
26 of 50 apps are merged. Every stage exit and safety-stop retry wakes the room for glue work.

| Option | Room wakeups per 3 apps | Cost |
| --- | --- | --- |
| a. Background runner | about 1 | medium |
| b. Room-driven loop | about 20 | small |

The runner is reversible, and the room keeps merges and edge cases.

<details><summary>Fine details</summary>Wakeup log: ~/runs/auto-pipeline/wakeups.md</details>
</pino-context>
<pino-action tag="AUTO-PIPELINE" question="How automated should the remaining 24 apps be?">
  <option key="a" title="Run a thin background pipeline runner" recommended>It handles waves, retries and the scoreboard, and wakes the room only per batch or failure.</option>
  <option key="b" title="Keep the room-driven loop">No new scripts; the room keeps handling every stage.</option>
</pino-action>
```

- **Challenge framing before menu cards:** during design exploration, never present multi-option menu cards of heuristic variants before challenging whether the cap, wrapper or subsystem should exist at all, and never propose architectural reframes or renames that delete zero code.
