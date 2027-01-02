# Asking the User: `<pino-action>` Cards

Ask the user with **one cohesive `<pino-action>` XML card** per independent decision. Pino parses it natively; keep illustrative examples fenced and emit real cards unfenced.

- **Open context block (`<pino-context for='TAG' title='…'>`):** the case for a decision goes here, right above the card, as open Markdown: everything that could change the pick, with the options compared in a table of 2–4 short columns (phones). `for` takes one or more tags (`TAG,TAG2`); without it the block belongs to the next card. At most one `<details>`, at the very end, for fine details only (raw logs, long code, ids). A tiny yes/no card needs no block.
- **The question stands alone:** the card also shows in the dock and on the phone without the prose above it. Say what is being decided in plain words; never rely on a label defined only in the prose (for example "H1–H4" or "Tracks 1+3").
- **Deliver at once:** the turn a council or decision-producing audit completes, post its full validated report and card(s); a council with a `Requested-by: @<room-handle>` line goes to that room, not only to `@coordinator`.
- **Options:** self-contained, natural alphabetical keys (`a`, `b`, `c`…); mutually exclusive on single-pick questions, additive on `pick='any'`. Never reorder options to put `recommended` first. Never split coupled knobs across two cards.
- **`pick='any'`**: use when options add up (tracks, fixes, things to build). List each part once, with no "all of the above" or "a + b" bundles. A card with 2+ `recommended` options MUST declare `pick="any"` on the `<pino-action>` tag (with `tag` and `question`); never `multi="true"`, never an omitted `pick`. Pino auto-picks the recommended set; if none are recommended the card waits.
- **Short options:** every option has a `title` of 60 characters or fewer and a body of one sentence, about 25 words, on what the user gets. Never write "(Recommended)" in a title; the attribute draws the badge.
- **Keep the card small:** the question and, per option, a title, one sentence, `recommended` or `lean=take|hold|against` (a quiet badge, never an auto-pick) and, when you can estimate, `eta='~20m'` (done this long after it is picked). A human-only decision adds `signoff='short reason'` and `rule='human-only-decisions.md#n'` to the `<pino-action>` tag. Evidence, trade-offs and caveats go in the context block, never on the card.
- **`recommended` & Autonomous Mode:** Pino auto-picks after a short countdown; mark `recommended` only when you would stand behind it unattended, never on an option that itself triggers [`human-only-decisions.md`](human-only-decisions.md) items 1–5 (that file also owns mixed cards and citations).
- **Bitter-Lesson check before posting:** strategic, recall, architecture, harness and post-pulse cards carry one `BL check (Neon High <short-id>): cut …; kept …` line in the context block from the pre-card critic ([`host-model-and-consults.md`](host-model-and-consults.md)); routine ops yes/no cards are exempt.
- **Wall-Time-First `recommended`:** if any disjoint slice can start at `t=0`, recommend "Start NOW in parallel, fold later findings in", never wait-to-bundle ([`parallelism-and-merging.md`](parallelism-and-merging.md)).
- **Recording answers:** treat any pick, typed reply (`TAG: <text>`) or `[auto-picked] TAG: key` as a decision and write its `<pino-decision>` (body `auto-picked` for an auto-pick); the user may override an auto-pick with a normal `TAG: …` reply. In `TAG: a + b Note: …`, the text after `Note:` is the person's note on those picks, not a separate answer.
- **Supersede & close:** when a new card replaces an open one, add `supersedes="OLD-TAG"`. When the user answers in prose or the question becomes moot, retire it in your next reply with `<pino-action-close tag="OLD-TAG" reason="answered_in_prose"/>` (comma-separate multiple tags).
- **Link and command options:** `kind="link" url="…"` shows Open ↗, `kind="command" cmd="…"` shows Copy.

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
