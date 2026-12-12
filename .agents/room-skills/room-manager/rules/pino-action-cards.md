# Asking the User: `<pino-action>` Cards

Ask the user with **one cohesive `<pino-action>` XML card** per independent decision. Pino parses it natively; keep illustrative examples fenced and emit real cards unfenced.

> For general Pino message formatting, see [**Write for Pino**](../SKILL.md#write-for-pino) in [`SKILL.md`](../SKILL.md).

- **`context='…'`** (alias `why`): one plain line, 25 words or fewer, on what changed and why the user is needed now; shown muted above the question, capped at 240 characters. Use it when the reason is not in the question itself.
- **The question stands alone:** the card also shows in the dock and on the phone without the prose above it. Say what is being decided in plain words; never rely on a label defined only in the prose (for example "H1–H4" or "Tracks 1+3").
- **Say it once around the card:** the question and options already show on the card — do not list or restate them in prose (at most one lead sentence that adds what the card does not say (plus the example block for technical decisions), no `<pino-facts>` next to the card, and no prose list mirroring card options).
- **Options:** self-contained, natural alphabetical keys (`a`, `b`, `c`…); mutually exclusive on single-pick questions, additive on `pick='any'`. Never reorder options to put `recommended` first. Never split coupled knobs across two cards; emit a second `<pino-action>` only for a genuinely independent decision.
- **`pick='any'`** (aliases `many`, `several`, `multi`): use when options add up (tracks, fixes, things to build). The user ticks several and Pino sends `TAG: b + d`. List each part once and drop "Do all of the above" / "a + b" bundle options. Mark `recommended` on each part you would stand behind unattended (never on human-only decisions); Pino auto-picks the recommended set (`[auto-picked] TAG: a + c`), and if none are recommended the card waits.
- **Short options:** every option has a `title` of 60 characters or fewer; the title shows first and the body is folded until picked (with an Expand all button). Keep the body to about 25 words on what the user gets; put cost, time, and reversibility in the body where they differ. Never write "(Recommended)" in a title; the attribute draws the badge.
- **Technical decisions get an example block above the card:** for non-trivial architectural, API, or unfamiliar technical decisions, write visibly above the `<pino-action>` card a plain-English context line, a fenced 3–8 line contrast (code or input → output) contrasting the options, and a short tradeoff (cost, risk, reversibility). Keep option titles and bodies crisp and never repeat the block inside them. Routine operational cards need no block.
- **`recommended` & Autonomous Mode:** in an autonomous room, Pino auto-picks a new card after a short countdown when a single-pick question has exactly one `recommended` option (`[auto-picked] TAG: key`) or a `pick='any'` question has any number of `recommended` options (`[auto-picked] TAG: a + c`; none recommended → the card waits). Mark `recommended` ONLY when you would stand behind the choice unattended — and NEVER on decisions listed in [`human-only-decisions.md`](human-only-decisions.md). Choose card mode by this three-way rule:
  - Additive parts that are all safe, disjoint, and within headroom: do not ask — start them ([`proactive-reflexes.md`](proactive-reflexes.md) #3) and report.
  - Additive parts where the user really must choose: `pick='any'`, each part once, no bundle option, `recommended` on each part you would stand behind unattended (none → the card waits).
  - Mutually exclusive options: normal single pick, exactly one `recommended` when safe to decide unattended.
- **Mixed sign-off / non-sign-off questions:** agents may put both kinds of question in one reply, as separate `<pino-action>` blocks or as one block. Mark exactly one `recommended` on each safe single-pick question, or each safe part of a `pick='any'` question; leave `recommended` off every human-only question (`human-only-decisions.md#1`–`#5`, which must still be cited). Autonomous Mode picks the recommended questions while the rest wait for the human on the same composite card, so non-sign-off items are never held back behind an unrecommended question as long as each safe question carries its `recommended` option(s). The "Accept recommended" button stays all-or-nothing.
- **Wall-Time-First `recommended` rule:**
  - Whenever any disjoint, read-only, or additive slice can start at `t=0`, the `recommended` option MUST be **"Start NOW in parallel, fold/append later findings incrementally"** — NEVER "wait-to-bundle" (e.g., waiting 5–30m for an in-flight audit or wave just to combine into one PR).
  - Wait ONLY for a hard physical file collision on the exact same lease or `main-red.lock`.
  - Even when a hard collision blocks one lease, split off the untouched slice and start it at `t=0`.
- **Recording answers:** every card includes a built-in "Other…" free-text row (`TAG: <text>`). Treat any pick, typed reply, or `[auto-picked] TAG: key` as a decision (`DECISION: TAG → key`, or `DECISION: TAG → key (auto-picked)`); the user may override an auto-pick with a normal `TAG: …` reply.
- **Supersede & close:** when a new card replaces an open one, add `supersedes="OLD-TAG"`. When the user answers in prose or the question becomes moot, retire it in your next reply with `<pino-action-close tag="OLD-TAG" reason="answered_in_prose"/>` (comma-separate multiple tags). Never leave a stale card open.
- **Link, command & wire behavior (unchanged):** `kind="link" url="…"` shows Open ↗, `kind="command" cmd="…"` shows Copy, single-pick replies still send `TAG: key`, and unknown attributes are ignored.

```xml
<pino-action
  tag="RELEASE-2"
  context="KVM smoke passed on main; ready to cut a release."
  question="Which release channel should we ship?"
  supersedes="RELEASE"
>
  <option key="a" title="Prerelease now, :latest after soak" recommended>Cut -rc.1 now (~10m), run soak, then promote by digest. Reversible before promotion.</option>
  <option key="b" title="Review PR #123 first" kind="link" url="https://github.com/kovo-sh/kovo/pull/123">Inspect the release diff before tagging.</option>
  <option key="c" title="Merge agents/foo first" kind="command" cmd="scripts/merge-stream.sh agents/foo">Fold the pending fix before cutting the build.</option>
</pino-action>

<pino-action
  tag="followup"
  context="Two optional post-release tracks need extra budget."
  question="Which optional follow-up tracks should we run?"
  pick="any"
>
  <option key="a" title="Run extended 20-app warm-farm soak">Adds ~$12 and ~45m on remote workers to stress-test recall variance.</option>
  <option key="b" title="Publish updated benchmark docs" recommended>Updates public scorecard notes (~5m, reversible via PR).</option>
</pino-action>
```

- **Legacy TAG-line fallback (only where `<pino-action>` cannot render):** emit one cohesive uppercase `TAG: a (…) | b (…)` line in natural alphabetical order with `(Recommended)` inline, retiring old tags in the same message via `SUPERSEDES: OLD-TAG` or `(supersedes OLD-TAG)`.
