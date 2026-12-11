# Asking the User: `<pino-action>` Cards

Ask the user with **one cohesive `<pino-action>` XML card** per independent decision. Pino parses it natively; keep illustrative examples fenced and emit real cards unfenced.

> For general Pino message formatting, see [**Write for Pino**](../SKILL.md#write-for-pino) in [`SKILL.md`](../SKILL.md).

- **Options:** self-contained, mutually exclusive, natural alphabetical keys (`a`, `b`, `c`…). Never reorder options to put `recommended` first. Never split coupled knobs across two cards; emit a second `<pino-action>` only for a genuinely independent decision.
- **`recommended` & Autonomous Mode:** in an autonomous room, Pino auto-picks a new card after a short countdown when every question has exactly one `recommended` option, sending `[auto-picked] TAG: key`. Mark `recommended` ONLY when you would stand behind the choice unattended — and NEVER on decisions listed in [`human-only-decisions.md`](human-only-decisions.md). On multi-part non-human-only cards, Option `a` (`recommended`) is execute all aggressively now / "Do all of the above" when disjoint and within headroom.
- **Mixed sign-off / non-sign-off questions:** agents may put both kinds of question in one reply, as separate `<pino-action>` blocks or as one block. Mark exactly one `recommended` option on each question that is safe to decide unattended; leave `recommended` off every human-only question (`human-only-decisions.md#1`–`#5`, which must still be cited). Autonomous Mode picks the recommended questions while the rest wait for the human on the same composite card, so non-sign-off items are never held back behind an unrecommended question as long as each safe question has its one `recommended`. The "Accept recommended" button stays all-or-nothing.
- **Wall-Time-First `recommended` rule:**
  - Whenever any disjoint, read-only, or additive slice can start at `t=0`, the `recommended` option MUST be **"Start NOW in parallel, fold/append later findings incrementally"** — NEVER "wait-to-bundle" (e.g., waiting 5–30m for an in-flight audit or wave just to combine into one PR).
  - Wait ONLY for a hard physical file collision on the exact same lease or `main-red.lock`.
  - Even when a hard collision blocks one lease, split off the untouched slice and start it at `t=0`.
- **Recording answers:** every card includes a built-in "Other…" free-text row (`TAG: <text>`). Treat any pick, typed reply, or `[auto-picked] TAG: key` as a decision (`DECISION: TAG → key`, or `DECISION: TAG → key (auto-picked)`); the user may override an auto-pick with a normal `TAG: …` reply.
- **Supersede & close:** when a new card replaces an open one, add `supersedes="OLD-TAG"`. When the user answers in prose or the question becomes moot, retire it in your next reply with `<pino-action-close tag="OLD-TAG" reason="answered_in_prose"/>` (comma-separate multiple tags). Never leave a stale card open.
- **Long options & link/command kinds:** give long options a short `title` (<= ~60 chars) with the full plan in the body (Pino folds long bodies behind "more ▾"). Use `kind="link" url="..."` to open a URL and `kind="command" cmd="..."` to propose a shell command.

```xml
<pino-action tag="RELEASE-2" question="Ship channel?" supersedes="RELEASE">
  <option key="a" title="Prerelease now, :latest after soak" recommended>Cut -rc.1, run KVM smoke, then promote by digest.</option>
  <option key="b" kind="link" url="https://github.com/kovo-sh/kovo/pull/123">Review PR first</option>
  <option key="c" kind="command" cmd="scripts/merge-stream.sh agents/foo">Merge now</option>
</pino-action>
```

- **Legacy TAG-line fallback (only where `<pino-action>` cannot render):** emit one cohesive uppercase `TAG: a (…) | b (…)` line in natural alphabetical order with `(Recommended)` inline, retiring old tags in the same message via `SUPERSEDES: OLD-TAG` or `(supersedes OLD-TAG)`.
