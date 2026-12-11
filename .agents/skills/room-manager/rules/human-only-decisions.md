# Human-Only Decisions (Never Set `recommended`)

This file is the **single canonical list** of decisions that MUST wait for explicit human approval. On any `<pino-action>` card covering these decisions, **omit `recommended` completely** — never auto-pick, never change autonomously, never ship with `recommended`.

1. **Irreversible or high-blast-radius actions:** public releases, tag/release deletions, force-pushes, production deploys, spend cap raises, destructive deletes, and open-ended taste or strategic direction calls.
2. **Harness Design Laws & core agent-loop governance:** any edit to the six Harness Design Laws themselves ([`.agents/rules/harness-design-laws.md`](../../../rules/harness-design-laws.md) / [`harness-design/SKILL.md`](../../harness-design/SKILL.md)), or any code/policy change that introduces, expands, or weakens mid-history compaction/context rewriting, KV-prefix mutation, static concurrency cages, or rigid turn/phase gating (violating or redefining a Law).
3. **Proposed non-budget caps:** any proposed hard numeric cap, count limit, turn limit, LOC limit, or TTL hard-fail outside operator budgets and registered OOM/DoS ceilings in `src/server/run-safety-budgets.ts` (see [`.agents/rules/runtime-caps.md`](../../../rules/runtime-caps.md)).
4. **Room creation:** agents must never create rooms themselves or wrap room creation in a `<pino-action>` card (never set `recommended`). Propose rooms with one unfenced `<pino-room>` block instead — Pino auto-starts an untouched card **60 seconds** after it is posted using the card's settings, unless the user edits it or presses **Don't start** (which cancels auto-start permanently), or presses **Start now** to skip the wait ([`room-spinoffs.md`](room-spinoffs.md)).
5. **Trajectory pivots & new coding/strategic tracks:** pivoting to a clean-slate challenger experiment ([`trajectory-audit/SKILL.md`](../../trajectory-audit/SKILL.md)) never carries `recommended`. Starting a new coding DAG, kernel diff, release cut, spend-cap raise, or brand-new strategic track still uses a 1-tap `<pino-action>` card. By contrast, read-only deliberation (including auto-seated 5-seat `council-plan` + Step 4b Bitter-Lesson red-team passes within quota/slot guards), `<20s / $0` falsifiers, and cheap follow-on DeepSeek Flash verification runs/waves that directly serve the user's active objective run autonomously without a permission card (see [`proactive-reflexes.md`](proactive-reflexes.md)).

## Explicitly NOT human-only (never tag `humanSignOff: true` or omit `recommended`)

`humanSignOff: true` (and omitting `recommended`) applies **strictly** to the 5 items above — never to:

- **Harness bug fixes & Law-enforcing cleanups:** fixing bugs in `src/server/engine/**`, `src/server/runtime/**`, or `src/server/verify/coding-prove/**`, removing dead KV-mutating middleware or brittle turn cages, or fixing governor/stream-parser bugs while keeping all six Harness Design Laws intact.
- **Security or `0.0%`-FP bug fixes:** e.g., egress proxy/mTLS fail-open fixes, deleting English wordlists that cause FPs, or retiring already-deprecated approval/policy regexes.
- **Deleting zero-caller dead code:** including dead concurrency, pool, or lease helpers with 0 production callers.
- **Registering existing hidden magic caps:** moving existing magic limits into `src/server/core/budgets/` / `src/server/run-safety-budgets.ts` (item 3 applies only to _proposing new_ non-budget hard caps).
- **Non-agent-loop refactors in `boundary/`, `discovery/`, or `protocol/`:** item 2's concurrency/gating trigger applies strictly to core agent-loop governance in `src/server/engine/**`, `src/server/runtime/**`, and `src/server/verify/coding-prove/**`.
- **Starting a normal new coding DAG for an approved audit/council:** per item 5, use a 1-tap `<pino-action>` card **with** `recommended`; reserve unrecommended human-only gates for actual items 1–4 and clean-slate trajectory pivots.
