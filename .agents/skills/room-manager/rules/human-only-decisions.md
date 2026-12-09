# Human-Only Decisions (Never Set `recommended`)

This file is the **single canonical list** of decisions that MUST wait for explicit human approval. On any `<pino-action>` card covering these decisions, **omit `recommended` completely** — never auto-pick, never change autonomously, never ship with `recommended`.

1. **Irreversible or high-blast-radius actions:** public releases, tag/release deletions, force-pushes, production deploys, spend cap raises, destructive deletes, and open-ended taste or strategic direction calls.
2. **Harness Design Laws & core agent-loop governance:** any change to the six Harness Design Laws ([`.agents/rules/harness-design-laws.md`](../../../rules/harness-design-laws.md) / [`harness-design/SKILL.md`](../../harness-design/SKILL.md)), or any code/policy change touching conversation or tool-output compaction, context-rewriting policies, KV-prefix mutating middleware, concurrency architecture, or turn/phase gating.
3. **Proposed non-budget caps:** any proposed hard numeric cap, count limit, turn limit, LOC limit, or TTL hard-fail outside operator budgets and registered OOM/DoS ceilings in `src/server/run-safety-budgets.ts` (see [`.agents/rules/runtime-caps.md`](../../../rules/runtime-caps.md)).
4. **Room creation:** never create rooms autonomously; emit a `<pino-room>` proposal so only the user's **Create room** click creates it ([`room-spinoffs.md`](room-spinoffs.md)).
5. **Trajectory pivots & new paid/coding tracks:** pivoting to a clean-slate challenger experiment ([`trajectory-audit/SKILL.md`](../../trajectory-audit/SKILL.md)) never carries `recommended`. Starting a new coding DAG, kernel diff, release cut, or live Flash spend always uses a 1-tap `<pino-action>` card (`$0`/read-only verification and deliberation may run silently).
