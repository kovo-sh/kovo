---
trigger: glob
globs:
  - 'src/server/**'
  - 'scripts/**'
  - 'tests/**'
description: 'No invented numeric caps in code, scripts or tests: only operator budgets, registered OOM/DoS ceilings and hard external platform limits.'
---

# Runtime Caps, Ceilings & Error Surfacing

1. **Operator budgets and registered physical ceilings only:** keep hard runtime limits strictly to operator USD/request/wall-clock budgets and physical OOM/DoS ceilings registered in `src/server/run-safety-budgets.ts`. Never invent arbitrary turn, count, retry, LOC, or TTL caps — prefer structural invariants and informational telemetry. The ban covers `tests/**` and `scripts/**` too: no byte, token, LOC, bundle, cassette-count or uncalibrated wall-clock ceilings as anti-bloat checks. Assert a structural invariant instead. The only non-budget limits allowed are hard external ones: the 22 KiB `AGENTS.md` and 45 KB / 800-line `read_file` truncation limits, Linux `ARG_MAX` and `sun_path`, and timing checks through the calibrated `checkPerfBudget` (`tests/helpers/perf-budget.ts`) or `checkShardBudget` (`tests/helpers/shard-cpu-budget.ts`). In `tests/**` and `scripts/**` the ban is enforced by `scripts/static-invariants/no-invented-test-script-caps.mts` (run by `node scripts/check-repo-invariants.mts`).
2. **A unit suffix is not a permit:** `scripts/check-no-arbitrary-caps.ts` still requires physical ceiling constants in `src/server/**` and `scripts/**` to carry a unit token (`_BYTES`, `_MS`, `_USD`, …; `PHYSICAL_UNIT_TOKENS`) or a `// kovo-cap: physical:<GUARD_ID>` annotation, but a `_BYTES` or `_MS` name only labels the unit. An anti-bloat ceiling with a unit name is still banned unless it guards one of the hard external limits in item 1.
3. **Emit truncation telemetry and fail fast:** whenever a physical ceiling truncates or bounds data, emit explicit truncation telemetry. Never erase errors with empty `catch {}` blocks or fall back to `{}` tool arguments — surface the exact provider, HTTP status, structured error code, and root cause on first failure (redacting secrets only).
4. **Human sign-off for any unavoidable cap:** proposing any new non-budget hard cap, count limit, LOC limit, or TTL hard-fail requires explicit human approval (never autonomous; see [`.agents/room-skills/room-manager/rules/human-only-decisions.md`](../room-skills/room-manager/rules/human-only-decisions.md)).
