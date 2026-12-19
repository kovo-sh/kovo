---
trigger: glob
globs:
  - 'src/server/**'
  - 'scripts/**'
description: 'No invented numeric caps: only operator budgets and registered OOM/DoS ceilings in run-safety-budgets.ts.'
---

# Runtime Caps, Ceilings & Error Surfacing

1. **Operator budgets and registered physical ceilings only:** keep hard runtime limits strictly to operator USD/request/wall-clock budgets and physical OOM/DoS ceilings registered in `src/server/run-safety-budgets.ts`. Never invent arbitrary turn, count, retry, LOC, or TTL caps — prefer structural invariants and informational telemetry.
2. **Enforced by `scripts/check-no-arbitrary-caps.ts`:** every new physical ceiling constant in code or check scripts must include a unit token (`_BYTES`, `_MS`, `_USD`, …; `PHYSICAL_UNIT_TOKENS`) or a `// kovo-cap: physical:<GUARD_ID>` annotation.
3. **Emit truncation telemetry and fail fast:** whenever a physical ceiling truncates or bounds data, emit explicit truncation telemetry. Never erase errors with empty `catch {}` blocks or fall back to `{}` tool arguments — surface the exact provider, HTTP status, structured error code, and root cause on first failure (redacting secrets only).
4. **Human sign-off for any unavoidable cap:** proposing any new non-budget hard cap, count limit, LOC limit, or TTL hard-fail requires explicit human approval (never autonomous; see [`.agents/room-skills/room-manager/rules/human-only-decisions.md`](../room-skills/room-manager/rules/human-only-decisions.md)).
