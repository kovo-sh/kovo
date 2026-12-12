# Trunk-First Landing, Thin Cutover & 4-Lens Seam Audit

Planning spec: [`council-plan/SKILL.md`](../../council-plan/SKILL.md) · Full-speed wave dispatch: [`max-throughput/SKILL.md` §6](../../max-throughput/SKILL.md#6-anti-debt-waves-at-full-speed) · Flip gate & zero pipeline flags: [`.agents/rules/default-on-flip-gate.md`](../../../rules/default-on-flip-gate.md) · 4-rung verification ladder: [`.agents/rules/test-ladder.md`](../../../rules/test-ladder.md).

## Incremental zero-flag landing (default)

- Default to one of: **vertical capability slice** (one end-to-end feature per PR to `main`, zero flags, zero unwired exports); **monotonic shrinking ratchet** (PR 1 wires one caller plus a pending allowlist that only shrinks, PRs 2..N shrink it, the final PR deletes it); or **strangler port extraction**.
- Never plan horizontal multi-wave layer cutovers.
- An integration branch carries at most 4 streams and needs an explicit atomic-switch justification; the coordinator runs at most 2 cutovers at once.

## Aggressive all-at-once DAG & trunk-first landing

Partition strictly by hard DAG dependencies (never slow calendar phases), launch ALL disjoint streams simultaneously, auto-chain blockers, and declare `Landing: main | cutover` on every stream:

1. **`Landing: main` (default, ~80–90% of streams):** prep/refactors and wired vertical slices (producer + real caller on `main`) auto-merge straight to `main` by default via `kovo-dispatch.mjs` (opt out for staged or held branches with `--hold` / `"hold": true`; `pipelineFlags == []`, zero unwired files; never add default-OFF pipeline feature flags).
2. **`Landing: cutover` (thin `agents/c<N>-cutover` ONLY):** reserve strictly for final default-path swap + deleting replaced legacy dual paths in the same merge (never accumulate mega-branches). Immediately after the **first** compiling commit on `agents/c<N>-cutover`, run Layer 1+2 `scripts/verify-flip-gates.sh` AND the ~3m 4-lens seam audit in parallel so all fixes land in one batch.
3. **No Wave-2 runtime stubs:** Wave-2 implementation streams wire real host ports. Never leave a fail-closed `*_UNAVAILABLE` runtime stub behind for a later wave; if a port cannot be wired in Wave 2, gate it explicitly in Wave 0 instead.

## Cutover acceptance gates (before merging ON to `main`)

Before merging `agents/c<N>-cutover` unconditionally ON to `main` (with every legacy dual path deleted in the same merge; R3-05 + merged-tree `worker-gate.sh` still apply), ALL five must pass:

1. Real end-to-end loopback trace asserting every Seam-Edge counter `> 0`;
2. Layer 1+2 `scripts/verify-flip-gates.sh`;
3. Live warm-farm `0.0%` clean-twin FP run;
4. **Arena fairness gate:** read the `fairness:` block of `scripts/arena-race.ts` / `scripts/experiment-smoke.ts`; fix any `PREMATURE_NON_BUDGET_STOP` or `TARGET_LIVENESS_LOST` and re-run (`INCONCLUSIVE (FAIRNESS_VIOLATION: ...)` or non-empty `codes` is never a win);
5. `scripts/check-seam-reachability.ts` + shrink-only `scripts/pipeline-flags-baseline.json` green.

## Post-Wave 4-Lens Seam Audit Exit Gate

A milestone closes ONLY after one ~3m read-only `kovo-dispatch.mjs --dag` 4-lens audit passes all-`live` (`file:line` evidence per Edge ID; any `hollow`/`broken` edge or surviving legacy path routes back to its Owning Stream). Point the lenses at an unmerged cutover branch with `--audit-branch <ref>` (or per-job `"auditBranch"` in the `--dag`) instead of running research lenses on `main` ([`recipes.md`](../recipes.md)).

| Lens                                     | Model   | Checks                                                                                                  |
| :--------------------------------------- | :------ | :------------------------------------------------------------------------------------------------------ |
| 1. Tool / Schema / Prompt parity         | `opus`  | runtime ↔ JSON schema ↔ prompt/skill drift; `tests/sys-contract-canary.test.ts` coverage                |
| 2. Coordinator / State / Frontier wiring | `fable` | new state reaches coordinator & frontier; zero orphaned producers/consumers                             |
| 3. Discovery / Broker / Ledger wiring    | `opus`  | discovery output reaches broker & ledger; zero `{}` or silent-`catch` erasure                           |
| 4. Persistence / Parity / Dead-Paths     | `fable` | persisted to `kovo.sqlite`; `agentic` ⊇ `--no-llm` parity; unreachable primitives / legacy / flags gone |
