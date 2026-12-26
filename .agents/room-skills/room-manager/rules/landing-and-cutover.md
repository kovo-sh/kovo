# Trunk-First Landing, Thin Cutover & 4-Lens Seam Audit

Planning spec: [`council-plan/SKILL.md`](../../council-plan/SKILL.md) · Full-speed wave dispatch: [`max-throughput/SKILL.md` §6](../../max-throughput/SKILL.md#6-anti-debt-waves-at-full-speed) · Flip gate & zero pipeline flags: [`.agents/rules/default-on-flip-gate.md`](../../../rules/default-on-flip-gate.md) · 4-rung verification ladder: [`.agents/rules/test-ladder.md`](../../../rules/test-ladder.md).

## Incremental zero-flag landing (default)

- **Default: per-family vertical slices direct to `main`**, backed by a **shrinking legacy-caller ratchet** (PR 1 migrates one family and adds a pending legacy-caller allowlist that only shrinks; each later PR migrates one more family and shrinks it; the final PR deletes the allowlist and the legacy path). **Strangler port extraction** stays an option.
- Never plan horizontal multi-wave layer cutovers or shard one cutover into 3-wave micro-streams.
- **Coupled subsystems: one coarse Opus vertical PR.** When files share a contract and cannot land alone, run one Opus `implement` job in one worktree over 10–15 files (optimistic git concurrency; commit WIP every ~15m). Prefer it over an integration branch.
- **Direct to `main` by default:** disjoint vertical slices and independent unlocks land straight on `main`; the coalescing merge train already batches 2–4 disjoint PRs without a shared failure blast radius. Use `--target-branch agents/<int> --promote-main` only for a coupled cutover too large for one 10–15 file PR. Such an integration branch carries at most 4 streams and needs an explicit atomic-switch justification; the coordinator runs at most 2 cutovers at once.

## Fast migration playbook

- **Phase 0:** land missing shared adapters and plumbing first, so slices do not bounce with `no-commits`.
- **Phase 1:** files over 700 LOC go one per PR; batch 2–3 related 350–700 LOC siblings up to ~1,000 LOC per PR; order by open QA/recall P1s first. Kernel slices pass `--review-effort high` (DAG job field `reviewEffort`; the reviewer model stays pinned).
- **Phase 2:** batch 3–4 small sibling files (≤ 200 LOC each, ≤ 600 LOC total) per PR to cut fixed review and gate overhead.
- **Split kernel diffs:** land pure mechanical moves and adapters separately from tiny behavioral kernel diffs, so R3-05 reviews only the behavior.
- **Pipeline waves:** when 2+ remote workers go idle, dispatch the next wave without waiting for the current one to finish.
- **Generated ratchets:** baseline/ratchet JSONs in `scripts/` change only with scoped guard or parity tests, landed as companion artifacts (auto-admitted outside the lease; `scripts/lib/dispatch-lease-overrun.mts`).

## Aggressive all-at-once DAG & trunk-first landing

Partition strictly by hard DAG dependencies (never slow calendar phases), launch ALL disjoint streams simultaneously, auto-chain blockers, and declare `Landing: main | cutover` on every stream:

1. **`Landing: main` (default, ~80–90% of streams):** prep/refactors and wired vertical slices (producer + real caller on `main`) auto-merge straight to `main` by default via `kovo-dispatch.mjs` (`pipelineFlags == []`, zero unwired files; never add default-OFF pipeline feature flags).
2. **`Landing: cutover` (thin `agents/c<N>-cutover` ONLY):** reserve strictly for final default-path swap + deleting replaced legacy dual paths in the same merge (never accumulate mega-branches). Immediately after the **first** compiling commit on `agents/c<N>-cutover`, run Layer 1+2 `scripts/verify-flip-gates.sh` AND the ~3m 4-lens seam audit in parallel so all fixes land in one batch.
3. **No Wave-2 runtime stubs:** Wave-2 implementation streams wire real host ports. Never leave a fail-closed `*_UNAVAILABLE` runtime stub behind for a later wave; if a port cannot be wired in Wave 2, gate it explicitly in Wave 0 instead.

## Cutover acceptance gates (before merging ON to `main`)

Before merging `agents/c<N>-cutover` unconditionally ON to `main` (with every legacy dual path deleted in the same merge; R3-05 + merged-tree `worker-gate.sh` still apply), ALL five must pass:

1. Real end-to-end loopback trace asserting every Seam-Edge counter `> 0`;
2. Layer 1+2 `scripts/verify-flip-gates.sh`;
3. Live warm-farm `0.0%` clean-twin FP run;
4. **Arena fairness gate:** read the `fairness:` block of `scripts/arena-race.ts` / `scripts/experiment-smoke.ts`; fix any `PREMATURE_NON_BUDGET_STOP` or `TARGET_LIVENESS_LOST` and re-run (`INCONCLUSIVE (FAIRNESS_VIOLATION: ...)` or non-empty `codes` is never a win);
5. `scripts/check-seam-reachability.ts` + shrink-only `scripts/pipeline-flags-baseline.json` green.

**Proving and broker cutovers** also need, before `ACCEPTED` sign-off: a net-negative diff on the superseded legacy choreography files, and an unmocked loopback test where a minimal agent script auto-discharges the proof at `0%` clean-twin FP.

## Post-Wave 4-Lens Seam Audit Exit Gate

A milestone closes ONLY after one ~3m read-only `kovo-dispatch.mjs --dag` 4-lens audit passes all-`live` (`file:line` evidence per Edge ID; any `hollow`/`broken` edge or surviving legacy path routes back to its Owning Stream). Point the lenses at an unmerged cutover branch with `--audit-branch <ref>` (or per-job `"auditBranch"` in the `--dag`) (local only; where `local` is parked, use `--pool remote` and `--attach` the branch diff) instead of running research lenses on `main` ([`recipes.md`](../recipes.md)).

| Lens                                     | Model   | Checks                                                                                                  |
| :--------------------------------------- | :------ | :------------------------------------------------------------------------------------------------------ |
| 1. Tool / Schema / Prompt parity         | `opus`  | runtime ↔ JSON schema ↔ prompt/skill drift; `tests/sys-contract-canary.test.ts` coverage                |
| 2. Coordinator / State / Frontier wiring | `fable` | new state reaches coordinator & frontier; zero orphaned producers/consumers                             |
| 3. Discovery / Broker / Ledger wiring    | `opus`  | discovery output reaches broker & ledger; zero `{}` or silent-`catch` erasure                           |
| 4. Persistence / Parity / Dead-Paths     | `fable` | persisted to `kovo.sqlite`; `agentic` ⊇ `--no-llm` parity; unreachable primitives / legacy / flags gone |

## Origin-room sign-off (milestone close-out)

- **Never blocks per-PR merges.** It applies only when a delegated milestone, blueprint or cutover closes.
- **Sign-off ledger:** every design-jam handoff names its origin room and milestone on the work it starts (`kovo-dispatch.mjs --origin-room <slug> --milestone-id <id>`, `"originRoom"` / `"milestoneId"` on a `--dag` job or manifest, or `--origin-room` on a `scripts/coord-backlog.mts` item). That registers a pending sign-off in `~/.config/kovo/pending-signoffs.jsonl`, which turns `SIGNOFF_DUE` when the work lands. After the origin room replies `ACCEPTED`, `@coordinator` clears it with `node scripts/pending-signoffs.mts accept --room <slug> --milestone <id>`.
- **Executing room:** never declare the work 100% complete. Send the originating room `<pino-msg to="<origin>" kind="signoff">` listing the merged SHAs.
- **Originating room:** run a deep read-only audit against live `main` (one dispatched Opus research pass). Check every locked decision; that replaced legacy paths are deleted; that no new unwired waiver was added to `scripts/unwired-baseline.json`; the live rendered artifacts agents see (the rendered `kovo.d.ts`, prompts); that false-positive pins build and actually exercise their guard (non-vacuous); that every new kernel oracle or wire-codec/egress PR has an unmocked `CodingProveHost` → live egress → seal → kernel test ([`test-ladder.md`](../../../rules/test-ladder.md) Rung 1) and no new mock of an internal seam (same file, no internal mocks); and the live runtime and declared surfaces, docs, tests, and worker commit notes for silent deferrals.
- **Reply:** `ACCEPTED` closes the handoff; `GAPS FOUND` lists each missing item for follow-up work. The milestone stays open until `ACCEPTED`.
- **After `ACCEPTED`:** a council that changed recall code gets an automatic recall audit ([proactive reflex #27](proactive-reflexes.md)); no room starts or cards it. Any sign-off left open for that council holds it back.

## Perf sign-off (performance landings)

- **When:** a dev, test, pre-enqueue, merge-train or scan performance stream lands on `main`.
- **Shipping room** (`@coordinator` or the room that shipped it): send `<pino-msg to="perf-velocity-ops" kind="signoff">` with the merged SHAs and the expected live metric changes (for example cache hit rate, wall-clock p50/p90, CPU-seconds, shard balance).
- **`@perf-velocity-ops`:** check each expected change against live fleet telemetry and reply `ACCEPTED`, `GAPS FOUND` listing each metric that missed, or `TOO FEW SAMPLES` (under about 20 events since the landing).
