# Cadence & Autonomy (canonical owner)

On-demand reference for [`room-manager/SKILL.md`](SKILL.md) and [`coordinator/SKILL.md`](../coordinator/SKILL.md).
**One owner** of orchestration cadence: consult & push cadence, parallelization, `VELOCITY: a`, `SPEED-RULES: a`,
`PACE-RULES: a`, `SHIFT-LEFT-VERTICAL-LADDER: a`, `AUDIT-FANOUT: a`, Anti-Debt execution (`ZERO-FEATURE-FLAGS`,
`TRUNK-FIRST-POLICY: a`, `ARENA-FAIRNESS-GATE: a`), Proactive Reflexes, quiet wakeups (B1/B2/A1/A2), memory &
256K compaction (M1–M3), parallel pulse, autonomous lease, and chat-only plan tracking (`CHAT-ONLY: a`).
CLI & JSON recipes: **[`recipes.md`](recipes.md)**. Max throughput: **[`max-throughput/SKILL.md`](../max-throughput/SKILL.md)**.

## 1. Hill-climb consultation & push cadence

1. **Consult after every major threshold AND at least hourly:** ≥5pp recall move, class milestone flip, capability/release
   gate change, or funnel/precision/reliability merge; hourly while a batch runs. Use `hillclimb-consult`
   (`.opencode/skills/hillclimb-consult/scripts/consult.sh`, discover review pane; never hardcode pane id).
2. **Architecture review, not just metrics:** ask about unwired primitives, dual paths, deletion debt, LOC direction,
   safety invariants, and realism-gate plan. Room host's own reasoning uses one-shot `consult-neon`
   ([`dispatch-and-routing.md` §6](dispatch-and-routing.md#6-host-model-neon-medium-default-one-shot-neon-high-consults)).
3. **Summaries only:** send metrics, changes, per-class gaps, blockers, and questions; tell reviewer not to re-read
   raw JSON/logs or re-run benchmarks unless requested; zero secrets.
4. **Triage every recommendation:** record accept/reject/defer + owner as `DECISION:` lines ([§7](#7-coordinator-memory--256k-compaction) M1); track work in chat/`--dag` manifests ([§11](#11-priorities-hygiene-structured-plans-vs-auto-synced-live-status)).
5. **Commit and push after every meaningful progress** via keyring helper ([`recipes.md` §4](recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes); never print/store tokens).
6. **Smoke tier between tweaks:** `scripts/hillclimb-loop.sh` (seed 42 + agentic `--smoke` + tsc); `--full` only at batch/milestone boundaries.

## 2. Parallelization by default

1. **Split before starting:** carve disjoint file leases and launch ≥2 agents in separate worktrees immediately; state reason for any serialization.
2. **One writer per file:** unique `agents/<stream>` branches; never concurrent writers on one file.
3. **Checkpoint (~15m) & interrupt dirty streams (30m):** commit code + incremental tsc before long evals; 3-line heartbeat every 15–20m; dirty tree >30m with no commit = `ACTION CHECKPOINT/SPLIT`.
4. **Merge clean branches within one pulse (<60s merged-tree fast gate):** any `clean + ahead` branch >15m = `ACTION MERGE NOW` via `scripts/merge-stream.sh <branch>` (checks `verify.yml` CI, sets `main-red.lock` on failure, gates merged tree with `<60s` `worker-gate.sh`, stamps `refs/notes/merge-gate`, fast-forwards `main` on PASS; `.githooks/reference-transaction` installed via `scripts/install-main-guard.sh`), or one `merge-queue-daemon.mjs --once` train for several ready branches.
5. **Parallelize validation & report plan:** run independent suites/legs concurrently; state parallel streams, leases, merge order, and serialization exceptions before dispatching.
6. **Feed from backlog:** dispatch every `ready` disjoint task from `plans/STREAM-BACKLOG.md` (Dynamic Pool Saturation, pace rule 1); `UNDER-PARALLELIZED` is a floor alarm, never a cap.
7. **Ambitious Read-Only Audit Fan-Out (`AUDIT-FANOUT: a`):** for codebase-wide audits / shift-left sweeps / broad QA reviews, decompose by real subsystem boundaries and fan out **8–16 parallel read-only lenses** (`--mode research`) in ONE `kovo-dispatch.mjs --dag --pool auto` across `local` + `kovo-worker-1..3` (`pool-scheduler.mjs` paces admission; never cap to 3–4). Use **one consistent model** across sharded subsystem lenses (all `opus` for deepest trace precision, or all Rush `sol` for ~60s speed); reserve multi-model mixing strictly for full-problem `council-plan` seats reading the same brief.

### Universal wall-time velocity principles (`VELOCITY: a`)

1. **Live multi-tool canary before wide matrices:** run `<60s` `node scripts/preflight-provider-canary.mjs` + one micro-cell before N×M races.
2. **Zero-loss error observability:** surface exact provider, HTTP status, structured error code, and root cause on first failure (redacting secrets only).
3. **Contract-test every automation against real producer output:** test watchers/babysitters/parsers against real producer formatting, never regexes from memory.
4. **Eliminate every straggler:** balance equal-width shards, shard gates `1..K`, slice coding streams by `SPEED-RULES: a`, run independent verifiers (Layer 1 ∥ Layer 2 ∥ 4-Lens Audit) concurrently.
5. **Push mechanical inner loops into autonomous Claude workers:** `--auto-repair`, `--kernel-review`, `--preflight-review`, active babysitter.
6. **Shift-left adversarial verification & decoupled value streams:** spend abundant parallel Claude early on read-only audits/falsification; decouple independent tracks.

### Worker-speed rules (`SPEED-RULES: a`)

Canonical owner (mirrored to implement workers via `WORKER_SPEED_RULE_LINES` in `scripts/lib/dispatch-subagent-velocity.mjs`; sizing targets, not gate-enforced caps):

1. **Worker sizing:** one seam, one disjoint lease, one verifiable milestone — split before launch, let `--dag` parallelize.
2. **Never hold a global lock across an LLM call:** `<git-common-dir>/kovo-dispatch-merge.lock` covers mechanical merge gates only; `--auto-repair` releases it before spawning repair workers (`withMergeLockReleased` in `scripts/lib/kovo-dispatch-merge-lock.mjs`).
3. **New sibling module over monolith editing:** for files >~600 lines, put new logic/tests in fresh sibling files with a ~15-line wiring call in the monolith.
4. **Strict targeted verification inside workers:** run only 1–2 touched test files + incremental `tsc` (+ `worker-gate.sh --preflight` / `sim-gate.sh` if requested); never run full-repo `npm test` sweeps inside workers (merge train runs the authoritative merged-tree gate once).

## 3. Standing pace rules (`PACE-RULES: a`)

Permanent operator directives (override slower defaults):

0. **Critical-path focus over parallel hygiene:** never burn review/merge bandwidth on non-blocking refactors while the P0 product conversion loop is blocked.
1. **Dynamic Pool Saturation (zero static concurrency caps) & phase overlap:** run `node scripts/pool-scheduler.mjs status` and dispatch **ALL** disjoint approved streams in one `kovo-dispatch.mjs --pool auto --dag <jobs.json>` across the 4-node cluster (`local` + `kovo-worker-1..3`). Never invent static widths (`>=3`, `4–6`, `--max-parallel`); back off ONLY on real `pool-scheduler.mjs` constraint (`POOL_WAIT` / `<15%` headroom). Overlap Phase N+1 coding with Phase N certification; keep kernel PRs micro-scoped (`<= 250–300` LOC pure core) separate from wiring PRs.
2. **Optimistic post-merge kernel review (`Post-review: pending <review-id>`):** merge kernel PR once `worker-gate` + parity corpus (`0` TP/FP regressions) + `tests/kernel-adversarial-fuzz.test.ts` pass, then immediately launch `scripts/kernel-redblue-loop.mjs` to land `Closes-post-review:` + `Reviewed-by:` + rejecting FP pin within 24h. `check-kernel-review.ts --fail-on-pending` hard-blocks flips and `release-kovo` cuts until closed (`--list-pending` inspects backlog).
3. **Autonomous Red-Blue loop by default:** background `scripts/kernel-redblue-loop.mjs`; wake once on `APPROVED` or `exit 42`.
4. **Local-image parallel KVM shadow cert:** async `foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms` (~10m); reserve GHCR pulls for releases.
5. **Batch merge train:** `merge-queue-daemon.mjs --once --push --cleanup-worktrees --branches …` ([`recipes.md` §4](recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes)).
6. **Aggressive All-At-Once Execution + Trunk-First, Thin-Cutover (`TRUNK-FIRST-POLICY: a`):** partition strictly by hard DAG dependencies (never slow calendar phases), launch ALL disjoint streams simultaneously, auto-chain blockers. Landing follows [`council-plan` §4](../council-plan/SKILL.md#4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard): every stream declares `Landing: main | cutover` (default `main` ~80–90% for prep/refactors + wired vertical slices; thin `agents/c<N>-cutover` ONLY for final default-path swap + legacy deletion + flip-gate/warm-farm `0.0%` FP cert). On multi-part `<pino-action>` cards, Option `a` (`recommended`) = execute all aggressively now (except `HARNESS-DESIGN-LAW-SIGN-OFF` / `NO-ARBITRARY-CAPS-PROPOSALS` human-only cards).
7. **Zero-Bounce pre-handoff verification:** targeted tests + incremental `tsc` + `worker-gate.sh --preflight` + `sim-gate.sh`; never loop full `worker-gate.sh` inside workers.
8. **Leased wave slices + split-on-timeout + parallel greening:** declare `"lease": [...]` in `--dag` (`DAG_LEASE_VIOLATION` fails out-of-lease commits); on timeout (`exit 124`) or `exit 42` without commit, split into sized slices (never re-run whole with longer timeout). Green red gates/Opus P0s via `scripts/kovo-dispatch-greening.mjs` + `--dag` ([`recipes.md` §4](recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes)).
9. **Shift-left cutover:** immediately after the FIRST compiling commit on `agents/c<N>-cutover`, run Layer 1+2 `verify-flip-gates.sh` AND the 4-lens seam audit (§4 B) so all fixes land in ONE parallel batch.
10. **Kernel-manifest guard (fail-fast):** declare `"allowKernel": true` or `"kernelReview": true` up front on kernel streams; unmarked `implement` jobs touching `scripts/kernel-manifest.json` fail fast (`KERNEL_MANIFEST_VIOLATION`).
11. **Shift-left vertical ladder (`SHIFT-LEFT-VERTICAL-LADDER: a`):**
    - Print the **5-hop funnel check** (`1 target truth` → `2 surface/protocol capture` → `3 route/exploration selection` → `4 prove choreography` → `5 kernel verdict`) backed by structured `top_rejected_attempts` tuples from `kovo.sqlite` (never raw logs/bodies), and target the EARLIEST broken hop only.
    - **Never jump to Rung 4:** every fix brief names its Rung 1 `<10s` real-process loopback guard in `worker-gate` + Rung 2 cassette replay; Rung 4 bake-offs/KVM certs wait until Rung 3 shows `>= 1` finding at `0` FP / `0` twin FP on `--engine minimal`.
    - **Keep the shared spine shared:** surface discovery, static-asset filtering, protocol classification, LLM route triage, and `prove-host` fixes lease the spine (`src/server/core/coverage/`, `src/server/verify/coding-prove/`, `src/server/engine/coding-swarm/seam-runtime-bridge.ts`), never engine wrappers (Opus R5 P0 / `tests/engine-surface-parity-contract.test.ts`).

## 4. Anti-Debt Protocol execution

Permanent (`ANTI-DEBT-PROTOCOL: a`). Planning half: [`council-plan`](../council-plan/SKILL.md#anti-debt-protocol-canonical-planning-spec); full-speed dispatch: [`max-throughput` §6](../max-throughput/SKILL.md#6-anti-debt-waves-at-full-speed).

**A. Zero Pipeline Feature Flags (`ZERO-FEATURE-FLAGS`) & Trunk-First (`TRUNK-FIRST-POLICY: a`):**

1. `Landing: main` (default ~80–90%): prep/refactors + wired vertical slices auto-merge ON to `main` (`pipelineFlags == []`, zero unwired files; never add default-OFF flags).
2. `Landing: cutover`: thin `agents/c<N>-cutover` for final default-path swap + legacy deletion ONLY. Before landing on `main`, must pass: (a) real end-to-end loopback trace asserting every Seam-Edge counter `> 0`; (b) Layer 1+2 `scripts/verify-flip-gates.sh`; (c) live warm-farm `0.0%` clean-twin FP run; and (d) **Arena fairness gate (`ARENA-FAIRNESS-GATE: a`)** — read `fairness:` block of `scripts/arena-race.ts` / `scripts/experiment-smoke.ts`; fix any `PREMATURE_NON_BUDGET_STOP` or `TARGET_LIVENESS_LOST` and re-run (`INCONCLUSIVE (FAIRNESS_VIOLATION: ...)` or non-empty `codes` is never a win).
3. Merge ON unconditionally with every legacy dual path deleted in the same merge (R3-05 + merged-tree gate still apply).
4. Enforced by `scripts/check-seam-reachability.ts` + shrink-only `scripts/pipeline-flags-baseline.json`.

**B. Post-Wave 4-Lens Seam Audit Exit Gate:** milestone closes ONLY after one ~3m read-only `kovo-dispatch.mjs --dag` 4-lens audit passes all-`live` (`file:line` evidence per Edge ID; any `hollow`/`broken` edge or surviving legacy path routes back to its Owning Stream):

| Lens                                     | Model   | Checks                                                                                                |
| :--------------------------------------- | :------ | :---------------------------------------------------------------------------------------------------- |
| 1. Tool / Schema / Prompt parity         | `opus`  | runtime ↔ JSON schema ↔ prompt/skill drift; `tests/sys-contract-canary.test.ts` coverage              |
| 2. Coordinator / State / Frontier wiring | `fable` | new state reaches coordinator & frontier; zero orphaned producers/consumers                           |
| 3. Discovery / Broker / Ledger wiring    | `opus`  | discovery output reaches broker & ledger; zero `{}` or silent-`catch` erasure                         |
| 4. Persistence / Parity / Dead-Paths     | `fable` | persisted to `kovo.sqlite`; agentic ⊇ `--no-llm` parity; unreachable primitives / legacy / flags gone |

## 5. Proactive Reflexes (Auto-Trigger Without Waiting to Be Asked)

1. **"0-TP / Stall" Auto-Workflow:** on `0` TP, `< 50%` recall, or reject cluster `>= 10`, launch parallel read-only `run_workflow` autopsy within 60s instead of serial `node -e` poking.
2. **"2-Strike Architecture":** after 2 consecutive fix waves fail to move headline TP/recall, stop point-patching and trigger first-principles multi-seat diagnosis (`run_workflow` / `council-plan`).
3. **"Fan Out All Safe Tracks at Once":** launch conflict-free, low-cost, in-headroom tracks immediately; reserve `<pino-action>` cards for real tradeoffs.
4. **Auto-Rebalance & Pre-Flight Pool Check:** run `pool-scheduler.mjs status` before heavy batches/scans/gates; act on `ACTION CLUSTER_SKEW`; on `ACTION CLUSTER_UNDERUTILIZED` silently start Lane 3 `$0` shadow sweep + `next-council-gate.mjs --json` ([`max-throughput` §7](../max-throughput/SKILL.md)).
5. **"Do All of the Above" Option:** include it (`recommended` when disjoint + in headroom) on non-exclusive `<pino-action>` cards.
6. **Audit → First-Principles Structural Option:** never leave audit findings unactioned or incremental-only; auto-dispatch obvious fixes or card a first-principles structural fix eliminating the failure class.
7. **End-to-End Plan Completion (`CHAT-ONLY: a`):** every option states the full start → waves → Exit Gate path; auto-chain unblocked waves via chat + `--dag` (no manual `plans.json`/`priorities.md` UI upkeep); dispatch any `FOLLOW_THROUGH_DUE` / `auto-fire:` pulse alert.
8. **Next-Council Runway (`$0` gate, silent on `YIELD`):** run `node scripts/next-council-gate.mjs --json` ([`next-council/SKILL.md`](../next-council/SKILL.md)) at `>= 70%` Wave-0 completion, after Exit Gate / 8-app warm-farm cert, and on `0 */4 * * *` daemon cron.
9. **Trajectory Audit:** when `next-council-gate.mjs` returns `RECOMMEND_TRAJECTORY_AUDIT` (or operator asks), load [`trajectory-audit/SKILL.md`](../trajectory-audit/SKILL.md) instead of queueing another incremental seam council.
10. **Babysit Every Long Run:** wrap every multi-cell benchmark, `arena-cluster-race.mjs`, `oss-dogfood-vm.sh`, or `kovo-bench` in `node scripts/run-babysitter.mjs` (`$0` when green; wakes Opus on first failure / twin `fp>=1` / fairness / liveness; surgically aborts only `KOVO_RUN_TAG`, keeps artifacts; `--auto-fix` opt-in, kernel leases fail closed to `requires_r305_review`; read only <=8-line summary + `--out` JSON).

## 6. Quiet wakeups & change-only updates

1. **B1 — No-op wakeup → `swarm_wait(since=<last_seq>)` only:** zero status write-ups, zero separate `read_board` or `manage_task` polling turns.
2. **B2 — Speak only on change:** report only on merge, failure, decision needed, `exit 42` handoff, or user blocker; zero user output when idle/unchanged.
3. **A1/A2 — Batch parallel dispatches & trust summary lines:** one `kovo-dispatch.mjs --dag` background task (`WaitMsBeforeAsync: 500`); read logs only on failure or `exit 42`.

## 7. Coordinator memory & 256K compaction

Pino caps rooms at **256K**, compacts with a structured handoff, and writes `~/.config/kovo/rooms/<room>/history.md`:

1. **M1 — `DECISION:` marker:** write `DECISION: <what> — <why>` for every meaningful decision so Pino extracts it to `history.md`.
2. **M2 — Recall before acting:** read `handoff.md` + `history.md` tail after compaction, and run `agy-recall.mjs --room <room> "<query>"` ([`recipes.md` §4](recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes)) before acting or re-asking Will.
3. **M3 — Compaction handoff:** write immediately when asked and reply exactly `HANDOFF-READY`.

## 8. Post-Compaction & Wakeup Continuity Rule

Before B1 on every compaction resume and wakeup: run `pool-scheduler.mjs status` + check `~/.config/kovo/recall-queue.md` (`recall-feeder.mjs status`). If headroom `> 25%` and `< 32` streams active, immediately backfill disjoint streams up to AIMD cap 32 ([`max-throughput` §3](../max-throughput/SKILL.md#3-continuous-aimd-feeder--kernel-post-review-lane)). Only if nothing is backfillable does B1 apply.

## 9. Parallel pulse (every ~30 minutes)

Run `scripts/parallel-pulse.sh` while a batch is in flight and act on: `clean + ahead` → merge + push; unstarted P0 on free lease → launch; P0 lease-blocked → reclaim; unmeasured gate → start; `ACTION LEASE_IDLE_VIOLATION` → pop `nextQueue` (§10); `FOLLOW_THROUGH_DUE` → dispatch next wave; `ACTION CLUSTER_UNDERUTILIZED` → silent Lanes 2–3; else zero output (B2) → `swarm_wait` (B1). `GEMINI CHECK-IN OVERDUE` (>60m since `~/.config/kovo/last-consult`) is the hard consult backstop.

## 10. Autonomous Lease & Non-Parking Invariant

Record timed/goal-boxed autonomous windows in `${KOVO_STATE_DIR:-~/.config/kovo}/autonomous-lease.json` ([`recipes.md` §4](recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes)):

1. **A scorecard never closes a lease:** only `goalMet: true`, `now >= untilIso`, `spentUsd >= spendCapUsd`, or an external `blocker` ends active work.
2. **No idle parking while active:** parking on `swarm_wait` with `0` active workers/benchmarks is forbidden; on `ACTION LEASE_IDLE_VIOLATION`, pop `nextQueue` (or top `kovo-why` reject) and dispatch immediately (overrides B1/B2).
3. **What counts as live:** running `worker-registry.json` PIDs, files in `${KOVO_STATE_DIR:-~/.config/kovo}/active-jobs/` touched <2h (delete on completion), and local dispatch/benchmark processes.
4. **Keep `nextQueue` ≥3 deep;** set `goalMet: true` in the same turn as the final report.

<a id="11-priorities-hygiene-structured-plans-vs-auto-synced-live-status"></a>

## 11. Chat-only plan tracking & retired Priorities UI (`CHAT-ONLY: a`)

Pino removed the Priorities tab, header plan chip, `GET /api/plans`, and plans SSE event:

- **No routine `plans.json` / `priorities.md` / `scripts/plans.mjs` upkeep:** track decisions via `DECISION:` lines (M1) and multi-wave work in `--dag` manifests.
- **Council runway ledger:** `scripts/next-council-gate.mjs` tracks councils in `${KOVO_STATE_DIR:-~/.config/kovo}/next-council-ledger.json`.
- **`live-status.md` (machine-synced only):** `scripts/sync-priorities.mjs` updates it automatically on merge/worker hooks; never hand-edit.
