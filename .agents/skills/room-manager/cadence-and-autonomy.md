# Cadence & Autonomy (canonical owner)

On-demand reference for [`room-manager/SKILL.md`](SKILL.md) and
[`coordinator/SKILL.md`](../coordinator/SKILL.md). This file is the **one owner** of the orchestration cadence
that binds the room host / coordinator running a multi-stream batch: consult & push cadence, parallelization,
standing pace rules, the Anti-Debt execution lifecycle, Proactive Reflexes, quiet wakeups, memory & compaction,
the parallel pulse, the autonomous lease, and priorities hygiene. These rules moved out of `AGENTS.md` (which
`agy` truncates near ~24 KB; `scripts/check-agents-md-size.ts` caps it at 22 KB); workers only see the short
_Room orchestration & multi-stream rules_ pointer in `AGENTS.md`.

**Max throughput:** when the operator asks to go faster, parallelize, or offload compute, load [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) (remote compute pool, 20× inner loop, Continuous AIMD Feeder).

## 1. Hill-climb consultation & push cadence

1. **Consult after every major threshold AND at least hourly.** Thresholds: a recall move of ≥5 percentage points on any suite, a class milestone flip, a capability/release gate status change, or a merged stream that changes the funnel, precision, or worker reliability. While a batch is in flight, also check in at least once an hour even without a threshold. Load the `hillclimb-consult` skill and use its helper (`.opencode/skills/hillclimb-consult/scripts/consult.sh`), targeting the operator's `agy` review pane (discover it; never hardcode a pane id).
2. **Ask for an architecture review, not just metrics.** Each hourly check-in must ask whether the design is still sound: unwired primitives accumulating beside live code, dual paths, default-flip/deletion debt, LOC direction, safety invariants, and the realism-gate plan. Give the reviewer current metrics, what merged, what is unwired, and specific questions. The room host's own architecture reasoning for this review runs as a one-shot Neon High consult ([`dispatch-and-routing.md` §6](dispatch-and-routing.md#6-host-model-neon-medium-default-one-shot-neon-high-consults)), never by switching the host to High.
3. **The reviewer gets summaries, not raw data.** Send current metrics, what changed, per-class gaps, blockers, and specific questions. Explicitly state: do not re-read raw benchmark JSON/logs and do not re-run benchmarks unless the operator asks for a fresh independent measurement. Never include secrets.
4. **Triage every recommendation.** Record accept/reject/defer with a reason and an owner stream as one `DECISION:` line each ([§7](#7-coordinator-memory--256k-compaction) M1); accepted multi-step work becomes a plan via `node scripts/plans.mjs add` ([§11](#11-priorities-hygiene-structured-plans-vs-auto-synced-live-status)).
5. **Commit and push after every meaningful progress.** This includes a benchmark metric change, a merged stream, a gate result, or a substantive fix. Use the keyring credential helper and never print or store the token:

   ```bash
   git -c credential.helper='!gh auth git-credential' push origin main
   ```

6. **Iterate with the smoke tier, not full matrices.** Use `scripts/hillclimb-loop.sh` (realistic seed 42 + agentic `--smoke` + typecheck, in parallel) between tweaks; run `--full` only once per batch or at milestones. Batch 3–5 related fixes before validating.

## 2. Parallelization by default

1. **Split before starting.** Enumerate the files a task touches and carve them into disjoint leases. If there are **two or more independent sets, launch two or more agents in separate worktrees immediately**. Serial execution is allowed only when edits share a file or a hard dependency exists — and the coordinator must state the reason.
2. **One writer per file.** Use unique branches (`agents/<stream>`). Two streams must never edit the same file; if they must, split the file by section or serialize with an explicit handoff.
3. **Checkpoint, don't run silent (enforced).** Every stream commits a WIP checkpoint within ~15 minutes or at each milestone. Commit code + incremental typecheck first, then run long evals from committed code, posting a 3-line heartbeat every 15–20 minutes (SHA, step, partial metric). Any stream silent >25–30 minutes with a dirty tree is interrupted to checkpoint or split. A long-running stream with no commit is a process bug, not progress.
4. **Merge as streams finish.** Do not batch merges behind the slowest stream; integrate completed streams through `scripts/merge-stream.sh <branch>` — or, for several ready branches, one `merge-queue-daemon.mjs --once` merge train (pace rule 5) — and re-run the smoke floor.
5. **Parallelize validation too.** Independent suites and benchmark legs (dev, held-out, agentic) run concurrently with isolated dirs. Use the smoke tier between tweaks; full matrices/gates only at batch boundaries.
6. **Report the plan.** Before dispatching, state the parallel streams, their file leases, the merge order, and any serialization exception.
7. **Feed the swarm from the backlog.** Keep `plans/STREAM-BACKLOG.md` current and dispatch **every** `ready` task with a free disjoint lease (Dynamic Pool Saturation, pace rule 1) — no static stream floor or cap. Size each stream by the [worker-sizing rule](#worker-speed-rules-speed-rules-a). The pulse's **UNDER-PARALLELIZED** warning is a floor alarm, never a target.
8. **Merge clean branches within one pulse via the merged-tree fast gate (<60s).** Any `clean + ahead` branch older than ~15 minutes is an **ACTION MERGE NOW**, not a later batch. Every branch — including docs/tests/bench-only branches — merges through `scripts/merge-stream.sh <branch>`, which checks latest `verify.yml` CI status on `main` (auto-setting `${KOVO_GATE_STATE_DIR:-$HOME/.config/kovo}/main-red.lock` if CI concluded `failure`), merges onto a temporary worktree, runs the fast `<60s` `scripts/worker-gate.sh` on the merged tree (typecheck + `check-v8-contamination.ts` + `check-contract-change.ts` + `check-unwired.ts` + hermetic fast suites; never slow Playwright/Docker/dogfood suites), stamps `refs/notes/merge-gate` (`merge-gate: PASS <digest> <tree-sha>`) onto `MERGED_SHA`, fast-forwards `main` only on PASS, and refuses merges while `main-red.lock` exists (clear via `--clear-red-lock` only after verifying green). Install the local main-ref guard via `scripts/install-main-guard.sh` (`.githooks/reference-transaction` refuses direct `refs/heads/main` updates without a valid `refs/notes/merge-gate` note; emergency `KOVO_MAIN_GUARD_OVERRIDE=1` appends an audit entry to `main-guard-overrides.log`).
9. **Interrupt dirty streams at 30 minutes.** A dirty tree with no commit for 30 minutes is an **ACTION CHECKPOINT/SPLIT**; park or split it rather than waiting.
10. **Ambitious Read-Only Audit Fan-Out (`AUDIT-FANOUT: a`).** For a codebase-wide audit, shift-left discovery sweep, or broad QA review, decompose by **real subsystem / failure-surface boundaries** — never default to an arbitrary small number like 3 or 4 lenses.
    - Fan out **8–16 parallel read-only lenses** (`--mode research`) in ONE `kovo-dispatch.mjs --dag --pool auto` across all cluster nodes (`local` + `kovo-worker-1..3`); `pool-scheduler.mjs` paces admission (zero artificial low lens caps).
    - Use **one consistent model** across sharded subsystem lenses (all Claude `opus` for deepest trace precision, or all Rush `sol` for ~60s speed); never mix models across _different_ subsystems where no cross-model triangulation happens. Reserve multi-model mixing strictly for full-problem `council-plan` seats reading the exact same brief.

Read-only audits, compatibility analysis, docs, and verifier-only changes are usually parallelizable even when the main engine is busy — use them.

### Universal wall-time velocity principles (`VELOCITY: a`)

1. **Live multi-tool canary before any wide matrix.** Before fanning out an N-app × M-engine race, run the <60s live canary `node scripts/preflight-provider-canary.mjs` (every enabled profile in parallel through the production Responses/Chat wire serializer, one `[fc1, out1, fc2, out2]` multi-tool turn) plus one micro-cell, so wire/provider/adapter bugs die in 60s instead of 15m.
2. **Zero-loss error observability at every boundary.** Every LLM adapter, broker, worker engine, and wrapper surfaces the exact provider, HTTP status, structured error code, and root cause on the first failure — never discard error bodies (beyond secret redaction) or mask fatal errors.
3. **Contract-test every automation against real producer output.** Every watcher, babysitter, and parser is contract-tested against the actual output the real producer emits (e.g. `tests/run-babysitter.test.ts` reads `foundry/scripts/arena-cluster-race.mjs`'s `cell-done` formatter), never against regexes written from memory.
4. **Eliminate every straggler.** Balance equal-width shards (1 unit per node), shard gates `1..K`, slice coding streams by the [worker-sizing rule](#worker-speed-rules-speed-rules-a), and run independent verifiers (Layer 1 ∥ Layer 2 ∥ 4-Lens Audit) concurrently.
5. **Push mechanical inner loops into autonomous Claude Code workers.** The coordinator owns DAG topology and strategy; mechanical repair loops (`--auto-repair`, `--kernel-review`, `--preflight-review`, active babysitter) run inside autonomous Claude workers.
6. **Shift-left adversarial verification & decoupled value streams.** Spend abundant parallel Claude early on read-only audits, reviews, and falsification; decouple independent value streams so unrelated work never blocks a high-signal measurement.

### Worker-speed rules (`SPEED-RULES: a`)

Canonical owner; every implement worker also sees them in the auto-injected Worker Velocity preamble (`WORKER_SPEED_RULE_LINES` in `scripts/lib/dispatch-subagent-velocity.mjs`). They are sizing targets for briefs, not gate-enforced caps.

1. **Worker sizing (single owner): one seam, one disjoint lease, one verifiable milestone.** Split oversized work before launch — never pack independent features into one brief; give each its own stream with a disjoint lease (§2.1) and let the DAG run them in parallel.
2. **Never hold a global lock across an LLM call.** `<git-common-dir>/kovo-dispatch-merge.lock` covers only the mechanical merge gates (`merge-batch.mjs` / `merge-stream.sh`). `--auto-repair` releases it before spawning a repair worker and re-acquires it only for the re-run merge gate (`withMergeLockReleased` in `scripts/lib/kovo-dispatch-merge-lock.mjs`, pinned by `tests/kovo-dispatch-merge-lock.test.ts`), so other green batches in `MERGE_WAIT` are never stuck behind a multi-minute repair.
3. **New sibling module over monolith editing.** To add behavior to a large file (over ~600 lines), put the new logic and its tests in fresh sibling files and keep the monolith change to a short (~15-line) wiring call. This avoids multi-pass `Edit` / `python3`-patch thrashing and size-ratchet bounces.
4. **Strict targeted verification inside workers.** Workers run only the 1–2 touched test files plus one incremental `tsc` (and `worker-gate.sh --preflight` / `sim-gate.sh` where the brief asks). Never run full-repo `npm test` sweeps or temporary base-diff worktrees; the merge train runs the authoritative gate once on the merged tree.

## 3. Standing pace rules (`PACE-RULES: a`)

Operator-approved and permanent; they override any slower default above.

0. **Critical-path focus over parallel hygiene.** Never burn coordinator review/merge bandwidth on non-blocking refactors (file-size diets, test folding, cosmetic cleanups) while the P0 product conversion loop is blocked; dedicate active streams to the P0 bottleneck until its acceptance gate flips green.

1. **Dynamic Pool Saturation (zero static concurrency caps) & phase overlap.** Auto-saturate without
   waiting for `/max-throughput`: whenever a batch finishes or a plan is approved, run
   `node scripts/pool-scheduler.mjs status` and dispatch **ALL** disjoint approved streams from the roadmap
   in **one** `node scripts/kovo-dispatch.mjs --pool auto --dag <jobs.json>` call across the 4-node
   cluster (`local` + headless `kovo-worker-1..3`). Never invent a width (`>=3`, `4–6`, `6–10`, a guessed `--max-parallel`); back off
   ONLY when `pool-scheduler.mjs` reports real constraint (`POOL_WAIT` / `<15%` headroom — its admission
   backpressure queues the excess for you) or zero disjoint approved streams remain (see
   [`max-throughput` §1/§3](../max-throughput/SKILL.md)). Never serialize Phase N+1 coding behind
   Phase N certification. Keep kernel PRs micro-scoped (`<= 250–300` LOC of pure core) and separate from
   non-kernel wiring PRs.
2. **Optimistic post-merge kernel review (`Post-review: pending <review-id>`).** Merge a kernel PR once
   `worker-gate` + parity corpus (`0` TP/FP regressions) + `tests/kernel-adversarial-fuzz.test.ts` pass,
   carrying a concrete `Post-review: pending <review-id>` trailer (placeholders such as `tbd`/`none` fail
   closed). Then immediately start async post-merge hardening (`scripts/kernel-redblue-loop.mjs`) to land
   `Closes-post-review: <review-id>` + `Reviewed-by: <model-id> <bypass-case-id>` + a rejecting FP corpus
   pin within 24h. `node scripts/check-kernel-review.ts --fail-on-pending` hard-blocks every default-ON flip
   (`scripts/verify-flip-gates.sh`) and every `release-kovo` cut while any post-review is open; run
   `--list-pending` to see the backlog with commit SHAs and ages.
3. **Autonomous Red-Blue loop by default.** No manual turn-by-turn review ping-pong between coordinator,
   author, and reviewer: run `scripts/kernel-redblue-loop.mjs` in the background and wake once, on
   `APPROVED` or `exit 42`.
4. **Local-image parallel KVM shadow cert.** Run dev OSS certification as an async background track with
   `foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms` (~10m). Reserve GHCR image pulls for
   release cuts.
5. **Batch merge train.** Merge a multi-branch wave in one
   `node scripts/merge-queue-daemon.mjs --once --push --cleanup-worktrees --branches <b1>,<b2>,…` call,
   not serial turn-by-turn `scripts/merge-stream.sh` runs. (Every branch still goes through the
   merged-tree gate and the kernel review lane inside the daemon.)
6. **Aggressive All-At-Once Execution — Zero Conservative Phasing (Operator Directive).**
   Never split an approved or proposed architecture into slow sequential "Phase 1 → wait → Phase 2 → wait → Phase 3"
   gates out of caution. Partition work strictly by **hard dependency DAG** (file-lease conflicts, module imports, or
   atomic zero-flag cutover), launch **ALL** disjoint streams across the entire plan simultaneously in one `--dag`
   (building new modules in parallel for atomic cutover), and **auto-chain** hard-dependent streams in the same
   background pipeline the instant their blocker lands. "All at once" governs **launch**, never **landing**: landing
   follows **Trunk-First, Thin-Cutover** (`TRUNK-FIRST-POLICY: a`, canonical in
   [`council-plan` §4](../council-plan/SKILL.md#4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard)). Every
   DAG stream declares `Landing: main | cutover`. Default `main` (~80–90%): prep / refactor slices (leaf helper
   extractions, port / type extensions, test / gate upgrades) AND additive capabilities / wired vertical slices that
   bundle producer + real caller on `main` (existing production caller, `kovo-scan-runtime-adapter.ts`,
   `scripts/experiment-smoke.ts`, or `scripts/arena-race.ts`) auto-merge straight to `main` via `--auto-merge` once
   `worker-gate` passes — `pipelineFlags == []`, zero orphan unwired files (`check-unwired` / Opus `R1`). Thin
   `agents/c<N>-cutover` (`--target-branch agents/c<N>-cutover`) is ONLY the final swap: flip `Execution` /
   `RunSession`'s default path onto the already-merged components, delete the replaced legacy dual paths in the same
   merge, and certify Layer 1 + Layer 2 `verify-flip-gates.sh` + live warm-farm `0` FP before it reaches `main`
   once, behind a single merged-tree `worker-gate` + Opus pre-merge review. On every `<pino-action>` card for a
   council plan or multi-part proposal, **Option `a` (`recommended`) MUST ALWAYS be "Execute all of it aggressively right now (full
   parallel DAG + auto-chained cutover)"** — never propose "Phase 1 only" as the default when the cluster has headroom.
   Never accumulate 15-stream mega-branches on `agents/c<N>-cutover`.

7. **Zero-Bounce pre-handoff verification (no full-gate loops).** A worker proves its branch before
   handoff with targeted `node --test <touched tests>` + `npx tsc --noEmit --incremental --tsBuildInfoFile
   .kovo/tsc.tsbuildinfo` + `bash scripts/worker-gate.sh --preflight` + `bash scripts/sim-gate.sh`, and
   NEVER loops the full `scripts/worker-gate.sh`: the single authoritative full gate runs once, on the
   merged tree, inside `merge-stream.sh` / `merge-batch.mjs` (for a cutover wave: once, on
   `agents/c<N>-cutover`). The same rule lives in `council-plan` §4.
8. **Leased wave slices + split-on-timeout.** Size every dispatched job by the
   [worker-sizing rule](#worker-speed-rules-speed-rules-a) and declare its file lease in the `--dag` manifest
   (`"lease": ["<glob>", …]`): `kovo-dispatch --dag` rejects two concurrent jobs whose lease globs can
   overlap (serialize them with `dependsOn`) and fails a green job whose commits left its lease
   (`DAG_LEASE_VIOLATION`). A job that hits `--timeout-sec` (exit `124`) or exits `42` without a new commit
   is **split, never re-run whole with a longer timeout**: carve its remaining work into sized slices
   with disjoint leases (or a `dependsOn` chain when they share files) and re-dispatch them as one `--dag`.
   A red merged-tree gate or Opus `BLOCKED_OPUS_REVIEW` greens the same way:
   `node scripts/kovo-dispatch-greening.mjs --gate-log <gate.log> [--opus-json <p0.json>] --out <dag.json>
   [--base-ref agents/c<N>-cutover]` clusters `FAILED_PHASES` + P0 findings into disjoint leased `<= 10m`
   micro-repair jobs behind a pre-round `main-sync` check and ahead of one serialized `ratchet` node
   (baseline / oxfmt / kernel-manifest refresh); run it with
   `node scripts/kovo-dispatch.mjs --dag <dag.json> --auto-merge [--target-branch agents/c<N>-cutover]`.
9. **Shift-left cutover + parallel failure-cluster greening.** Right after the FIRST compiling commit on
   `agents/c<N>-cutover`, run Layer 1 + 2 `scripts/verify-flip-gates.sh` AND the read-only 4-lens seam audit
   (§4 B) on it, so every flip-gate and seam-audit fix lands in ONE parallel batch, never in serial
   end-of-branch waves. A red int branch with several failing fast suites: run `scripts/run-fast-tests.sh`
   once, cluster the failures by disjoint subsystem with `scripts/kovo-dispatch-greening.mjs`, and fan out
   parallel small Opus micro-fixers (`--dag`), never serial 20m retries on one worker. Size slices from the
   failure clusters; never invent numeric caps (`NO-ARBITRARY-CAPS-PROPOSALS`).
10. **Kernel-manifest guard (fail-fast).** `kovo-dispatch` fails any `implement` job whose own commits touch
    a `scripts/kernel-manifest.json` / `src/server/kernel/**` file with `KERNEL_MANIFEST_VIOLATION <files>`
    before any merge (branch kept). Declare kernel work up front: `"allowKernel": true` (`--allow-kernel`) or
    `"kernelReview": true` (`--kernel-review`, the R3-05 lane); otherwise re-lease the stream off the kernel.
11. **Shift-left vertical ladder (`SHIFT-LEFT-VERTICAL-LADDER: a`; AGENTS.md meta-process 4–6).** Live remote runs
    are never the first integration test. Before dispatching any live-run fix or bake-off, the coordinator:

- **Prints the 5-hop funnel check** in the dispatch note / `DECISION:` line, one verdict per hop in order —
  `1 target truth` (air-gapped foundry target manifest lists the expected finding) → `2 surface/protocol capture`
  (the op is in the run's surface with the right protocol: REST / GraphQL / tRPC / `next-action`, static assets
  dropped) → `3 route/exploration selection` (triage/frontier ranked and leased it) → `4 prove choreography`
  (`prove-host` ran the controls) → `5 kernel verdict` — each backed by a structured `top_rejected_attempts`
  tuple (`{ tool, oracle, method, pathTemplate, opId, failedStage, reasonCode, count }`) from the kept
  `kovo.sqlite`, never raw bodies/logs. The brief targets the EARLIEST broken hop only; later hops wait.
- **Never jumps to Rung 4.** A fix brief must name its Rung 1 guard (`<10s` real-process loopback in
  `worker-gate`) and Rung 2 cassette replay; a multi-engine / multi-app bake-off (or KVM cert, item 4) is queued
  only after Rung 3 shows `>= 1` finding at `0` FP / `0` twin FP on one target with `--engine minimal`. A rung
  that has no harness yet is the next stream, not a reason to skip it.
- **Keeps the shared spine shared.** Surface discovery, static-asset filtering, protocol classification, LLM
  route triage, and `prove-host` choreography fixes are leased to the spine (`src/server/core/coverage/`,
  `src/server/verify/coding-prove/`, `src/server/engine/coding-swarm/seam-runtime-bridge.ts`), never to an engine
  wrapper; an engine-local copy is an Opus R5 P0 (`SHARED_SPINE_RULE_TEXT`) and fails
  `tests/engine-surface-parity-contract.test.ts`. Engine briefs change coordination topology only.

## 4. Anti-Debt Protocol execution

Operator-approved and permanent (`ANTI-DEBT-PROTOCOL: a`). The planning half
(the Seam-Edge Table and the _Legacy Dual Paths Deleted in Same Cutover_ list)
is canonical in [`council-plan`](../council-plan/SKILL.md#anti-debt-protocol-canonical-planning-spec).
This section is the execution lifecycle. The zero-slowdown dispatch pattern is
in [`max-throughput` §6](../max-throughput/SKILL.md#6-anti-debt-waves-at-full-speed).

**A. Zero Pipeline Feature Flags (`ZERO-FEATURE-FLAGS`).**

Landing follows **Trunk-First, Thin-Cutover** (`TRUNK-FIRST-POLICY: a`; the
same rule as [`council-plan` §4](../council-plan/SKILL.md#4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard)
and pace rule 6 above). Every DAG stream declares `Landing: main | cutover`.

1. **`Landing: main` (default, ~80–90% of streams) → ON on `main`.** Prep /
   refactor slices (leaf helper extractions, port / type extensions, test /
   gate upgrades) and additive capabilities / wired vertical slices that bundle
   producer + real caller on `main` (existing production caller,
   `kovo-scan-runtime-adapter.ts`, `scripts/experiment-smoke.ts`, or
   `scripts/arena-race.ts`) merge straight to `main` via `--auto-merge`
   (`merge-stream.sh` / merge train) as soon as `worker-gate` passes. Zero
   pipeline feature flags (`pipelineFlags == []`) and zero orphan unwired
   files (`check-unwired` / Opus `R1`). Never add a default-OFF pipeline flag
   "to be safe".
2. **`Landing: cutover` → thin short-lived integration branch, final swap +
   deletion ONLY.** Cut `agents/c<N>-cutover` from `main` (the same name
   `council-plan` §4 uses) strictly for (a) flipping `Execution` /
   `RunSession`'s default pipeline path onto the already-merged components and
   (b) deleting the replaced legacy dual paths in the same merge, so nothing
   coexists on `main`. Merge only those streams into it
   (`kovo-dispatch.mjs --target-branch agents/c<N>-cutover` or
   `merge-batch.mjs --base agents/c<N>-cutover`); never accumulate a 15-stream
   mega-branch there — anything that can land wired on `main` first does. Before
   it lands on `main`, the merged int tree must pass:
   - a real end-to-end loopback trace that asserts every Seam-Edge row's live
     counter is `> 0` from its real entrypoint (mocks don't count);
   - Layer 1 + Layer 2 via `scripts/verify-flip-gates.sh` whenever the wave
     touches an engine, planner, or pipeline stage (AGENTS.md _Live Public + UI
     Dogfood Gate_);
   - a live warm-farm `0` FP run;
   - **Arena fairness gate (`ARENA-FAIRNESS-GATE: a`).** Before promoting a Wave 2 challenger to Wave 3 cutover, an
     autonomous coordinator MUST read the `fairness:` block of `scripts/arena-race.ts` / `scripts/experiment-smoke.ts`.
     Any `PREMATURE_NON_BUDGET_STOP` or `TARGET_LIVENESS_LOST` is fixed and the race re-run first. An `INCONCLUSIVE
     (FAIRNESS_VIOLATION: ...)` banner is never a win, and a non-empty `codes` list is never read as one.
3. **Merge ON unconditionally, legacy deleted in the same merge.** The int
   branch lands on `main` with every _Legacy Dual Paths Deleted_ row removed in
   the same merge. No default-OFF pipeline flag is left behind. A wave that
   cannot pass item 2 stays on its int branch and gets fixed there. That is the
   zero-flag equivalent of AGENTS.md's "stays default-OFF". It never lands
   half-wired behind a flag. The R3-05 kernel lane and merged-tree gate still
   apply to the int → `main` merge.
4. **Enforcement:** `scripts/check-seam-reachability.ts` (a `worker-gate`
   static check) + `scripts/pipeline-flags-baseline.json`. The baseline is a
   shrink-only ratchet of the default-OFF pipeline flags still on `main`
   (`--update-baseline` only lowers it); lens 4 of the exit gate below also
   checks for leftover flags.

**B. Post-Wave 4-Lens Seam Audit Exit Gate.** A multi-stream milestone is not
complete, and its `Exit Gate` in `priorities.md` is not ticked, until a
read-only ~3-minute audit of the merged tree passes. Run it as ONE
`node scripts/kovo-dispatch.mjs --dag <seam-audit.jobs.json>` call with four
`"mode": "research"` jobs. Each prompt carries the merged SHA plus the
blueprint's Seam-Edge Table and deletion list.

| Lens                                     | Model   | Checks                                                                                                                                |
| :--------------------------------------- | :------ | :------------------------------------------------------------------------------------------------------------------------------------ |
| 1. Tool / Schema / Prompt parity         | `opus`  | runtime ↔ JSON schema ↔ prompt/skill drift; `tests/sys-contract-canary.test.ts` covers every new selector/tool                        |
| 2. Coordinator / State / Frontier wiring | `fable` | new state reaches the coordinator and frontier; no orphaned producers or consumers                                                    |
| 3. Discovery / Broker / Ledger wiring    | `opus`  | discovery output reaches the broker and ledger; no `{}` or silent-`catch` erasure at seams                                            |
| 4. Persistence / Parity / Dead-Paths     | `fable` | persisted to `kovo.sqlite`; agentic ⊇ `--no-llm` seam parity; unreachable primitives, surviving legacy paths, leftover pipeline flags |

Each lens returns a `live | hollow | broken` verdict per Edge ID with
`file:line` evidence. Any non-`live` edge or surviving legacy path is
dispatched to that edge's **Owning Stream**, and the milestone stays open
until a re-audit is all-`live` with zero leftover flags.

## 5. Proactive Reflexes (Auto-Trigger Without Waiting to Be Asked)

Operator-approved defaults; trigger automatically without pausing for permission:

1. **The "0-TP / Stall" Auto-Workflow Reflex:** Whenever any live mutated OSS scan or held-out benchmark finishes with `0` TP, `< 50%` recall, or a new reject cluster `>= 10`, automatically launch a parallel read-only `run_workflow` autopsy within 60s (1 agent per missed mutation + 1 per top reject cluster + boundary audit) instead of serial `node -e` poking.
2. **The "2-Strike Architecture" Reflex:** If 2 consecutive fix waves fail to move the headline TP/recall metric, stop stacking point patches automatically and trigger a first-principles multi-seat diagnosis (`run_workflow` / `council-plan`) to hunt for structural inversions.
3. **"Fan Out All Safe Tracks at Once" (Fewer Permission Menus):** When multiple diagnostic or disjoint implementation tracks have zero file conflict, low cost, and fit within `pool-scheduler` headroom, launch all of them immediately and bring the user the ranked results. Reserve `<pino-action>` cards strictly for real tradeoffs (flag flips, spend caps, releases, architecture forks).
4. **Auto-Rebalance & Pre-Flight Pool Check:** Run `node scripts/pool-scheduler.mjs status` before every heavy batch/scan/gate and route to the highest-headroom node (`local`, `kovo-worker-1..3`; using `--remote-gate auto` / `--pool auto`; `scripts/kovo-dispatch.mjs` does this for every Claude Code job automatically) — never let one box spike while another sits idle. `parallel-pulse.sh` prints the cluster bar (`jobsByNode`, `headlessSkew`, `queueWaitMs`); act on any `ACTION CLUSTER_SKEW`, and on `ACTION CLUSTER_UNDERUTILIZED` (every headless node `>= 60%` free, `< 6` jobs) silently start a `$0` `--no-llm` + clean-twin shadow sweep on the idle Docker nodes and run `node scripts/next-council-gate.mjs --json` to fill the deliberation runway ([max-throughput §7](../max-throughput/SKILL.md)).
5. **Always Include a "Do All of the Above" Option in `<pino-action>` Cards (When Non-Exclusive):** Whenever presenting a `<pino-action>` card whose options can safely run together in parallel, always include an explicit "Do all of the above" option (and mark it `recommended` when all tracks are disjoint and fit within pool headroom).
6. **Audit → Action Plan (Always Include a First-Principles Structural Option, Never Incremental-Only):** After ANY audit or workflow hunt (micro-caps, TP-killers, retro, vestigial sweep), NEVER leave findings as unactioned prose AND NEVER propose only incremental tweaks (bumping arbitrary constants, adding another regex denylist). Always either auto-dispatch the obvious disjoint fixes immediately (Reflex 3) or emit a `<pino-action>` card that includes a **first-principles / radical architectural fix** eliminating the failure class (e.g., streaming priority queues instead of hard caps, behavioral attestation instead of name regexes) alongside any temporary unblocker — plus a "Do all of the above" option when non-exclusive (Reflex 5).
7. **End-to-End Plan Completion & `priorities.md` Follow-Through:** A plan is owed until its exit gate is checked, not until its first wave merges.
   - **Full path in every option.** Every `<pino-action>` option states the complete start → wave sequencing → completion/exit-gate path (e.g., "B1 six streams in parallel → B2 integration + legacy deletion once B1 merges → Exit Gate B: `0` cap waivers at `0` FP"). Never offer a bare "start Phase 1".
   - **Write the checklist on approval.** As soon as Will approves any multi-step or multi-wave plan, write a `## Plan <ID>: <Title>` section into `~/.config/kovo/priorities.md` (host state outside the repo) in the same turn. Top-level `- [ ]` items are waves, nested `- [ ]` items are their streams or steps, and the section ends with a `- [ ] Exit Gate <ID>: <measurable gate>` item. Record blocking dependencies and auto-fire triggers in the item text (e.g., "Auto-launch the instant `<stream>` merges"). A checked item that unblocks another wave says `UNBLOCKS <wave label>`.
   - **Tick and auto-fire.** When a wave or step lands, tick its boxes in `priorities.md` in the same turn, then dispatch the next unblocked wave without waiting to be asked. Repeat until the exit gate is `[x]`. Mark an abandoned or replaced plan with a `Status: superseded` line rather than leaving it half-ticked.
   - **The pulse enforces it.** `scripts/parallel-pulse.sh` parses `${KOVO_STATE_DIR:-~/.config/kovo}/priorities.md`. For every started plan whose exit gate is still open, it prints `FOLLOW_THROUGH_DUE: <plan-title> (<done>/<total> done; next: <first unchecked item>)`. It adds `auto-fire: <wave> unblocked (...)` when a follow-up wave has all earlier waves `[x]` or its `UNBLOCKS` condition met but has not started yet. Treat each line as an action item, like `LEASE_IDLE_VIOLATION`: dispatch the named next item. This holds across compactions, so Phase 2/3, integration, and deletion steps are never abandoned. B1/B2 quiet-wakeup rules do not suppress it.
8. **Next-Council Runway (`$0` gate, silent on `YIELD`):** Run `node scripts/next-council-gate.mjs --json` and follow [`next-council/SKILL.md`](../next-council/SKILL.md) on two events:
   - **Wave-0 hook:** when you tick an active council to `>= 70%` of its Wave 0 in `priorities.md`.
   - **Exit-Gate hook:** when any `Exit Gate` or 8-app warm-farm certification finishes.
     `YIELD` → zero user output; `REFRESH_DATA_FIRST` → quiet re-sweep on idle headless nodes; `PROPOSE_NEXT_COUNCIL` → one `NEXT-COUNCIL-<N>` card. A `0 */4 * * *` daemon cron is the safety net.
9. **Trajectory Audit (break local optima):** When `next-council-gate.mjs` returns `RECOMMEND_TRAJECTORY_AUDIT` (completed councils plateau on `recallPct`, or LOC rises while recall stays flat / non-AuthZ classes stay at `0`), or the operator says `"run trajectory-audit"`, load [`trajectory-audit/SKILL.md`](../trajectory-audit/SKILL.md) instead of queueing another incremental seam council.
   It runs a `$0` outside-view snapshot, a 3-family clean-slate consult (Opus + Carbon + Neon, read-only), and ends in ONE human-gated `TRAJECTORY-AUDIT-<N>` card.
   Snooze with `--snooze trajectory-audit --hours 24`; `YIELD` guards (`main_red_lock`, full pipeline, quota) always win.
10. **Babysit Every Long Run (never fire-and-forget):** Every multi-cell benchmark, warm-farm race (`arena-cluster-race.mjs`), or KVM VM run (`oss-dogfood-vm.sh`, `kovo-bench`) MUST launch under `node scripts/run-babysitter.mjs [--nodes <w1,w2>] [--out <incident.json>] -- <command>`.
    Layer 1 streams the run at `$0` (green = zero LLM calls); on the FIRST `[cell-done] status=fail|premature`, twin `fp>=1`, `SMOKE_PREFLIGHT_FAIL` / `FAIRNESS_VIOLATION` / `PREMATURE_NON_BUDGET_STOP` / `TARGET_LIVENESS_LOST`, or non-zero exit it wakes a pinned Opus babysitter while later cells still run.
    `ABORT_SYSTEMIC` / `ABORT_TWIN_FP` surgically stop only that `KOVO_RUN_TAG` (never `kovo-dispatch` / `dispatch-worker` / `claude` workers) and keep `kovo.sqlite`, reports, and cassettes. `--auto-fix` (opt-in) dispatches one non-kernel fix + one verification relaunch; kernel leases fail closed to `requires_r305_review`. Read only the <=8-line summary and the `--out` verdict.

## 6. Quiet wakeups & change-only updates

1. **B1 — No-op wakeup → straight back to waiting.** If a wakeup has nothing to act on, the **only** call is `swarm_wait(since=<last_seq>)`: zero status write-ups, zero separate `read_board` turns, zero `manage_task` status polling. Never read the board in one turn and `swarm_wait` in the next — `swarm_wait` already returns the new messages when it wakes.
2. **B2 — Update the user only when something changes.** Report **only** on a merge, a failure, a decision needed, an `exit 42` handoff, or something blocked on the user. If nothing changed, say nothing (the user can still ask "status?" at any time). This supersedes the pulse narration below: the pulse still runs and acts if needed, but produces **zero user output** when nothing is actionable or changed.
3. **A1/A2 — Batch parallel dispatches & trust summary lines.** Start parallel dispatches as **one** background task with `node scripts/kovo-dispatch.mjs --dag <jobs.json>` (`WaitMsBeforeAsync: 500`; a single stream is `--stream <s> --prompt-file <f>`, still pool-placed). Do **not** read worker or merge log files unless a job failed or handed off (`exit 42`); treat the `[kovo-dispatch] DONE` table, `[dispatch-worker] DONE`, or `merge-stream:` summary line as the authoritative result.

## 7. Coordinator memory & 256K compaction

Pino caps rooms at **256K context**, compacts with a structured handoff, and auto-writes `~/.config/kovo/rooms/<room>/history.md` (`<room>` = the room id Pino uses in its resume prompt).

1. **M1 — `DECISION:` marker.** Whenever you make or accept a meaningful decision (architecture, routing, priority, an accept/reject/defer from a consult, or a standing preference from Will), write one line in your reply: `DECISION: <what> — <why>`. Pino extracts these lines into `history.md` so they survive compaction.
2. **M2 — Recall before acting.** After a compaction, Pino sends a resume prompt: read `handoff.md` and the tail of `history.md` as it instructs. Whenever something from earlier seems relevant, or you are unsure what was decided or asked, run `node ~/dev-aux/priorities/bin/agy-recall.mjs --room <room> "<query>"` (searches the full transcript, including pre-compaction history) **before** acting or asking Will again.
3. **M3 — Compaction handoff.** When Pino asks you to write a compaction handoff, write it right away and reply with exactly `HANDOFF-READY`.

## 8. Post-Compaction & Wakeup Continuity Rule

Operator-approved and permanent. Run this after every compaction resume and on every wakeup, before
the B1 no-op check:

1. Run `node scripts/pool-scheduler.mjs status` and read `~/.config/kovo/recall-queue.md` (plus
   `node scripts/recall-feeder.mjs status`).
2. If cluster headroom is `> 25%` and fewer than `32` streams are active, immediately backfill the next
   disjoint queued streams up to the AIMD hard cap ([`max-throughput` §3](../max-throughput/SKILL.md#3-continuous-aimd-feeder--kernel-post-review-lane)).
   Never fall back to fixed-width waves or wait for a wave barrier. A compaction summary that mentions
   "waves" does not lower the cap.
3. Only when nothing is backfillable does B1 apply (`swarm_wait`, zero output).

## 9. Parallel pulse (every ~30 minutes)

While a multi-stream batch is in flight:

1. Run `scripts/parallel-pulse.sh`. It lists actionable streams (unmerged commits or dirty trees), mergeable (clean + ahead), in-progress, and the files each holds.
2. Answer its six questions explicitly:
   - clean + ahead → run `scripts/merge-stream.sh <branch>` (gates the merged tree with fast `<60s` `scripts/worker-gate.sh` and fast-forwards `main` on PASS), then push;
   - P0 item unstarted on a free lease → launch that stream now;
   - P0 blocked only by a lease → park the holder and reclaim the file;
   - acceptance gate unmeasured → start the measurement;
   - `ACTION LEASE_IDLE_VIOLATION` → pop and dispatch the next `nextQueue` item now ([§10](#10-autonomous-lease--non-parking-invariant));
   - `FOLLOW_THROUGH_DUE` → dispatch that plan's `next:` item (and any `auto-fire:` wave) now, ticking `priorities.md` as waves land (Proactive Reflex #7);
   - `ACTION CLUSTER_UNDERUTILIZED` → silently fill Lanes 2–3 of the 4-track saturation practice (`$0` shadow sweep + `next-council-gate.mjs --json`); never auto-start a coding DAG (Proactive Reflex #4);
   - otherwise stop with **zero user output** (B2) and go straight back to `swarm_wait` (B1).
3. Do not invent work to fill the pulse. Silence is a valid result — except under an ACTIVE autonomous lease, whose `nextQueue` is the work.
4. The in-session reminder is a background `sleep 1800` timer that prints the pulse; relaunch it after each pulse. `consult.sh` stamps `~/.config/kovo/last-consult` (host-side state outside the repo), and the pulse prints **GEMINI CHECK-IN OVERDUE** when it is older than 60 minutes — that is the hard backstop; do not let a long benchmark batch hide it.

## 10. Autonomous Lease & Non-Parking Invariant

When the operator authorizes a timed or goal-boxed autonomous window ("run until 18:00", "keep going until X flips green, cap $40"), the host records it before the first dispatch:

```jsonc
// ${KOVO_STATE_DIR:-~/.config/kovo}/autonomous-lease.json (host state, outside the repo)
{ "goal": "...", "untilIso": "<ISO8601>", "spendCapUsd": <n>, "goalMet": false,
  "nextQueue": ["<bottleneck 1>", "<bottleneck 2>", "<bottleneck 3>"] }
```

1. **A scorecard never closes a lease.** A milestone scorecard, merge, or status report is a checkpoint, not an end. Only `goalMet: true` (set when the stated goal is met), `now >= untilIso`, budget exhausted (optional `spentUsd >= spendCapUsd`), or a genuine external blocker (optional `"blocker": "<what the operator must do>"`, reported to the user) ends active work.
2. **No idle parking while the lease is active.** While `now < untilIso` and `goalMet === false`, parking on `swarm_wait` with `0` active workers/benchmarks is **forbidden**. Every pulse (at most 60 minutes apart) runs `scripts/parallel-pulse.sh`; on `ACTION LEASE_IDLE_VIOLATION`, immediately pop the head of `nextQueue` (or the top `kovo-why` reject when the queue is empty), dispatch it, and rewrite the lease file without that item. B1/B2 quiet-wakeup rules do not override this.
3. **What counts as live.** The pulse counts `worker-registry.json` entries with `status: "running"` and a live PID, files under `${KOVO_STATE_DIR:-~/.config/kovo}/active-jobs/` touched within 2h (touch one per remote/KVM/benchmark job, re-touch it at least every 2h, delete it on completion), and local dispatch/benchmark processes.
4. **Keep the queue ≥3 deep.** Refill `nextQueue` from triage, consult outcomes, and `kovo-why` rejects as items are dispatched; when the goal is met, set `goalMet: true` in the same turn as the final report.

## 11. Priorities hygiene (structured plans vs. auto-synced live status)

Files under `${KOVO_STATE_DIR:-~/.config/kovo}` (host state outside the repo), each with one owner:

- **`plans.json` = single source of truth for plans (edit ONLY via `node scripts/plans.mjs`).** `{ version: 1, northStar, feeder[], plans[] }`; each plan has `id`, `title`, `status: "active"`, `meta[]`, `waves[]` (`{ id, label, done, items[{ id, label, done }] }`), and `exitGate { label, done }`. All writes are atomic (temp file + rename). Commands (all accept `--state-dir <dir>`; `render` also takes `--repo-dir <dir>`):
  - `init [--from-md <path>]` — one-time bootstrap from an existing `priorities.md` (`## Plan <ID>: <Title>`, `> **North Star:**`, top-level `- [ ]` waves, nested items, `Exit Gate`, `## Continuous ...` feeder). `Status: superseded` / closed plans go straight to the archive; the original is kept as `priorities.pre-plans-json.md`.
  - `add --json '<plan>'` / `add --file <path>` — add or upsert an active plan on approval (Reflex #7 "write the checklist"). It fails closed on a missing `exitGate.label` or duplicate wave/item ids.
  - `tick <planId> <waveId|itemId|exitGate> [--undone]` (or `tick <planId> --exit-gate`) — tick as waves land. When the exit gate and every wave/item are done, the plan becomes `completed` and is archived automatically.
  - `complete <planId> [--note <text>]` / `supersede <planId> --by <otherId> [--reason <text>]` — retire a plan instead of leaving it half-ticked.
  - `list [--json]` (`id`, `done/total`, `next`, `updatedAt`) and `render`.
- **`priorities.md` = deterministic render of ONLY `status === "active"` plans (never hand-edit once `plans.json` exists).** Header ``# Kovo Active Priorities — Updated <UTC> (`main` = `<sha>`)``, North Star, then every active plan in the exact `## Plan <ID>: <Title>` / `- [ ]` wave / nested item / `- [ ] Exit Gate <ID>: ...` grammar that `scripts/parallel-pulse.sh` (`FOLLOW_THROUGH_DUE`, `auto-fire`) and `scripts/next-council-gate.mjs` parse, plus the optional `## Continuous Productive Recall Feeder`. Completed/superseded plans leave the file as soon as they transition, so no line/count/TTL caps are needed. Every `scripts/sync-priorities.mjs` run re-renders it when `plans.json` is present, so the `main` SHA and timestamp stay current on every merge. Legacy mode (no `plans.json`) keeps a hand-curated `priorities.md` that the sync never touches.
- **`plans-archive.json` + `priorities-archive.md` = completed/superseded plans.** The JSON holds full plans (`status`, `archivedAt`, optional `supersededBy`, `reason`); the Markdown gets one compact section per archived plan. In legacy mode, `node scripts/sync-priorities.mjs --archive-completed ~/.config/kovo/priorities.md [--archive-out <path>]` moves every `## Plan ...` whose `Exit Gate` is `[x]` with zero `- [ ]` items, or that carries a `Status: superseded|completed|...` line, into `priorities-archive.md`. It also strips any legacy `<!-- AUTO:LIVE-START -->` … `<!-- AUTO:LIVE-END -->` block.
- **`live-status.md` = machine-synced live status (never hand-edit).** `scripts/sync-priorities.mjs` (<150ms, $0 LLM) rewrites it whole on every `scripts/merge-stream.sh` PASS and on every `scripts/dispatch-worker.mjs` worker start/exit (via `worker-registry.json`), plus an optional 60s user timer. It covers `main` + recent merges, active `agents/*` streams, and quarantine / `main-red.lock` health. The streams table lists only active streams (`running`, `ahead > 0`, `dirty`, or `handoff`/`failed` within 24h); dead `+0 | clean` merged branches collapse into one `_Omitted N ..._` line. Run `node scripts/sync-priorities.mjs` to refresh on demand.
