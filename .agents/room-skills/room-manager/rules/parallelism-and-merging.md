# Parallelism, Worker Sizing & Fast Merging

## Parallelization & pool saturation

1. **Critical-path focus:** never burn review or merge bandwidth on non-blocking refactors while the P0 product conversion loop is blocked.
2. **Split before starting:** carve strictly disjoint file leases (`agents/<stream>`, one writer per file) and launch `>= 2` agents in separate worktrees immediately; declare `"lease": [...]` in `--dag` (`DAG_LEASE_VIOLATION` fails out-of-lease commits) and state parallel streams, leases, merge order, and any serialization reason up front.
3. **Dynamic pool saturation (zero static concurrency caps):** run `node scripts/pool-scheduler.mjs status` and dispatch **ALL** disjoint approved streams (plus `ready` tasks from `plans/STREAM-BACKLOG.md`; `UNDER-PARALLELIZED` is a floor alarm, never a cap) in one `kovo-dispatch.mjs --pool auto --dag <jobs.json>` across `local` + `kovo-worker-1..3`. Never invent static widths (`>=3`, `4–6`, `--max-parallel`); back off ONLY on real `pool-scheduler.mjs` pressure (`POOL_WAIT` / `<15%` headroom). Overlap Phase N+1 coding with Phase N certification.
4. **Parallelize validation:** run independent suites and verifiers (Layer 1, Layer 2, 4-lens seam audit) concurrently; run async local-image parallel KVM shadow certs (`foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms`; reserve GHCR pulls for releases).
5. **Dynamic batch appends (`scripts/lib/kovo-dispatch-dag-inbox.mts`):** use `node scripts/kovo-dispatch.mjs --append <run-id|latest>` with `--stream <slug> --prompt-file <f>` or `--dag <extra.json>` (plus `--dry-run`) to add background coding/repair streams into an active batch instead of spawning separate single-job background `run_command` dispatches (urgent user-awaited standalone audits/deliverables may still run standalone). Supports `--append-window-sec <sec>` (default `1800` / 30m; `0` disables appends), automatic `dependsOn` chaining on overlapping `lease` globs (`--no-auto-chain` opts out), synchronous `<200ms` validation (brief lint, Gemini guardrails, agent-docs guard, lease checks), and fails closed with `DAG_APPEND_CLOSED` (window expired / draining) or `DAG_APPEND_NOT_RUNNING` (stale/dead pid or no live run).

## Abundance Doctrine, Wall-Time-First & Pipelined Incrementalism

- **Wall-clock and human attention are the ONLY scarce resources:** 128 cluster cores, Claude Code, Gemini, and DeepSeek Flash are abundant. Never freeze or serialize disjoint work on an idle cluster or stall to bundle work into fewer PRs.
- **Keep all 4 lanes hot (`headroom >= 20%`, disjoint leases):** run concurrently whenever leases do not collide: (1) continuous SaaS sweeps on `w2`/`w3`, (2) recall streams, (3) disjoint infra/papercut/pruning PRs, and (4) Gemini Neon docs + read-only audits/councils.
- **Spend Opus freely for velocity:** use Opus immediately for per-cell mid-wave forensics, 12–16 lens class-flushes, and parallel empirical verification. Treat `--effort medium` strictly as a wall-clock lever (never quota rationing); keep Claude quota yield brakes at `90%` and rely on real `exit=42` failover.
- **Pipelined PRs beat serial bundles:** two fast pipelined PRs (`t=0` base + `t+10m` delta) beat waiting for a single serial bundled PR on both wall time and merge-conflict radius.
- **Never idle free slots:** never leave free local Astra, Gemini, or cluster worker slots idle waiting on a slow Opus wave when read-only audits or disjoint additive slices can run at `t=0`.
- **Wait on hard blockers only:** wait only for a physical file collision on the exact same lease or `main-red.lock`, and still split off and launch any untouched slice at `t=0`.

## Worker sizing & speed rules

Mirrored to implement workers by `scripts/lib/dispatch-velocity-preamble.mts` (sizing targets, not gate-enforced caps):

- **Size to one seam (`<= 4–5` files / `<= 12m`):** one disjoint lease, one verifiable milestone — split before launch and let `--dag` parallelize. Commit WIP + incremental `tsc` roughly every 15m (`>30m` dirty without a commit = `ACTION CHECKPOINT/SPLIT`). On timeout (`exit 124`) or `exit 42` without a commit, split into `<= 12m` slices (never re-run whole with a longer timeout).
- **New sibling module over monolith editing:** for files `>~600` lines, place new logic and tests in fresh sibling files with a ~15-line wiring call in the monolith.
- **Targeted verification inside workers:** run only 1–2 touched test files + incremental `tsc` + `bash scripts/worker-gate.sh --preflight` + `bash scripts/sim-gate.sh`; never run full-repo `scripts/run-fast-tests.sh` or full `scripts/worker-gate.sh` sweeps inside workers.
- **Never hold a global lock across an LLM call:** `<git-common-dir>/kovo-dispatch-merge.lock` covers mechanical merge gates only (`withMergeLockReleased` in `scripts/lib/kovo-dispatch-merge-lock.mjs` releases it before `--auto-repair` spawns).

## Merging, greening & wall-time velocity

- **Merge clean branches within one pulse (<60s merged-tree gate):** any `clean + ahead` non-kernel branch `>15m` = `ACTION MERGE NOW` via `scripts/merge-stream.sh --push <branch>` (checks `verify.yml`, sets `main-red.lock` on failure, gates merged tree with `worker-gate.sh`, stamps `refs/notes/merge-gate`, fast-forwards `main` guarded by `.githooks/reference-transaction` from `scripts/install-main-guard.sh`), or batch ready branches via `merge-queue-daemon.mjs --once --push --cleanup-worktrees` / `merge-batch.mjs --remote-gate auto` ([`../recipes.md` §4](../recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes)).
- **Always push verified `main`:** always `git push origin main` after verified merges to `main` (via `--push` on the merge script/daemon or immediately after a passing merge batch). Never force-push, and never let workers push directly — only the coordinator/merge step pushes verified `main`.
- **Parallel greening & autonomous inner loops:** cluster red gates or Opus P0s via `scripts/kovo-dispatch-greening.mjs` + `--dag`; push mechanical loops into autonomous Claude workers (`--auto-repair`, `--kernel-review`, `--preflight-review`, background `scripts/kernel-redblue-loop.mjs`, active `run-babysitter.mjs`).
- **Wall-time discipline:** run `<60s` `node scripts/preflight-provider-canary.mjs` + a micro-cell before wide matrices; surface exact provider/HTTP errors on first failure; contract-test automation against real producer output; eliminate stragglers with equal-width shards; shift adversarial audits left.
