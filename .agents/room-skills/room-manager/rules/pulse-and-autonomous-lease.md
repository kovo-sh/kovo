# Parallel Pulse, Post-Compaction Continuity & Autonomous Lease

## Post-compaction & wakeup continuity

Before parking on `swarm_wait` on every compaction resume and wakeup: run `node scripts/pool-scheduler.mjs status` and check `~/.config/kovo/recall-queue.md` (`node scripts/recall-feeder.mjs status`). If headroom `> 25%` and `< 32` streams are active, immediately backfill disjoint streams up to AIMD cap 32 ([`max-throughput/SKILL.md` §3](../../max-throughput/SKILL.md#3-continuous-aimd-feeder--kernel-post-review-lane)). Park silently on `swarm_wait` only when nothing is backfillable.

## Parallel pulse (every ~30 minutes)

Run `scripts/parallel-pulse.sh` while a batch is in flight and act on its signals:

- `clean + ahead` → merge + push (except R3-05 kernel branches);
- unstarted P0 on free lease → launch; P0 lease-blocked → reclaim; unmeasured gate → start;
- `ACTION LEASE_IDLE_VIOLATION` → pop `nextQueue` immediately (below);
- `FOLLOW_THROUGH_DUE` → dispatch the next wave;
- `ACTION CLUSTER_UNDERUTILIZED` → silently launch Lanes 2–3 (`$0`/read-only);
- `GEMINI CHECK-IN OVERDUE` (`>60m` since `~/.config/kovo/last-consult`) → hard consult backstop ([`host-model-and-consults.md`](host-model-and-consults.md));
- otherwise emit zero user output and call `swarm_wait`.

## Autonomous lease & non-parking invariant

Record timed or goal-boxed autonomous windows in `${KOVO_STATE_DIR:-~/.config/kovo}/autonomous-lease.json` ([`../recipes.md` §4](../recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes)):

1. **A scorecard never closes a lease:** only `goalMet: true`, `now >= untilIso`, `spentUsd >= spendCapUsd`, or an external `blocker` ends active work.
2. **No idle parking while active:** parking on `swarm_wait` with `0` active workers or benchmarks is forbidden. On `ACTION LEASE_IDLE_VIOLATION`, pop `nextQueue` (or top `kovo-why` reject) and dispatch immediately (overrides quiet-turn parking).
3. **What counts as live:** running `worker-registry.json` PIDs, files in `${KOVO_STATE_DIR:-~/.config/kovo}/active-jobs/` touched `<2h` (delete on completion), and local dispatch/benchmark processes.
4. **Keep `nextQueue` `>= 3` deep;** set `goalMet: true` in the same turn as the final report.
