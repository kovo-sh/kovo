# Parallel Pulse, Post-Compaction Continuity & Autonomous Lease

## Post-compaction & wakeup continuity

Before parking on `swarm_wait` on every compaction resume and wakeup: run `node scripts/pool-scheduler.mjs status` and `node scripts/coord-backlog.mts next --limit 10`. If headroom is `> 25%`, immediately backfill disjoint streams (no fixed cap); claim a backlog row (`coord-backlog.mts claim <id>`) before you dispatch it, so the drainer does not ([`max-throughput/SKILL.md` §3](../../max-throughput/SKILL.md#3-continuous-backlog-drainer)). Park silently on `swarm_wait` only when nothing is backfillable.

## Parallel pulse (every ~30 minutes)

Run `scripts/parallel-pulse.sh` while a batch is in flight and act on its signals:

- `clean + ahead` → `scripts/merge-stream.sh <branch>` (the merge train pushes; except R3-05 kernel branches);
- unstarted P0 on free lease → launch; P0 lease-blocked → reclaim; unmeasured gate → start;
- `ACTION LEASE_IDLE_VIOLATION` → pop `nextQueue` immediately (below);
- `FOLLOW_THROUGH_DUE` → dispatch the next wave;
- `ACTION CLUSTER_UNDERUTILIZED` → silently launch Lanes 2–3 (`$0`/read-only);
- `GEMINI CHECK-IN OVERDUE` (`>60m` since `~/.config/guardian/last-consult`) → hard consult backstop ([`host-model-and-consults.md`](host-model-and-consults.md));
- otherwise emit zero user output and call `swarm_wait`.

## Strategic meta-loop (hourly + after each wave)

Run `node scripts/strategic-meta-pulse.mts --write-md` hourly and after every wave (`$0`, read-only, `<3s`). Exit 0 = all clear: stay silent. Exit 10 = a trigger tripped: post at most **one** data-backed `<pino-action>` card per hour for it. Show `~/runs/strategic-meta-review.md` as a live view when useful.

1. **Contention hubs & latency** (`CONTENTION_HUB_DETECTED`: median PR land > 15m, or ≥ 2 conflict deferrals on one file) → train-time generation ([AGENTS.md](../../../../AGENTS.md) Tenet 8) or a zero-hub leaf split.
2. **2nd-hit bug classes** (`REPEAT_BUG_CLASS_ESCALATE`: a file fixed ≥ 2 times without a gate) → branded ADT + `<2s` AST gate; never a 3rd point patch.
3. **Legacy deletion & complexity drift** (`LEGACY_COMPLEXITY_DRIFT`) → shrink monotonically toward one path.
4. **Manual room glue** (`AUTOMATE_GLUE_LOOP`: ≥ 4 single-job dispatches in an hour) → batch into a DAG or automate.
5. **Post-wave stopwatch harvest** (`HARVEST_SPRINT_PRACTICES`: a ≥ 3-job all-ok run closed) → encode the proven speedup into rules and gates.

Astra sweeps stay on demand; never auto-rotate them.

## Autonomous lease & non-parking invariant

Record timed or goal-boxed autonomous windows in `${KOVO_STATE_DIR:-~/.config/kovo}/autonomous-lease.json` ([`../recipes.md` §4](../recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes)):

1. **A scorecard never closes a lease:** only `goalMet: true`, `now >= untilIso`, `spentUsd >= spendCapUsd`, or an external `blocker` ends active work.
2. **No idle parking while active:** parking on `swarm_wait` with `0` active workers or benchmarks is forbidden. On `ACTION LEASE_IDLE_VIOLATION`, pop `nextQueue` (or top `kovo-why` reject) and dispatch immediately (overrides quiet-turn parking).
3. **What counts as live:** running `worker-registry.json` PIDs, files in `${KOVO_STATE_DIR:-~/.config/kovo}/active-jobs/` touched `<2h` (delete on completion), and local dispatch/benchmark processes.
4. **Keep `nextQueue` `>= 3` deep;** set `goalMet: true` in the same turn as the final report.
