/**
 * Shard 1 of a sharded merge gate that started with no headless node passing shard headroom
 * (`remote-sharded-gate.mts` `req.placeFirst`): merge-batch places it exactly where its single-node gate would have
 * run (pick, headless rescue, local lease) and builds the `FirstShard` here:
 *   - `remoteFirstShard`: the leased headless pick, weighted by its scored free cores;
 *   - `localFirstShard`: the coordinator's own worktree gate (node host LOCAL_SHARD_HOST, so its tail batches are
 *     written in place by `deliverGateBatch`). Its process starts only after the worktree setup, so a cancel that
 *     lands first never spawns it, and a setup throw is an inconclusive spawn failure, never a hung shard set.
 */
import { appendFileSync } from 'node:fs'
import { LOCAL_SHARD_HOST } from './gate-batch-dispatch.mts'
import { exitStatus } from './merge-infra-verdict.mts'
import { type FirstShard, type ShardHandle, spawnShardProcess } from './remote-sharded-gate.mts'

/** A merge-gate pick as merge-batch holds it (`parsePickDecision`). */
interface Pick {
  readonly host: string
  readonly node: string
  readonly leaseId: string
  readonly scores: readonly { readonly node: string; readonly free: number }[]
}

/**
 * A pick's weight: the picked node's scored free cores (coordinator-reserve `scores[].free`) when positive. An
 * unscored pick (headless rescue, local) weighs 1: a one-shard gate's provisional plan is uniform whatever the
 * weight, so it only scales the logged `weights=` against a late joiner's probed capacity.
 */
function pickCapacity(pick: Pick, node: string): number {
  const free = pick.scores.find(s => s.node === node)?.free ?? 0
  return Number.isFinite(free) && free > 0 ? free : 1
}

export function remoteFirstShard(pick: Pick): FirstShard {
  const name = pick.node || pick.host
  const node = { name, host: pick.host, leaseId: pick.leaseId, capacity: pickCapacity(pick, name) }
  return { kind: 'remote', node }
}

/**
 * Shard 1 on the coordinator. `run(gateCmd, logPath, spawnNow)` sets the local worktree up, spawns the shard gate
 * command through `spawnNow` (cwd = the worktree) and resolves its status after the local gate's own post-pass work
 * (tsc seed promotion, build/ staging); `release` drops the local lease when the sharded gate ends.
 */
export function localFirstShard(
  pick: Pick,
  run: (gateCmd: string, logPath: string, spawnNow: typeof spawnShardProcess) => Promise<number>,
  release: () => void,
): FirstShard {
  const node = {
    name: 'local',
    host: LOCAL_SHARD_HOST,
    leaseId: '',
    capacity: pickCapacity(pick, 'local'),
  }
  return {
    kind: 'local',
    node,
    spawn: (cmd, logPath) => deferredShard(logPath, s => run(cmd, logPath, s)),
    release,
  }
}

function deferredShard(
  logPath: string,
  start: (spawnNow: typeof spawnShardProcess) => Promise<number>,
): ShardHandle {
  let child: ShardHandle | null = null
  let cancelled = false
  const done = start((argv, log, o) => {
    if (cancelled)
      return {
        done: Promise.resolve(exitStatus({ kind: 'signaled', signal: 'SIGTERM' })),
        cancel() {},
      }
    child = spawnShardProcess(argv, log, o)
    return child
  }).catch((err: unknown) => {
    const why = String((err as Error)?.message ?? err).split('\n')[0]
    appendFileSync(logPath, `\n[sharded-gate] local shard setup failed: ${why}\n`)
    return exitStatus({ kind: 'spawn_error', message: why })
  })
  return {
    done,
    cancel() {
      cancelled = true
      child?.cancel()
    },
  }
}
