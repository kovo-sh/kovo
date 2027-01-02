/**
 * Merge-gate-class placement of a MAIN_RED base re-run (merge-batch-main-red's test re-run and
 * merge-batch-main-red-checks' check re-run, `local` parked). The re-run is part of a merge gate, so it is placed by
 * the sharded merge gate's own one-node rule (remote-sharded-gate `defaultShardedGateDeps().placeNodes`): a
 * SHARD_GATE_MIN_HEADROOM pick, then the shard floor pick (pool-headroom `selectShardFloorNode`: admission, gate cap,
 * RAM, no CPU headroom floor), each a leased `merge-gate` placement. Gate work runs in kovo-gates.slice and outranks
 * worker load, so a pool saturated by worker jobs still places it; a round that leaves >= 2 online headless nodes
 * unplaced records (refreshes) the merge-gate demand, pausing non-gate heavy admissions until a slot frees.
 *
 *   - placed: the lease rides the remote run (post-job-remote-offload `runOnPlacedPoolNodeAtRef`: held, released).
 *   - none placeable now: re-probe every merge-gate placement poll (`attachPollMs`) within the run's own wall budget
 *     (`budgetMs`, the command's registered gate budget). A probe that reaches no online node waits like a busy pool:
 *     one short network gap of this host must not throw away a whole group's gate. One `BASE_RERUN_GATE_PLACEMENT`
 *     line per wait, and its file on the admission board until the wait ends. Past the budget it is unplaced, the
 *     caller's fail-closed inconclusive verdict: `capacity` for a busy pool, `routing` when the last probe reached no
 *     online node.
 */
import { endJobWait, newJobWait, noteWaitAnswer, standJobWait } from './pool-critical-waiter.mts'
import type { PoolPlacement } from './post-job-remote-offload.mts'
import type { ShardedGateDeps } from './remote-sharded-gate.mts'

/** The sharded gate's placement seams a base re-run uses (production: `defaultShardedGateDeps()`). */
export type BaseRerunGate = Pick<ShardedGateDeps, 'placeNodes' | 'attachPollMs' | 'sleep' | 'now'>

/** The production gate placement (the pool / sharding libs load lazily, only when `local` is parked). */
export const loadBaseRerunGate = async (): Promise<BaseRerunGate> =>
  (await import('./remote-sharded-gate.mts')).defaultShardedGateDeps()

/** One leased merge-gate-class node for the re-run `label`, waiting for a slot within `budgetMs`. */
export function gatePlacement(
  gate: BaseRerunGate,
  o: { readonly label: string; readonly budgetMs: number; readonly say: (line: string) => void },
): () => Promise<PoolPlacement> {
  return async () => {
    const start = gate.now()
    const awaited = new AbortController().signal // the caller awaits every wait: never ended early
    const wait = newJobWait('merge-gate', true)
    try {
      for (;;) {
        // A non-`full` lane: no solo rule, one node leased.
        const round = await gate.placeNodes('graph', 1, [])
        const [node] = round.nodes
        if (node) return { node: node.name, host: node.host, leaseId: node.leaseId }
        const busy = round.unplaced.join(',')
        const elapsedMs = gate.now() - start
        const pollMs = await gate.attachPollMs()
        if (elapsedMs + pollMs > o.budgetMs)
          return busy
            ? {
                unplaced: `gate placement: no gate slot within ${o.budgetMs}ms (busy: ${busy})`,
                cause: 'capacity',
              }
            : {
                unplaced: `gate placement: no online headless pool node within ${o.budgetMs}ms`,
                cause: 'routing',
              }
        const secs = (ms: number) => Math.round(ms / 1000)
        o.say(
          `BASE_RERUN_GATE_PLACEMENT label=${o.label} wait busy=${busy || 'none_online'} (${secs(elapsedMs)}s/${secs(o.budgetMs)}s)`,
        )
        noteWaitAnswer(wait, null)
        standJobWait(wait)
        await gate.sleep(pollMs, awaited)
      }
    } finally {
      endJobWait(wait)
    }
  }
}
