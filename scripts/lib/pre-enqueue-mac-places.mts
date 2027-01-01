/**
 * The leased picks of one pre-queue check: among tests-only machines for the turns of pre-enqueue-mac-wait.mts, and the
 * late-join looks of its stream.
 */
import { type JobWait, newJobWait } from './pool-critical-waiter.mts'
import type { MacPlaces } from './pre-enqueue-mac-wait.mts'
import type { ShardLine } from './pre-enqueue-shard-line.mts'
import {
  holdShardLease,
  type LateJoin,
  type PeerPick,
  placePreEnqueuePeers,
  type preEnqueuePoolLibs,
} from './pre-enqueue-shard-run.mts'

type Lib = Awaited<ReturnType<typeof preEnqueuePoolLibs>>
type Rows = Parameters<typeof placePreEnqueuePeers>[1]

export const macPlaces = <N extends Rows[number]>(o: {
  readonly lib: Lib
  readonly line: ShardLine
  /** The leases of this check that no run holds yet. */
  readonly pending: Set<string>
  /** The stream wants no more nodes: a pick then ends the check's place in `line`. */
  readonly queueOver: () => boolean
  readonly pollMs: number
  readonly say: (line: string) => void
}): MacPlaces<PeerPick, N> => {
  // It never stands on the admission board: only a check that waits for a Linux worker does (post-job-placement.mts).
  // Whether the check has a machine by now is not known here: its plan, checks step and files each wait on their own.
  const wait = newJobWait('pre-enqueue-check', false, null)
  return {
    pollMs: o.pollMs,
    pick: async nodes => {
      const { picks, soon } = await placePreEnqueuePeers(o.lib, nodes, [], 1, o.line, o.say, wait)
      const pick = picks[0]
      if (!pick) return soon ? 'busy' : 'none'
      o.pending.add(pick.leaseId)
      if (o.queueOver()) o.line.leave()
      return pick
    },
    release: async pick => {
      o.pending.delete(pick.leaseId)
      await holdShardLease(pick.leaseId, async () => undefined, o.say)
    },
  }
}

/** The looks of a stream at the nodes that `open` lists then. One at the machines alone asks no other node anything. */
export function lateProbe<N extends Rows[number]>(o: {
  readonly lib: Lib
  readonly line: ShardLine
  /** The leases of this check that no run holds yet. */
  readonly pending: Set<string>
  readonly open: () => readonly N[]
  readonly wait: JobWait
  readonly say: (line: string) => void
}): LateJoin['probe'] {
  /** What the last look at all nodes left wanted of the others: the check stays in line for them. */
  let others: readonly string[] = []
  return async (held, limit, among) => {
    const open = o.open()
    const machines = open.filter(n => n.testsOnly === true)
    const pool = among === 'every' ? open : machines
    if (!pool.length) return []
    const besides = among === 'every' ? [] : others
    const { lib, line, say, wait } = o
    const got = await placePreEnqueuePeers(lib, pool, held, limit, line, say, wait, besides)
    if (among === 'every') others = got.wanted.filter(n => !machines.some(m => m.name === n))
    for (const p of got.picks) o.pending.add(p.leaseId)
    return got.picks.map(({ node, host, leaseId }) => ({ node: { node, host }, leaseId }))
  }
}
