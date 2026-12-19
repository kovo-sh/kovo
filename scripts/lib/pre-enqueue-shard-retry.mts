/**
 * Cross-node retry of one inconclusive pre-enqueue fanout shard (`pre-enqueue-sharded.mts`): a test shard's handed
 * files and shard 1's tsc + static checks take the same loop. Each attempt places on a pool node whose name and host
 * differ from every node already tried; a `stranded` fault is never retried (it is the caller's verdict), a
 * conclusive result ends the loop, and no candidate / no placement / a cancelled dispatch stop it with the last
 * result. The caller wires placement (leased headroom pick) and the run (remote-gate under the lease) as seams.
 */
import type { RetryPick, ShardResult } from './pre-enqueue-shard-run.mts'

interface RetryNode {
  readonly node: string
  readonly host: string
}
interface PoolNode {
  readonly name: string
  readonly host?: string
}
export type RetryPlacement = Extract<RetryPick, { action: 'place' }>
/** What a retry re-runs: shard 1's tsc + static (`'checks'`, the full checks role) or a test shard's handed files. */
export type RetryJob = 'checks' | readonly string[]

/** A test shard gets two cross-node retries; shard 1's checks one: a second inconclusive defers to the merge gate. */
const SHARD_RETRIES = 2
const CHECKS_RETRIES = 1

export interface ShardRetry<P extends PoolNode> {
  /** 1-based shard number (log label). */
  readonly shard: number
  readonly job: RetryJob
  readonly pool: readonly P[]
  readonly cancelled: () => boolean
  /** One leased placement among `candidates` (bounded wait inside); `label` names the shard for the waiter. */
  readonly pick: (candidates: P[], label: string) => Promise<RetryPick>
  /** `job` on `placement`, under its lease. */
  readonly run: (placement: RetryPlacement, job: RetryJob) => Promise<ShardResult>
  readonly say: (line: string) => void
}

export async function retryShard<P extends PoolNode>(
  first: RetryNode,
  initial: ShardResult,
  o: ShardRetry<P>,
): Promise<ShardResult> {
  const tried: RetryNode[] = [first]
  const label = `shard ${o.shard}${o.job === 'checks' ? ' checks' : ''}`
  const retries = o.job === 'checks' ? CHECKS_RETRIES : SHARD_RETRIES
  let result = initial
  for (
    let n = 1;
    n <= retries && result.kind === 'inconclusive' && result.fault !== 'stranded';
    n++
  ) {
    const candidates = o.pool.filter(p => tried.every(t => t.node !== p.name && t.host !== p.host))
    if (o.cancelled() || !candidates.length) break
    const placement = await o.pick(candidates, label)
    // A wait outlived the bounded poll; a refuse is permanent (every candidate's role refuses the job).
    if (placement.action !== 'place') {
      o.say(`pre-enqueue retry ${label}: no retry node (${placement.action}: ${placement.reason})`)
      break
    }
    tried.push(placement)
    o.say(
      `pre-enqueue retry ${label} attempt ${n}/${retries} on ${placement.node}: ${result.detail}`,
    )
    result = await o.run(placement, o.job)
  }
  return result
}
