/**
 * What the ended shards of one gate prove (sharded-gate-run.mts runs them): each shard's verdict, the files of a shard that
 * another host cleared, and whether every selected file ran exactly once (`ledgerProblems`).
 */
import { existsSync, readFileSync } from 'node:fs'
import {
  type BatchDispatch,
  settleLostShard,
  type ShardLoss,
  shardLossText,
} from './gate-batch-dispatch.mts'
import {
  gateVerdict,
  type InfraVerdict,
  verdictExitsReading,
  WORKER_GATE_EXITS,
} from './merge-infra-verdict.mts'
import type { Shard } from './remote-sharded-gate.mts'
import { checkLaneProblems } from './sharded-gate-check-lane.mts'
import {
  countedRunProblems,
  type CrossHostRetryOutcome,
  type TimedOutShard,
} from './sharded-gate-cross-host-retry.mts'
import type { ShardRun } from './sharded-gate-run.mts'
import type { TestsOnlyShares } from './tests-only-gate.mts'

const GATE_VERDICT_RE = /^worker-gate: (?:PASS|FAIL) \(\d+s\)\s*$/m

const readLog = (path: string) => (existsSync(path) ? readFileSync(path, 'utf8') : '')

/** A shard that failed on timeouts alone while the gate went on. `retried`: null until its cross-host retry ended. */
export interface HeldShard {
  readonly at: TimedOutShard
  retried: CrossHostRetryOutcome | null
}

/** A shard whose node was lost before it gave a verdict: nothing it ran counts. */
export interface LostShard {
  /** The batches it was handed: their files are in another shard or in the queue again. */
  readonly batches: number
  /** Another node or the queue has its files (a check shard's checks: another node). */
  taken: boolean
}

/**
 * An ended shard's verdict: conclusive only when it printed a worker-gate verdict (`settleLostShard`). Exit 75 is `setup`
 * (node unreachable / worker-gate INFRA_FAULT): its node is lost, never a FAIL.
 */
export function shardVerdict(
  lost: ShardLoss | null,
  code: number,
  output: string,
  label: string,
): InfraVerdict<'pass' | 'fail'> {
  const own = () =>
    gateVerdict(
      code,
      label,
      verdictExitsReading(WORKER_GATE_EXITS.codes, c =>
        GATE_VERDICT_RE.test(output) ? (c === 0 ? 'pass' : 'fail') : null,
      ),
    )
  return settleLostShard(lost, label, own, v => v === 'fail')
}

/** The failed gate's head names the last try its failure rests on. */
export function lastTryNote(label: string, retried: CrossHostRetryOutcome | null): string {
  if (retried?.kind !== 'fail_stands' || !retried.lastTry) return ''
  return `[sharded-gate] ${label}: timed out on a second host too, then failed its last try, alone on ${retried.lastTry.name}\n`
}

/** The held shards whose timeouts another host passed, with that retry. */
export function clearedShards(held: ReadonlyMap<number, HeldShard>) {
  return [...held].flatMap(([i, { at, retried }]) =>
    retried?.kind === 'host_cleared' ? [{ i, at, retried }] : [],
  )
}

/** Ledger problems that leave a selected file unverified (empty = every file ran exactly once). */
export function ledgerProblems(
  run: ShardRun,
  dispatch: BatchDispatch,
  shards: readonly Shard[],
  held: ReadonlyMap<number, HeldShard>,
  lost: ReadonlyMap<number, LostShard>,
  side: TestsOnlyShares,
): string[] {
  const out: string[] = []
  const cleared = clearedShards(held)
  for (const { i, retried } of cleared)
    out.push(...countedRunProblems(shards[i].spec, retried.runs, run.lib.aggregateGateShards))
  for (const [i, l] of dispatch.ledgers.entries()) {
    const spec = shards[i].spec
    const gone = lost.get(i)
    if (gone) {
      if (!gone.taken) out.push(`shard ${spec}: its node was lost and no other took its files`)
      continue
    }
    if (held.has(i)) {
      if (!cleared.some(c => c.i === i)) out.push(`shard ${spec}: its timeouts were never cleared`)
      continue
    }
    if (l.lost) out.push(`shard ${spec}: ${shardLossText(l.lost)}`)
    for (const c of l.claimed) out.push(`shard ${spec}: batch ${c.n} claimed but never finished`)
  }
  if (dispatch.pending().length > 0)
    out.push(`${dispatch.pending().length} tail batch(es) never dispatched`)
  // A held shard ran only the files its own verdicts pass; its retries ran its timed-out ones, each file once.
  // A lost shard ran nothing that counts. The check shard is first, also when another node took it over.
  const ran = shards.flatMap((s, i) => (lost.has(i) ? [] : [{ s, i }]))
  const checksFirst = [
    ...ran.filter(({ s }) => s.role === 'checks'),
    ...ran.filter(({ s }) => s.role !== 'checks'),
  ]
  const shardsRan = [
    ...checksFirst.map(({ s, i }) => ({
      spec: s.spec,
      head: held.get(i)?.at.passed ?? s.files,
      batches: held.has(i) ? [] : dispatch.ledgers[i].done.map(d => d.files),
      output: readLog(s.logPath),
    })),
    ...cleared.flatMap(({ i, retried }) =>
      retried.runs.map(r => ({
        spec: shards[i].spec,
        head: r.passed,
        batches: [],
        output: r.output,
      })),
    ),
    ...side.shares.map(s => ({ spec: s.node.name, head: s.proven, batches: [], output: '' })),
  ]
  const c = run.lib.verifyExactCover(
    run.selection,
    shardsRan.flatMap(s => [s.head, ...s.batches]),
  )
  if (!c.ok)
    out.push(
      `heads + finished batches are not an exact cover (missing=${c.missing.length}, ` +
        `duplicated=${c.duplicated.length}, extraneous=${c.extraneous.length})`,
    )
  out.push(...checkLaneProblems(run.checkLane, run.selection, shardsRan, run.lib.verifyExactCover))
  return out
}
