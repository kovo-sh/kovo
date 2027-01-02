#!/usr/bin/env node
// @coord-callable: merge-train consumer stall watchdog (MERGE_TRAIN_CONSUMER_STALLED alert, exit 1)
/**
 * Merge-train consumer stall watchdog. `merge-train-stall.mts` `evaluateTrainStall` explains why a train with a
 * consumer is not landing (`no_landing`, `long_lock`, `dead_claims`); this check answers the question before it: is
 * anything consuming the queue at all? It reads the queue file (merge-train-queue-store.mts `readQueue`) and the standing
 * consumer's liveness record (merge-train-standing-consumer.mts `liveStandingConsumer`) and alerts
 * `MERGE_TRAIN_CONSUMER_STALLED` when ready tickets wait while nothing is in flight and either
 *   - `consumer_dead`: no live standing consumer drains the queue (record absent, pid gone, or pid reused), or
 *   - `idle_queue`:    the oldest ready ticket has waited >= NO_LANDING_THRESHOLD_MS (the train's own no-landing
 *                      decision threshold, never a new number), or its age is unreadable (fails closed).
 * An `in_flight` ticket counts as work in flight only while its claimer is alive (the queue's own boot-safe probe,
 * boot-safe-lock.mts `ownerAlive` over `claimedBy` + `claimOwner`): a ticket claimed by a dead process consumes nothing.
 * Healthy: no ready ticket (operator-held tickets are not ready), a live-claimed ticket in flight, or a young queue
 * with a live consumer. `evaluateConsumerStall` is pure; the CLI only gathers its input (no git, no spawn: well under 1s).
 *
 * A read fault on the consumer record (EACCES, EISDIR) prints `MERGE_TRAIN_WATCHDOG_READ_FAULT` and exits 3 (no verdict).
 *
 *   node scripts/lib/merge-train-stall-watchdog.mts [--json]   # exit 0 healthy, 1 stalled, 2 usage / unreadable queue,
 *                                                               # 3 consumer read fault
 * The queue resolves like every queue reader (`KOVO_STATE_DIR` / the gate state dir, kovo-state-dir.mts).
 */
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { queuePath, readQueue } from './merge-train-queue-store.mts'
import { ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { type HoldView, heldBranches } from './merge-train-operator.mts'
import { liveStandingConsumer, standingConsumerPath } from './merge-train-standing-consumer.mts'
import { NO_LANDING_THRESHOLD_MS } from './merge-train-stall.mts'

export const CONSUMER_STALLED = 'MERGE_TRAIN_CONSUMER_STALLED'

export interface ConsumerStallInput {
  readonly nowMs: number
  /** Ready tickets: `queued` and not under a live operator hold. */
  readonly queued: number
  /** `in_flight` tickets whose claimer is alive (dead claims are not work in flight). */
  readonly inFlight: number
  /** Enqueue time of the oldest ready ticket; null when no ready ticket carries a parseable time. */
  readonly oldestQueuedAtMs: number | null
  /** The live standing consumer's pid, null when none is live. */
  readonly consumerPid: number | null
}

interface StallFacts {
  readonly queued: number
  readonly inFlight: number
  /** Whole minutes the oldest ready ticket has waited; null when no ready ticket or its age is unreadable. */
  readonly ageMin: number | null
  readonly consumerPid: number | null
}

export type ConsumerStallVerdict =
  | (StallFacts & {
      readonly kind: 'healthy'
      readonly reason: 'queue_empty' | 'in_flight' | 'young_queue'
    })
  | (StallFacts & {
      readonly kind: 'stalled'
      readonly code: typeof CONSUMER_STALLED
      readonly cause: 'consumer_dead' | 'idle_queue'
    })

/** The watchdog verdict (see the module doc). Pure. */
export function evaluateConsumerStall(i: ConsumerStallInput): ConsumerStallVerdict {
  const ageMs = i.oldestQueuedAtMs === null ? null : Math.max(0, i.nowMs - i.oldestQueuedAtMs)
  const facts: StallFacts = {
    queued: i.queued,
    inFlight: i.inFlight,
    ageMin: i.queued > 0 && ageMs !== null ? Math.floor(ageMs / 60_000) : null,
    consumerPid: i.consumerPid,
  }
  if (i.queued === 0) return { ...facts, kind: 'healthy', reason: 'queue_empty' }
  const stalled = (cause: 'consumer_dead' | 'idle_queue'): ConsumerStallVerdict => ({
    ...facts,
    kind: 'stalled',
    code: CONSUMER_STALLED,
    cause,
  })
  // Nothing drains the queue: no live standing consumer and no live claimer holding a ticket in flight.
  if (i.consumerPid === null && i.inFlight === 0) return stalled('consumer_dead')
  if (i.inFlight > 0) return { ...facts, kind: 'healthy', reason: 'in_flight' }
  if (ageMs === null || ageMs >= NO_LANDING_THRESHOLD_MS) return stalled('idle_queue')
  return { ...facts, kind: 'healthy', reason: 'young_queue' }
}

interface QueueTicket {
  readonly branch: string
  readonly state: string
  readonly enqueuedAt?: string | null
  readonly updatedAt?: string | null
  readonly claimedBy?: unknown
  readonly claimOwner?: unknown
}

/** Is this ticket's claimer alive? The queue's boot-safe claim probe (merge-train-queue.mjs `pidAliveIn`). */
export type ClaimAlive = (e: QueueTicket) => boolean

const claimerAlive: ClaimAlive = e => ownerAlive(e.claimedBy, parseBootIdentity(e.claimOwner))

/** The pure input from one queue snapshot + the live consumer's pid + a claimer liveness probe. */
export function consumerStallInput(
  q: { readonly entries: readonly QueueTicket[]; readonly holds?: HoldView['holds'] },
  consumerPid: number | null,
  nowMs: number,
  claimAlive: ClaimAlive,
): ConsumerStallInput {
  const held = heldBranches(q)
  const ready = q.entries.filter(e => e.state === 'queued' && !held.has(e.branch))
  const times = ready.map(e => Date.parse(e.enqueuedAt ?? e.updatedAt ?? ''))
  return {
    nowMs,
    queued: ready.length,
    inFlight: q.entries.filter(e => e.state === 'in_flight' && claimAlive(e)).length,
    // One unreadable time makes the oldest age unknown (fail closed), never silently younger.
    oldestQueuedAtMs: times.length && times.every(Number.isFinite) ? Math.min(...times) : null,
    consumerPid,
  }
}

export function consumerStallLine(v: ConsumerStallVerdict): string {
  const facts = `queued=${v.queued} in_flight=${v.inFlight} age_min=${v.ageMin ?? 'unknown'} consumer_pid=${v.consumerPid ?? 'none'}`
  return v.kind === 'stalled'
    ? `${v.code} cause=${v.cause} ${facts}`
    : `MERGE_TRAIN_CONSUMER_HEALTHY reason=${v.reason} ${facts}`
}

function main(argv: readonly string[]): number {
  const json = argv.includes('--json')
  const unknown = argv.filter(a => a !== '--json')
  if (unknown.length) {
    process.stderr.write(`merge-train-stall-watchdog: unknown argument(s) ${unknown.join(' ')}\n`)
    process.stderr.write('usage: node scripts/lib/merge-train-stall-watchdog.mts [--json]\n')
    return 2
  }
  const file = queuePath()
  let q: ReturnType<typeof readQueue>
  try {
    q = readQueue(file)
  } catch (err) {
    process.stderr.write(
      `merge-train-stall-watchdog: queue unreadable: ${(err as Error).message}\n`,
    )
    return 2
  }
  let consumer: ReturnType<typeof liveStandingConsumer>
  try {
    consumer = liveStandingConsumer(standingConsumerPath(dirname(file)))
  } catch (err) {
    // EACCES / EISDIR on the consumer record: no verdict, never a fake stall (exit 1)
    const e = err as NodeJS.ErrnoException
    process.stderr.write(`${WATCHDOG_READ_FAULT} code=${e.code ?? 'unknown'}: ${e.message}\n`)
    return WATCHDOG_READ_FAULT_EXIT
  }
  const v = evaluateConsumerStall(
    consumerStallInput(q, consumer?.pid ?? null, Date.now(), claimerAlive),
  )
  process.stdout.write(`${json ? JSON.stringify(v) : consumerStallLine(v)}\n`)
  return v.kind === 'stalled' ? 1 : 0
}

/** A consumer-record read fault (EACCES, EISDIR, ...): its own line and exit, never stall's 1. */
export const WATCHDOG_READ_FAULT = 'MERGE_TRAIN_WATCHDOG_READ_FAULT'
export const WATCHDOG_READ_FAULT_EXIT = 3

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main(process.argv.slice(2))
