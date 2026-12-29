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
 * Stale R3-05 reviews ride along (`staleKernelReviews`, never changing the stall verdict or exit): `staleKernelReviews`
 * (pure) lists every async kernel post-merge review of the post-merge review ledger (post-merge-review-state.mts fold,
 * `kernel-<id>` review ids) still unreviewed (`started`, `errored`, `orphaned`), plus every id the backlog scan still
 * reports open whatever its last verdict was: a rejected or advisory review that nothing closed blocks a release just the
 * same (22 of them went unseen until 2026-12-29). The open ids come from the train's last release-readiness record
 * (release-readiness.mts), so this stays git-free; without a record a settled review is not listed and
 * `RELEASE_READINESS_MISSING` says so on stderr. Listed once at least `KERNEL_REVIEW_SLA_MIN` old, counted from the first
 * start (its landing), else from the pending commit; an unreadable time is stale (`ageMin: null`, fail closed). Malformed
 * ledger lines are skipped and counted (`LEDGER_BAD_LINES n=…` on stderr, `ledgerBadLines` in --json): a stall still
 * exits 1; exit 2 only when the ledger has lines and none could be read (`watchdogExitCode`). A read fault on the
 * consumer record or the ledger (EACCES, EISDIR) prints `MERGE_TRAIN_WATCHDOG_READ_FAULT` and exits 3 (no verdict).
 *
 *   node scripts/lib/merge-train-stall-watchdog.mts [--json]   # exit 0 healthy, 1 stalled, 2 usage / unreadable queue
 *                                                               # or review ledger, 3 consumer/ledger read fault;
 *                                                               # text mode adds R305_REVIEW_STALE lines
 * The queue resolves like every queue reader (`KOVO_STATE_DIR` / the gate state dir, kovo-state-dir.mts).
 */
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { queuePath, readQueue } from './merge-train-queue-store.mts'
import { ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { type HoldView, heldBranches } from './merge-train-operator.mts'
import { liveStandingConsumer, standingConsumerPath } from './merge-train-standing-consumer.mts'
import { NO_LANDING_THRESHOLD_MS } from './merge-train-stall.mts'
import { kernelPostReviewId } from './kernel-post-merge-review-child-argv.mts'
import { ledgerPath, readLedger, resolveStateDir } from './post-merge-review-ledger.mts'
import { type ReviewState, foldReviewStates } from './post-merge-review-state.mts'
import {
  RELEASE_READINESS_FILE,
  type ReleaseBlocker,
  readReleaseReadiness,
} from './release-readiness.mts'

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

/** R3-05 post-merge review SLA: an async kernel review still unreviewed or open this long after its landing is stale. */
export const KERNEL_REVIEW_SLA_MIN = 120
export const KERNEL_REVIEW_STALE = 'R305_REVIEW_STALE'

export interface StaleKernelReview {
  /** The pending post-review id (`Post-review: pending <id>`). */
  readonly id: string
  /** Whole minutes since the review's first start (its landing); null when that time is unreadable. */
  readonly ageMin: number | null
  /** Tip sha of the range the review covers (its pending commit when no review ever started). */
  readonly targetSha: string
}

type OpenKernelReview = Extract<ReleaseBlocker, { readonly kind: 'kernel_review' }>

/** Kernel reviews unreviewed, or open in the backlog scan (`open`), at least `slaMin` old; oldest first. Pure. */
export function staleKernelReviews(
  states: Iterable<ReviewState>,
  open: readonly OpenKernelReview[],
  nowMs: number,
  slaMin: number = KERNEL_REVIEW_SLA_MIN,
): readonly StaleKernelReview[] {
  const unclosed = new Map(open.map(b => [b.id, b]))
  const found = new Map<string, { readonly since: string; readonly targetSha: string }>()
  for (const s of states) {
    const id = kernelPostReviewId(s.reviewId)
    if (id === null) continue
    const reviewed = s.attempt.kind === 'settled' || s.attempt.kind === 'skipped'
    if (reviewed && !unclosed.has(id)) continue
    const since = s.firstStartedAt ?? s.attempt.startedAt ?? ''
    found.set(id, { since, targetSha: s.attempt.range.head })
  }
  for (const b of unclosed.values())
    if (!found.has(b.id)) found.set(b.id, { since: b.since, targetSha: b.commit })
  const out = [...found].flatMap(([id, { since, targetSha }]): StaleKernelReview[] => {
    const startMs = Date.parse(since)
    const ageMin = Number.isFinite(startMs)
      ? Math.floor(Math.max(0, nowMs - startMs) / 60_000)
      : null
    return ageMin === null || ageMin >= slaMin ? [{ id, ageMin, targetSha }] : []
  })
  const rank = (r: StaleKernelReview): number => r.ageMin ?? Number.POSITIVE_INFINITY
  return out.sort((a, b) => rank(b) - rank(a) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
}

export function staleKernelReviewLine(r: StaleKernelReview): string {
  return `${KERNEL_REVIEW_STALE} id=${r.id} age_min=${r.ageMin ?? 'unknown'} target=${r.targetSha}`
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
  let ledger: ReturnType<typeof readLedger>
  let readiness: ReturnType<typeof readReleaseReadiness>
  try {
    consumer = liveStandingConsumer(standingConsumerPath(dirname(file)))
    ledger = readLedger(ledgerPath(resolveStateDir()))
    readiness = readReleaseReadiness(resolveStateDir())
  } catch (err) {
    // EACCES / EISDIR on the consumer record or review ledger: no verdict, never a fake stall (exit 1)
    const e = err as NodeJS.ErrnoException
    process.stderr.write(`${WATCHDOG_READ_FAULT} code=${e.code ?? 'unknown'}: ${e.message}\n`)
    return WATCHDOG_READ_FAULT_EXIT
  }
  const nowMs = Date.now()
  const v = evaluateConsumerStall(consumerStallInput(q, consumer?.pid ?? null, nowMs, claimerAlive))
  const open = (readiness?.blockers ?? []).filter(b => b.kind === 'kernel_review')
  const stale = staleKernelReviews(foldReviewStates(ledger.records).values(), open, nowMs)
  const badLines = ledger.malformed
  process.stdout.write(
    json
      ? `${JSON.stringify({ ...v, staleKernelReviews: stale, ledgerBadLines: badLines })}\n`
      : [consumerStallLine(v), ...stale.map(staleKernelReviewLine)].map(l => `${l}\n`).join(''),
  )
  if (readiness === null)
    process.stderr.write(
      `RELEASE_READINESS_MISSING ${RELEASE_READINESS_FILE}: settled reviews that are still open cannot be listed\n`,
    )
  if (badLines > 0)
    process.stderr.write(
      `${LEDGER_BAD_LINES} n=${badLines}: post-merge review ledger has ${badLines} malformed line(s) skipped; ` +
        `staleKernelReviews may be incomplete\n`,
    )
  return watchdogExitCode(v, { records: ledger.records.length, malformed: badLines })
}

export const LEDGER_BAD_LINES = 'LEDGER_BAD_LINES'
/** A consumer-record or review-ledger read fault (EACCES, EISDIR, ...): its own line and exit, never stall's 1. */
export const WATCHDOG_READ_FAULT = 'MERGE_TRAIN_WATCHDOG_READ_FAULT'
export const WATCHDOG_READ_FAULT_EXIT = 3

/**
 * The CLI exit: a stall always exits 1 (malformed ledger lines are skipped and counted, never masking a stall);
 * exit 2 only when the ledger has lines but none could be read (the stale list is wholly untrusted); else 0.
 */
function watchdogExitCode(
  v: ConsumerStallVerdict,
  ledger: { readonly records: number; readonly malformed: number },
): 0 | 1 | 2 {
  if (v.kind === 'stalled') return 1
  return ledger.malformed > 0 && ledger.records === 0 ? 2 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main(process.argv.slice(2))
