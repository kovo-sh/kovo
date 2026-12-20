/**
 * Event-driven smart coalescing for the merge train (LAST-DATA-BACKED-FRUITS: b; merge-train-queue.mjs re-exports it
 * bound to its own claimable tickets). Each merge-train cycle pays a fixed gate overhead, so a claim that is short of
 * the target batch waits while sibling branches are visibly finishing their `pre-enqueue-check` (the last step before
 * a branch enqueues), and claims the moment waiting stops paying:
 *   - 0s: a `critical` (P0: open `fix-p0-*` fix-forward, red-lock / operator `--critical-reason` admission) ticket is
 *     claimable, a lone drum-lane ticket, the claimable set already fills the target batch, or ZERO live
 *     `pre-enqueue-check` leases (nothing else is about to enqueue), or a live `merge-gate` lease (`gate_in_flight`: a
 *     gate is already running, so a sibling finishing meanwhile rides the speculative pipeline, which now stays open
 *     until the head settles (merge-train-speculative.mts), instead of a window that only delays this claim);
 *   - otherwise poll every COALESCE_POLL_MS and claim at once when the target fills (`batch_full`), every in-flight
 *     sibling has arrived or finished (`siblings_arrived`), a P0 arrives (`p0`), a gate starts (`gate_in_flight`), an
 *     operator `--fast-lane` waits on the consumer flock this wait holds (`fast_lane_wait`, merge-train-fast-lane-wait.mts:
 *     the caller's drainRollingTrain then yields it the flock at the cycle boundary), or the window elapses.
 * Every call logs one `COALESCE_DECISION waited_ms=<n> queued=<n> active_pre_enqueue=<n> reason=<r>` line.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { readLeaseSnapshot } from './pool-leases.mjs'
import { claimLaneOf, entryPriority } from './merge-train-priority.mts'
import { activeDrumId, readActiveDrum } from './merge-train-drum.mts'
import { POST_JOB_KIND } from './post-job-placement.mts'
import type { FastLaneWait } from './merge-train-fast-lane-wait.mts'
import { assertNever } from './merge-infra-verdict.mts'

/** Smart coalesce window ceiling (KOVO_MERGE_COALESCE_MS overrides; an operator tunable, not a feature flag). */
export const COALESCE_WINDOW_MS = 60_000
/** Pool-lease kinds whose holders end by enqueueing a branch: the pre-enqueue check (pre-enqueue-check.mts). */
export const FEEDER_LEASE_KINDS: readonly string[] = Object.freeze([POST_JOB_KIND.preEnqueue])
const COALESCE_POLL_MS = 2000
/** Pool-lease kind of every merge gate run (merge-batch-default-gate.mts placement, pool-profiles.mjs JOB_PROFILES). */
const GATE_LEASE_KIND = 'merge-gate'
const COOLDOWN_LEASE_CALLER = 'kovo-dispatch:cooldown'

/** Coalesce window in ms: KOVO_MERGE_COALESCE_MS, else 60s (0 under the `node --test` runner). Invalid -> throws. */
export function coalesceWindowMs(env: Record<string, string | undefined> = process.env): number {
  const raw = env.KOVO_MERGE_COALESCE_MS
  if (raw === undefined || raw === '') return env.NODE_TEST_CONTEXT ? 0 : COALESCE_WINDOW_MS
  const ms = Number(raw)
  if (!Number.isFinite(ms) || ms < 0)
    throw new Error(`KOVO_MERGE_COALESCE_MS must be a non-negative number of ms (got '${raw}')`)
  return ms
}

/**
 * Live feeder leases (FEEDER_LEASE_KINDS) in the cross-process pool-leases ledger. Post-job cooldown leases
 * (kovo-dispatch-helpers.mjs recordCooldownLease) belong to jobs that already finished: never counted.
 */
export function countFeederLeases(opts: Parameters<typeof readLeaseSnapshot>[0] = {}): number {
  return readLeaseSnapshot(opts).leases.filter(
    l => FEEDER_LEASE_KINDS.includes(l.jobKind) && l.caller !== COOLDOWN_LEASE_CALLER,
  ).length
}

/** Live merge-gate leases (GATE_LEASE_KIND) in the cross-process pool-leases ledger: gates in flight now. */
function countGateLeases(opts: Parameters<typeof readLeaseSnapshot>[0] = {}): number {
  return readLeaseSnapshot(opts).leases.filter(l => l.jobKind === GATE_LEASE_KIND).length
}

export type CoalesceReason =
  | 'disabled'
  | 'empty'
  | 'p0'
  | 'drum_lane'
  | 'batch_full'
  | 'solo'
  | 'siblings_arrived'
  | 'gate_in_flight'
  | 'fast_lane_wait'
  | 'window_elapsed'
  | 'stopped'
  | 'lease_ledger_error'
export interface CoalesceResult {
  readonly waitedMs: number
  readonly queued: number
  /** Live pre-enqueue-check leases at the decision; null when the ledger was not (or could not be) read. */
  readonly feeders: number | null
  readonly targetBatchSize: number
  readonly reason: CoalesceReason
}
/**
 * What the consumer holding the flock does next with a coalesce decision (drainRollingTrain): `claim` the next head
 * batch, or `yield_fast_lane` (release the flock unclaimed: a waiting operator `--fast-lane` takes it next). Total over
 * CoalesceReason: a new reason fails to compile until it names its turn, so no reason silently claims past a fast lane.
 */
export type CoalesceTurn = 'claim' | 'yield_fast_lane'
export function coalesceTurn(result: CoalesceResult): CoalesceTurn {
  const { reason } = result
  switch (reason) {
    case 'fast_lane_wait':
      return 'yield_fast_lane'
    case 'disabled':
    case 'empty':
    case 'p0':
    case 'drum_lane':
    case 'batch_full':
    case 'solo':
    case 'siblings_arrived':
    case 'gate_in_flight':
    case 'window_elapsed':
    case 'stopped':
    case 'lease_ledger_error':
      return 'claim'
    default:
      return assertNever(reason)
  }
}
export interface CoalesceOpts {
  /** The tickets the next claim would take (the queue's claimable set, re-read every poll). */
  readonly claimable: () => readonly { readonly priority?: unknown }[]
  /** The batch size the next claim would take (merge-train-batch-size.mts coalesceTargetSize). */
  readonly targetBatchSize: () => number
  readonly log: (msg: string) => void
  /** The live fast-lane wait on the consumer flock this wait holds (drainRollingTrain: fastLaneWaitBeside). */
  readonly fastLaneWait: () => FastLaneWait | null
  readonly windowMs?: number
  /** The DBR engine's active drum id (null = none): a lone ticket feeding it never waits. */
  readonly activeDrum?: () => string | null
  readonly feeders?: () => number
  /** Merge gates in flight (default: live `merge-gate` leases); any one ends the wait. */
  readonly gatesInFlight?: () => number
  readonly pollMs?: number
  readonly sleep?: (ms: number) => Promise<unknown>
  readonly now?: () => number
  readonly stopped?: () => boolean
}

const hasP0 = (tickets: readonly { readonly priority?: unknown }[]): boolean =>
  tickets.some(e => entryPriority(e) === 'critical')

/**
 * Hold a short-of-target claimable set for up to `windowMs` while sibling `pre-enqueue-check` leases are live, so
 * concurrently finishing branches batch into one gate (decision table in the module doc). A ledger read error ends
 * the wait (logged): coalescing only ever delays, it never blocks a landing.
 */
export async function coalesceSingleTicket({
  claimable,
  targetBatchSize,
  log,
  fastLaneWait,
  windowMs = coalesceWindowMs(),
  activeDrum = () => activeDrumId(readActiveDrum(process.env)),
  feeders = countFeederLeases,
  gatesInFlight = countGateLeases,
  pollMs = COALESCE_POLL_MS,
  sleep = delay,
  now = Date.now,
  stopped = () => false,
}: CoalesceOpts): Promise<CoalesceResult> {
  let tickets = claimable()
  let target = targetBatchSize()
  let active: number | null = null
  let waitedMs = 0
  const done = (reason: CoalesceReason): CoalesceResult => {
    const pre = active === null ? 'unknown' : String(active)
    log(
      `COALESCE_DECISION waited_ms=${waitedMs} queued=${tickets.length} active_pre_enqueue=${pre} ` +
        `reason=${reason} target=${target} window_ms=${windowMs}`,
    )
    return { waitedMs, queued: tickets.length, feeders: active, targetBatchSize: target, reason }
  }
  const readFeeders = (): number | null => {
    try {
      return feeders()
    } catch (err) {
      log(`coalesce: lease ledger unreadable (${(err as Error)?.message ?? err}); not waiting`)
      return null
    }
  }
  /** Why a gate / ledger read ends the wait now (null: keep waiting); an unreadable ledger never holds the claim. */
  const gateStop = (): 'gate_in_flight' | 'lease_ledger_error' | null => {
    try {
      return gatesInFlight() > 0 ? 'gate_in_flight' : null
    } catch (err) {
      log(`coalesce: lease ledger unreadable (${(err as Error)?.message ?? err}); not waiting`)
      return 'lease_ledger_error'
    }
  }
  if (!(windowMs > 0)) return done('disabled')
  if (tickets.length === 0) return done('empty')
  if (hasP0(tickets)) return done('p0')
  // A drum-lane ticket (high, feeding the active drum) claims ahead of every sibling's lane: it never waits either.
  if (
    tickets.length === 1 &&
    claimLaneOf(tickets[0]!, { boostMs: 0, nowMs: Number.NaN }, activeDrum()) === 'drum'
  )
    return done('drum_lane')
  if (tickets.length >= target) return done('batch_full')
  active = readFeeders()
  if (active === null) return done('lease_ledger_error')
  if (active === 0) return done('solo')
  const gate = gateStop()
  if (gate) return done(gate)
  const start = now()
  const deadline = start + windowMs
  log(
    `coalesce: ${tickets.length}/${target} claimable ticket(s); waiting up to ${windowMs}ms for ` +
      `${active} active pre-enqueue-check lease(s)`,
  )
  let reason: CoalesceReason = 'window_elapsed'
  while (now() < deadline) {
    if (stopped()) {
      reason = 'stopped'
      break
    }
    await sleep(Math.min(pollMs, Math.max(1, deadline - now())))
    // The flock this wait holds is what a waiting `--fast-lane` needs: end the wait, never sit the window out.
    if (fastLaneWait()) {
      reason = 'fast_lane_wait'
      break
    }
    tickets = claimable()
    target = targetBatchSize()
    if (hasP0(tickets)) {
      reason = 'p0'
      break
    }
    if (tickets.length >= target) {
      reason = 'batch_full'
      break
    }
    active = readFeeders()
    if (active === null) {
      reason = 'lease_ledger_error'
      break
    }
    if (active === 0) {
      reason = 'siblings_arrived'
      break
    }
    const stop = gateStop()
    if (stop) {
      reason = stop
      break
    }
  }
  waitedMs = now() - start
  return done(reason)
}
