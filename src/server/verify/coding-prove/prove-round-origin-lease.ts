/**
 * Round origin-lease custody (`layer: verify`): the exclusive quiesce leases and the sentinel-lock hold a proof round
 * session acquires over the {@link ProveHostCore} ledgers, reads for its settlement clock and releases at round end.
 */
import {
  type NoOriginTurn,
  OriginQuiesceError,
  type QuiesceHoldKind,
} from '../../boundary/transport/origin-quiesce-barrier.ts'
import { type Err, isErr, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { assertNever } from '../../run-status.ts'
import type { HopDial } from './prove-fork-round-ledger.ts'
import type { ProveHostCore, RoundQuiesceHold } from './prove-host-core.ts'
import type { QuiesceLeaseEnd } from './prove-host-port-seams.ts'
import { FS_SENTINEL_LOCK_KEY } from './prove-host-ports.ts'
import type { QueueWaitCredit } from './prove-realm-microtasks.ts'
import type { RoundState } from './prove-round-state.ts'
import type { SettlementHoldRead } from './prove-settlement-clock.ts'
import { roundPlaneLanesOf } from './prove-state-plane-domain.ts'

/**
 * The proof round session's exclusive lease on `origin`, acquired on its first hop there (`null` when the port is
 * `unavailable`). Every later hop of the session on that origin re-enters the same hold, so a round never waits on
 * itself; a refused one (`wait_timeout` / `aborted` / `barrier_disposed`) is thrown at each of those hops.
 * The round `clock` is paused while the acquisition queues behind a foreign hold (credit bounded by the barrier's
 * `ORIGIN_QUIESCE_WAIT_MAX_MS`), so a round queued behind another proof never fails as `sandbox_timeout`.
 */
export async function roundQuiesceLeaseOf(
  core: ProveHostCore,
  round: Pick<RoundState, 'session' | 'clock' | 'caller'>,
  origin: string,
  signal: AbortSignal,
  dial: HopDial,
): Promise<string | null> {
  const answer = await roundQuiesceHoldOf(core, round, origin, signal, 'exclusive_prove', dial)
  return unwrapOrThrow(answer, why => new OriginQuiesceError(why))
}

/** The hold the round session has (granted or pending) on the lane of a hop to `origin` on `dial`. */
export const roundHoldOn = (
  core: Pick<ProveHostCore, 'roundLeases' | 'evidence' | 'allowedOrigins'>,
  session: string,
  origin: string,
  dial: HopDial,
): RoundQuiesceHold | undefined =>
  core.roundLeases.get(session)?.get(roundPlaneLanesOf(core, origin, dial).lane)

/**
 * The lease that stands for a proof window on this hold. There is none while the barrier has not answered, or has refused:
 * whoever judges the window must then treat it as not held.
 */
export function grantedTokensOf({ state }: RoundQuiesceHold): readonly string[] {
  switch (state.kind) {
    case 'held':
      return [state.leaseToken]
    case 'asked':
    case 'refused':
      return []
    default:
      return assertNever(state, 'RoundHoldState')
  }
}

/**
 * {@link roundQuiesceLeaseOf} with the explicit `hold` the session acquires when it holds no lease there yet (an already
 * held lease is re-entered as is). W0-M2b: the lease key is the hop's {@link roundPlaneLanesOf} plane domain (a forked
 * hop: its fork's own lane; else every in-scope origin under the unattested shared plane, the window mint's own key):
 * the session acquires every domain
 * origin it does not hold yet, one after another in sorted order (one global order across rounds, so no two rounds
 * deadlock), and the hop proceeds only once the whole domain is held, so no foreign mutation lands on a sibling origin
 * of the same store inside the round's window. Once one origin is refused the later ones are not asked: they get the same
 * refusal, and so does every later hop there.
 */
export async function roundQuiesceHoldOf(
  core: ProveHostCore,
  round: Pick<RoundState, 'session' | 'clock' | 'caller'>,
  origin: string,
  signal: AbortSignal,
  hold: QuiesceHoldKind,
  dial: HopDial,
): Promise<Result<string | null, NoOriginTurn>> {
  const { session } = round
  await awaitRoundFsSentinelHold(core, session, signal)
  const port = core.originQuiesce
  if (port.kind === 'unavailable') {
    core.onCounter?.('coding_prove.quiesce.unbound_hop')
    return ok(null)
  }
  let origins = core.roundLeases.get(session)
  if (!origins) core.roundLeases.set(session, (origins = new Map()))
  const lanes = roundPlaneLanesOf(core, origin, dial)
  const domain = [...new Set([...lanes.domain, lanes.lane])].sort()
  const missing = domain.filter(o => !origins.has(o))
  if (missing.length > 0) {
    core.onCounter?.('coding_prove.quiesce.lease_requested')
    if (domain.length > 1)
      core.onCounter?.('coding_prove.quiesce.plane_domain_lease', missing.length)
    const queued = round.clock.holdForQueueWait()
    let chain: Promise<Result<string | null, NoOriginTurn>> = Promise.resolve(ok(null))
    for (const o of missing) {
      const pending = chain.then(async before => {
        const answer = isErr(before) ? before : await port.acquire(o, signal, hold, round.caller)
        entry.state = isErr(answer)
          ? { kind: 'refused', why: answer.error }
          : { kind: 'held', leaseToken: answer.value }
        return answer
      })
      const entry: RoundQuiesceHold = { pending, state: { kind: 'asked' }, forkId: lanes.forkId }
      origins.set(o, entry)
      chain = pending
    }
    // Every chain member is awaited below or at round end; the credit closes once the whole domain settled.
    void chain.then(
      () => countQueueWaitCredit(core, queued()),
      () => countQueueWaitCredit(core, queued()),
    )
  }
  const entries = domain.map(o => origins.get(o)!)
  const refused = await refusalAmong(entries)
  return refused ?? entries[domain.indexOf(lanes.lane)]!.pending
}

/** Waits for the barrier's answer to every one of `holds`: the first refusal among them, `null` when all are granted. */
export async function refusalAmong(
  holds: readonly RoundQuiesceHold[],
): Promise<Err<NoOriginTurn> | null> {
  const answers = await Promise.all(holds.map(h => h.pending))
  return answers.find(isErr) ?? null
}

/**
 * The round's sentinel-lock hold (requested at round open) is always granted BEFORE any hop of the round enters the
 * broker (leased or lock-free): one global acquisition order, so a sentinel round can never deadlock against another
 * round's exclusive origin hold, and no sentinel hop reaches the wire outside its lock.
 */
export async function awaitRoundFsSentinelHold(
  core: ProveHostCore,
  session: string,
  signal: AbortSignal,
): Promise<void> {
  const fsHold = core.fsSentinelHolds.get(session)
  if (fsHold) await untilGrantedOrAborted(fsHold, signal)
}

function countQueueWaitCredit(core: ProveHostCore, credit: QueueWaitCredit): void {
  if (credit.creditedMs > 0)
    core.onCounter?.('coding_prove.quiesce.queue_wait_credited_ms', credit.creditedMs)
  if (credit.uncreditedMs > 0)
    core.onCounter?.('coding_prove.quiesce.queue_wait_credit_exhausted_ms', credit.uncreditedMs)
}

/**
 * Round open (C49 Move 4): a `file_boundary` proof round on a `mounted_lab` sentinel mount requests its hold on the
 * mount's ONE lock (`out_of_root_write` / `archive_slip`: exclusive write, `out_of_root_read`: shared read). Every hop
 * of the round awaits the grant before it leases an origin or touches the wire; round end releases it.
 */
export function requestRoundFsSentinelHold(
  core: ProveHostCore,
  session: string,
  mode: string | undefined,
): void {
  const port = core.fsSentinels
  if (port.kind !== 'mounted_lab' || core.fsSentinelHolds.has(session)) return
  const lockMode =
    mode === 'out_of_root_write' || mode === 'archive_slip'
      ? 'write'
      : mode === 'out_of_root_read'
        ? 'read'
        : null
  if (lockMode === null) return
  core.onCounter?.(`coding_prove.fs_sentinel.lock_requested.${lockMode}`)
  core.fsSentinelHolds.set(session, port.rwLock.acquire(FS_SENTINEL_LOCK_KEY, lockMode))
}

/** `pending` granted, else the round signal's abort (the eventual grant is still released at round end). */
function untilGrantedOrAborted(pending: Promise<unknown>, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.reject(signal.reason)
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
    void pending.then(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    })
  })
}

/**
 * C93 M1: the hold deadline of every origin lease the round session holds (granted acquisitions only; a pending one
 * holds nothing yet), read as its settlement phase opens. The hold on the round's private fork lane is renewed first: no
 * other worker waits there, so a long script phase never costs settlement its budget. A shared live lane keeps its one
 * deadline. A lease that is gone (`barrier_disposed`, ...) is an `unreadable` hold: the settlement clock
 * fails closed on it, as on a hold already revoked (a renewal never brings one back).
 */
export function roundSettlementHoldsOf(
  core: ProveHostCore,
  session: string,
): readonly SettlementHoldRead[] {
  const port = core.originQuiesce
  if (port.kind === 'unavailable') return []
  const reads: SettlementHoldRead[] = []
  for (const { state, forkId } of core.roundLeases.get(session)?.values() ?? []) {
    switch (state.kind) {
      case 'asked':
      case 'refused':
        // No hold, so none that could run out: the clock is bound by the others alone.
        continue
      case 'held': {
        const { leaseToken } = state
        const onFork = forkId !== null
        const read = onFork ? port.renewHold(leaseToken) : port.holdDeadline(leaseToken)
        reads.push(isErr(read) ? { kind: 'unreadable', code: read.error.code } : read.value)
        if (onFork && !isErr(read)) core.onCounter?.('coding_prove.quiesce.fork_hold_renewed')
        continue
      }
      default:
        return assertNever(state, 'RoundHoldState')
    }
  }
  return reads
}

/**
 * Round end (after the round drained and its `afterEach` / sentinel-tree cleanups ran): release the session's
 * sentinel-lock hold (granted or still pending) and every origin lease it holds or is still granted, its window telemetry
 * counted. A refused one holds nothing and is only counted.
 */
export function releaseRoundQuiesce(core: ProveHostCore, session: string): void {
  const fsHold = core.fsSentinelHolds.get(session)
  core.fsSentinelHolds.delete(session)
  if (fsHold) void fsHold.then(release => release())
  const origins = core.roundLeases.get(session)
  core.roundLeases.delete(session)
  const unacquired = () => core.onCounter?.('coding_prove.quiesce.lease_unacquired')
  for (const { state, pending } of origins?.values() ?? []) {
    switch (state.kind) {
      case 'held':
        settleRoundLease(core, state.leaseToken, 'round_end')
        continue
      case 'refused':
        unacquired()
        continue
      case 'asked':
        // It rejects on a fault of ours, which the hop that asked has thrown.
        void pending.then(
          late => (isErr(late) ? unacquired() : settleRoundLease(core, late.value, 'round_end')),
          unacquired,
        )
        continue
      default:
        assertNever(state, 'RoundHoldState')
    }
  }
}

/** Release one granted round lease, its window telemetry counted (so is a lease that a torn-down run took along). */
export function settleRoundLease(
  core: ProveHostCore,
  leaseToken: string,
  end: QuiesceLeaseEnd,
): void {
  const port = core.originQuiesce
  if (port.kind !== 'bound') return
  const released = port.release(leaseToken, end)
  if (isErr(released)) {
    core.onCounter?.(`coding_prove.quiesce.release_failed.${released.error.code}`)
    return
  }
  const window = released.value
  core.onCounter?.('coding_prove.quiesce.lease_released')
  if (window.foreignMutationsInWindow > 0)
    core.onCounter?.('coding_prove.quiesce.foreign_mutations', window.foreignMutationsInWindow)
  if (window.counters.uncertain_retirements > 0)
    core.onCounter?.(
      'coding_prove.quiesce.uncertain_retirements',
      window.counters.uncertain_retirements,
    )
  if (window.uncertainEpoch) core.onCounter?.('coding_prove.quiesce.uncertain_epoch')
}
