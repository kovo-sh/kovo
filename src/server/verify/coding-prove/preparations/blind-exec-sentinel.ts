/**
 * Host preparation of `blind_exec_sentinel` (`layer: verify`): closes the host watch of the round's challenge channel —
 * the planted sentinel's drop tree, or (mountless) the lab exec observer, whose watch closes only after the
 * synchronous BPF ringbuf-drain fence: every exec the kernel committed before it is journaled (or a gap) when the host
 * stamps the watch end, so a late-delivered literal-control exec can never be missed (it vetoes; never a silent pass).
 */
import { abortableDelay, pollUntil, SYSTEM_POLL_CLOCK } from '../../../core/async/poll-until.ts'
import { isErr, mapResult } from '../../../core/fx/result.ts'
import type { HostExecSensor } from '../../../kernel/causal/effects/oob-blind-exec-effect.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../../../run-safety-budgets.ts'
import { processHostOrderClock } from '../../../runtime/lab/physical-sensor-envelope.ts'
import { openOobDrainWindow } from '../oob/custody-session.ts'
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  blindExecRoundOf,
  type BlindExecEvidence,
  type BlindExecRound,
  type DropWatch,
} from '../projector/builders/blind-exec-sentinel.ts'
import type { BlindExecObserverWatch } from '../prove-blind-exec-mints.ts'
import {
  blindExecWatchDue,
  type BlindExecObserverWatchClose,
  type WatchDue,
} from '../prove-causal-blind-exec-producer.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import {
  type FsNotListed,
  fsNotListedMisuse,
  type FsSentinelRecord,
  listFsSentinel,
} from '../prove-host-mints-nonauthz.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import type { RoundState } from '../prove-round-state.ts'

/** No listing can change what the watch waits for: every product landed, or an untimed probe already bars the round. */
const productsSettled = (dues: readonly WatchDue[]): boolean =>
  dues.some(d => d.kind === 'untimed') || dues.every(d => d.kind === 'due_at')

/** Whatever kept a listing from being taken, the watch has no closing listing and the round is refused. */
const unlisted = (failure: FsNotListed): DropWatch => ({
  kind: 'unlisted',
  why: fsNotListedMisuse(failure).message,
})

/**
 * Closes the host watch over one registered drain window: lists the drop tree until every pair's product landed (an
 * async worker may write it after the probe was answered) or the window's await expires, then waits until the latest
 * landed pair's due instant and takes the closing listing. Both waits also end on the round's signal; a watch a bound
 * cuts short stays short (the kernel then rejects the missing product or the control window). A listing that fails leaves
 * the watch unlisted, whatever the earlier ones showed.
 */
async function closeHostWatch(
  state: RoundState,
  rec: FsSentinelRecord,
  duesOf: () => readonly WatchDue[],
): Promise<DropWatch> {
  const { bound, controlWatch } = openOobDrainWindow(effectiveRoundSignal(state.signal))
  const { value: dues } = await pollUntil({
    read: () => mapResult(listFsSentinel(state, rec), duesOf),
    done: read => isErr(read) || productsSettled(read.value),
    intervalMs: PROVE_SETTLE_POLL_INTERVAL_MS,
    ...bound,
    clock: SYSTEM_POLL_CLOCK,
  })
  if (isErr(dues)) return unlisted(dues.error)
  const due = Math.max(...dues.value.map(d => (d.kind === 'due_at' ? d.dueMs : 0)))
  if (Date.now() >= due) return { kind: 'closed' }
  await abortableDelay(Math.min(due - Date.now(), controlWatch.remainingMs()), controlWatch.signal)
  const closing = listFsSentinel(state, rec)
  return isErr(closing) ? unlisted(closing.error) : { kind: 'closed' }
}

const unattested = (
  reason: Extract<HostExecSensor, { kind: 'unavailable' }>['reason'],
): BlindExecObserverWatchClose => ({ kind: 'unattested', sensor: { kind: 'unavailable', reason } })

/**
 * Closes the mountless exec watch: await the ringbuf-drain fence (bounded by the registered drain window and the
 * round's signal), stamp the watch end on the shared host order clock, then read the journal's exec envelope with its
 * status scoped to the watch (a pre-mint gap lost only pre-mint execs; any loss inside the watch still truncates). A fence
 * that does not drain leaves the sensor unattested (the kernel rejects the channel).
 */
async function closeExecWatch(
  core: Pick<ProveHostCore, 'planeCaptures' | 'onCounter'>,
  state: RoundState,
  watch: BlindExecObserverWatch,
): Promise<DropWatch> {
  const captures = core.planeCaptures
  if (captures.kind !== 'bound') return { kind: 'exec_closed', close: unattested('unattested') }
  const { controlWatch } = openOobDrainWindow(effectiveRoundSignal(state.signal))
  const fenced = await captures.port.execObserver.fence(controlWatch.signal)
  core.onCounter?.(`coding_prove.blind_exec.fence.${fenced.kind}`)
  if (fenced.kind === 'unavailable')
    return { kind: 'exec_closed', close: unattested(fenced.reason) }
  if (fenced.kind !== 'drained') return { kind: 'exec_closed', close: unattested('unattested') }
  const until = processHostOrderClock().stamp()
  const close: BlindExecObserverWatchClose = {
    kind: 'fenced',
    envelope: captures.port.sensors.envelopeSince('host_exec_observer', watch.from),
    watchedDigests: watch.watchedDigests,
    from: watch.from,
    until,
  }
  return { kind: 'exec_closed', close }
}

/** Closes the watch the round's bound arms wait on. */
async function closedWatchOf(
  ctx: RouteSettlementContext,
  { ledger, pairs, custody }: Extract<BlindExecRound, { readonly kind: 'bound' }>,
): Promise<DropWatch> {
  if (custody.kind === 'host_exec_observer')
    return closeExecWatch(ctx.core, ctx.state, custody.watch)
  const { rec } = custody
  return closeHostWatch(ctx.state, rec, () =>
    pairs.map(p => blindExecWatchDue(ledger, p, rec.snapshots)),
  )
}

/** A round whose arms never bound has no watch to close; a bound one is read again once its watch closed. */
export const prepare: ArmPrepare<BlindExecEvidence> = async ctx => {
  const watched = blindExecRoundOf(ctx)
  if (watched.kind === 'gap') return { kind: 'ready', evidence: watched }
  const watch = await closedWatchOf(ctx, watched)
  const round = blindExecRoundOf(ctx)
  return {
    kind: 'ready',
    evidence: round.kind === 'gap' ? round : { kind: 'watched', round, watch },
  }
}
