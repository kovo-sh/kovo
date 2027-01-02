/**
 * Host preparation of `blind_exec_sentinel` (`layer: verify`): closes the host watch of the round's challenge channel —
 * the planted sentinel's drop tree, or (mountless) the lab exec observer, whose watch closes only after the
 * synchronous BPF ringbuf-drain fence: every exec the kernel committed before it is journaled (or a gap) when the host
 * stamps the watch end, so a late-delivered literal-control exec can never be missed (it vetoes; never a silent pass).
 * It also attests the actor tier (FP-13). A privileged actor's own hook or job runner executes what that actor writes by
 * design, so once both of its products showed, the host re-sends probe B as the declared lower tier with fresh
 * operands in the recorded expression and closes the watch again over that replay.
 */
import { createHash, randomBytes } from 'node:crypto'
import { abortableDelay, pollUntil, SYSTEM_POLL_CLOCK } from '../../../core/async/poll-until.ts'
import { isErr, mapResult, ok } from '../../../core/fx/result.ts'
import type { HostExecSensor } from '../../../kernel/causal/effects/oob-blind-exec-effect.ts'
import { authDenialOf, foldOutcome } from '../../../protocol/wire-outcome.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../../../run-safety-budgets.ts'
import { assertNever } from '../../../run-status.ts'
import { processHostOrderClock } from '../../../runtime/lab/physical-sensor-envelope.ts'
import { openOobDrainWindow } from '../oob/custody-session.ts'
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  blindExecRoundOf,
  type BlindExecEvidence,
  type BlindExecRound,
  type DropWatch,
} from '../projector/builders/blind-exec-sentinel.ts'
import {
  blindExecChallengesOf,
  type BlindExecObserverWatch,
  type BlindExecPairMint,
} from '../prove-blind-exec-mints.ts'
import {
  blindExecWatchDue,
  type BlindExecCausalPair,
  type BlindExecHostActor,
  type BlindExecObserverWatchClose,
  type WatchDue,
} from '../prove-causal-blind-exec-producer.ts'
import { lowerTierReplay, resendAs } from '../prove-compute-expr-actor-boundary.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import {
  type FsNotListed,
  fsNotListedMisuse,
  type FsSentinelRecord,
  listFsSentinel,
  mintHandle,
} from '../prove-host-mints-nonauthz.ts'
import { personaPrivilegeLookup } from '../prove-persona-privilege.ts'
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
 * landed pair's due instant and takes the closing listing. Only a listing's own `atMs` shows how far the watch reached:
 * the host may stall after taking one, so the current time never stands in for it. Both waits also end on the round's
 * signal; a watch a bound cuts short stays short (the kernel then rejects the missing product or the control window). A
 * listing that fails leaves the watch unlisted, whatever the earlier ones showed.
 */
async function closeHostWatch(
  state: RoundState,
  rec: FsSentinelRecord,
  duesOf: () => readonly WatchDue[],
): Promise<DropWatch> {
  const { bound, controlWatch } = openOobDrainWindow(effectiveRoundSignal(state.signal))
  const { value: last } = await pollUntil({
    read: () => mapResult(listFsSentinel(state, rec), ({ atMs }) => ({ atMs, dues: duesOf() })),
    done: read => isErr(read) || productsSettled(read.value.dues),
    intervalMs: PROVE_SETTLE_POLL_INTERVAL_MS,
    ...bound,
    clock: SYSTEM_POLL_CLOCK,
  })
  if (isErr(last)) return unlisted(last.error)
  const due = Math.max(...last.value.dues.map(d => (d.kind === 'due_at' ? d.dueMs : 0)))
  if (last.value.atMs >= due) return { kind: 'closed' }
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

type BoundRound = Extract<BlindExecRound, { readonly kind: 'bound' }>

/** Closes the watch the round's bound arms wait on. */
async function closedWatchOf(
  ctx: RouteSettlementContext,
  { ledger, custody }: BoundRound,
  pairs: readonly BlindExecCausalPair[],
): Promise<DropWatch> {
  if (custody.kind === 'host_exec_observer')
    return closeExecWatch(ctx.core, ctx.state, custody.watch)
  const { rec } = custody
  return closeHostWatch(ctx.state, rec, () =>
    pairs.map(p => blindExecWatchDue(ledger, p, rec.snapshots)),
  )
}

/** Whether the closed watch shows every pair's product: a round without them misses anyway, so nothing is replayed. */
function productsShown({ ledger, pairs, custody }: BoundRound, watch: DropWatch): boolean {
  // A replay would close the watch again, over the listing that failed.
  if (watch.kind === 'unlisted') return false
  if (custody.kind === 'fs_sentinel_drop')
    return pairs.every(p => blindExecWatchDue(ledger, p, custody.rec.snapshots).kind === 'due_at')
  if (watch.kind !== 'exec_closed' || watch.close.kind !== 'fenced') return false
  const { records } = watch.close.envelope
  return pairs.every(p => {
    const digest = createHash('sha256').update(p.evaluated, 'utf8').digest('hex')
    return records.some(r => r.watchedSecretDigests.includes(digest))
  })
}

/** One uniform operand in the recorded operand's own power-of-two window. */
function operandLike(recorded: string): bigint {
  const top = 1n << BigInt(BigInt(recorded).toString(2).length - 1)
  const random = BigInt(`0x${randomBytes(Math.ceil(recorded.length / 2)).toString('hex')}`)
  return top | (random & (top - 1n))
}

/**
 * `pair` with fresh operands of the same windows in its expression, registered as a round mint. No operand occurs in the
 * recorded expression, in another operand or in the evaluated value (a collision re-draws).
 */
function freshPairLike(
  state: RoundState,
  pair: BlindExecPairMint<readonly string[]>,
): Omit<BlindExecPairMint<readonly string[]>, 'expr'> {
  for (;;) {
    const drawn = pair.operands.map(operandLike)
    const operands = drawn.map(String)
    const evaluated = Array.from({ length: drawn.length / 2 }, (_, k) =>
      String(drawn[2 * k]! * drawn[2 * k + 1]!),
    ).join('')
    const clear =
      new Set(operands).size === operands.length &&
      !operands.some(o => pair.expr.includes(o) || evaluated.includes(o)) &&
      !pair.expr.includes(evaluated)
    if (!clear) continue
    const expr = pair.operands.reduce((t, o, k) => t.replace(o, () => operands[k]!), pair.expr)
    const exprHandle = mintHandle(expr)
    state.mints.set(exprHandle, { handle: exprHandle, kind: 'blindExecChallenge', plaintext: expr })
    return { operands, exprHandle, evaluated, entropyBits: pair.entropyBits }
  }
}

interface ActorAttestation {
  readonly actorBoundary: BlindExecHostActor
  readonly watch: DropWatch
}

/** The declared tier of the round's actor; a privileged one's lower-tier replay re-closes the watch over its own pair. */
async function attestActor(
  ctx: RouteSettlementContext,
  round: BoundRound,
  watch: DropWatch,
): Promise<ActorAttestation> {
  const { core, state } = ctx
  const recorded = blindExecChallengesOf(state).at(-1)?.pairs[1]
  const probe = state.exchanges.find(e => e.exchangeId === round.pairs[1].exchangeId)
  if (recorded === undefined || probe === undefined)
    throw new TypeError('blind_exec_sentinel: a bound round lost its recorded probe')
  const actor = personaPrivilegeLookup([...core.personaMap.values()])(probe.actorPersona)
  if (actor !== 'privileged') return { actorBoundary: { actor }, watch }
  const privileged = (
    lowerReplay: Extract<BlindExecHostActor, { actor: 'privileged' }>['lowerReplay'],
    closed = watch,
  ): ActorAttestation => ({ actorBoundary: { actor, lowerReplay }, watch: closed })
  if (!productsShown(round, watch)) return privileged({ kind: 'not_replayed' })

  const { custody } = round
  let execWatch = custody.kind === 'host_exec_observer' ? custody.watch : null
  const replay = await lowerTierReplay(
    core,
    'coding_prove.blind_exec.actor_boundary',
    async persona => {
      const fresh = freshPairLike(state, recorded)
      // Watched before it is sent, so the lower tier's exec is digested like the round's own.
      if (execWatch !== null && core.planeCaptures.kind === 'bound') {
        const digest = core.planeCaptures.port.sensors.watchSecret(fresh.evaluated)
        execWatch = { ...execWatch, watchedDigests: [...execWatch.watchedDigests, digest] }
      }
      const sent = await resendAs(core, state, persona, probe, [
        [recorded.exprHandle, fresh.exprHandle],
      ])
      if (isErr(sent)) return sent
      const { operands, evaluated, entropyBits } = fresh
      const pair: BlindExecCausalPair = {
        ...{ operands, evaluated, entropyBits },
        exchangeId: sent.value.exchangeId,
      }
      return ok({ pair, denied: authDenialOf(foldOutcome(sent.value)).kind === 'denied' })
    },
  )
  switch (replay.kind) {
    case 'no_lower_persona':
      return privileged({ kind: 'not_replayed' })
    case 'replay_failed':
      return privileged({ kind: 'replay_failed' })
    case 'replayed': {
      const { privilege, delivery } = replay.replay
      const observed = { kind: 'observed', privilege, pair: delivery.pair } as const
      if (execWatch !== null)
        return privileged(observed, await closeExecWatch(core, state, execWatch))
      // A refused write ran nothing: the closing listing already holds all there is, so no drain is waited out.
      const after = delivery.denied ? round : blindExecRoundOf(ctx)
      if (delivery.denied || after.kind === 'gap') return privileged(observed)
      return privileged(observed, await closedWatchOf(ctx, after, [...after.pairs, delivery.pair]))
    }
    default:
      return assertNever(replay, 'LowerTierReplay')
  }
}

/** A round whose arms never bound has no watch to close; a bound one is read again once its watch closed. */
export const prepare: ArmPrepare<BlindExecEvidence> = async ctx => {
  const watched = blindExecRoundOf(ctx)
  if (watched.kind === 'gap') return { kind: 'ready', evidence: watched }
  const closed = await closedWatchOf(ctx, watched, watched.pairs)
  const { actorBoundary, watch } = await attestActor(ctx, watched, closed)
  const round = blindExecRoundOf(ctx)
  return {
    kind: 'ready',
    evidence: round.kind === 'gap' ? round : { kind: 'watched', round, watch, actorBoundary },
  }
}
