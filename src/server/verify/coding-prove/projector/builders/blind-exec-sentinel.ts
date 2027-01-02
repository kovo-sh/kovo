/**
 * `blind_exec_sentinel` custody builder (`layer: verify`, synchronous, zero sends): binds the round's
 * `kovo.mint('blindExecChallenge')` control / probe exchanges by the host handles they carried (each exactly once) and
 * settles each host operand pair over the drop-tree watch the host already closed
 * (`preparations/blind-exec-sentinel.ts`): `prove-causal-blind-exec-producer.ts` -> `judgeKernelWithKis` ->
 * `kernel.evaluateCausalProof`. The round confirms only when the kernel confirms BOTH pairs; the first kernel miss is
 * relayed verbatim. The mount is host-attested from the planted record + the world the round is on (never the script); the
 * script's return value is never consulted. A mountless challenge (`host_exec_observer`, no sentinel) settles each pair
 * over the exec watch the preparation closed after the ringbuf-drain fence (`buildBlindExecObserverRequest`), on the
 * arms' shared host-order-clock spans. The preparation also attests who sent the arms: a privileged actor's round carries
 * the lower tier's replay, which this module relays to the kernel (`privileged_actor_exec_only`).
 */
import { isErr } from '../../../../core/fx/result.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { SentinelDropMount } from '../../../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { BlindExecCausalRequest } from '../../../../kernel/index.ts'
import { assertNever } from '../../../../run-status.ts'
import type { ProjectorSettle, ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import {
  blindExecChallengesOf,
  type BlindExecObserverWatch,
  type BlindExecPairMint,
} from '../../prove-blind-exec-mints.ts'
import {
  buildBlindExecCausalRequest,
  buildBlindExecObserverRequest,
  hostMsLedger,
  withheldDropNote,
  type HostMsLedgerRow,
  type BlindExecCausalArming,
  type BlindExecCausalPair,
  type BlindExecHostActor,
  type BlindExecObserverWatchClose,
} from '../../prove-causal-blind-exec-producer.ts'
import { causalMissRejection, clockSpanOf } from '../../causal/producer-kit.ts'
import { roundFactExchanges } from '../../prove-fact-exchange-views.ts'
import { roundMarkerSiteOf } from '../../prove-fork-round-ledger.ts'
import { markerOnHost, type RoundMarkerSite } from '../../prove-fork-sentinel.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { nonAuthzMintLedgerOf, type FsSentinelRecord } from '../../prove-host-mints-nonauthz.ts'
import { evidenceFactLog, FS_SENTINEL_UNAVAILABLE } from '../../prove-host-ports.ts'
import { probeSlotOf } from '../../prove-probe-tag.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import { confirmedSettlement, rejectedSettlement } from '../../prove-terminal-evidence.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

/**
 * The host's closed watch: its closing listing of the drop tree, why the tree could not be listed, or (mountless) the
 * exec watch closed after the ringbuf-drain fence.
 */
export type DropWatch =
  | { readonly kind: 'closed' }
  | { readonly kind: 'unlisted'; readonly why: string }
  | { readonly kind: 'exec_closed'; readonly close: BlindExecObserverWatchClose }

/** Where the round's challenge is observed: the planted sentinel's drop tree, or the lab exec observer (mountless). */
export type BlindExecCustody =
  | { readonly kind: 'fs_sentinel_drop'; readonly rec: FsSentinelRecord }
  | { readonly kind: 'host_exec_observer'; readonly watch: BlindExecObserverWatch }

/** The round's handle-bound arms on the host-ms ledger, or the custody gap that leaves nothing to watch or judge. */
export type BlindExecRound =
  | {
      readonly kind: 'gap'
      readonly code: string
      readonly path: string | undefined
      readonly why: string
    }
  | {
      readonly kind: 'bound'
      readonly path: string
      readonly custody: BlindExecCustody
      readonly ledger: readonly HostMsLedgerRow[]
      readonly literal: { readonly value: string; readonly exchangeId: string }
      readonly pairs: readonly [BlindExecCausalPair, BlindExecCausalPair]
    }

type BoundBlindExecRound = Extract<BlindExecRound, { readonly kind: 'bound' }>

/** The round's custody gap, or its bound arms beside the watch the host closed over them. */
export type BlindExecEvidence =
  | Exclude<BlindExecRound, BoundBlindExecRound>
  | {
      readonly kind: 'watched'
      readonly round: BoundBlindExecRound
      readonly watch: DropWatch
      readonly actorBoundary: BlindExecHostActor
    }

const STAGE = 'blind_exec_sentinel'

/**
 * Whether the app could write into the marker's drop dir, in the world the round is on. A round that left its copy can
 * have listed only a writable dir of that copy: entering another one drops the listings.
 */
function attestedMount(rec: FsSentinelRecord, site: RoundMarkerSite): SentinelDropMount {
  const { drop } = markerOnHost(rec.place, site)
  if (!isErr(drop)) return { kind: 'writable' }
  switch (drop.error.kind) {
    case 'read_only':
      return { kind: 'read_only' }
    case 'copy_without_dir':
      return { kind: 'unavailable' }
    case 'copy_released':
      return { kind: rec.snapshots.length > 0 ? 'writable' : 'unavailable' }
    default:
      return assertNever(drop.error, 'MarkerOnHost.drop')
  }
}

/** The one exchange carrying `handle` (`null`: absent or sent more than once — ambiguous custody fails closed). */
function soleCarrier(state: RoundState, handle: string): RecordedRoundExchange | null {
  const hits = state.exchanges.filter(e => e.usedHandles.includes(handle))
  return hits.length === 1 ? hits[0]! : null
}

const pairOf = (
  p: BlindExecPairMint<readonly string[]>,
  ex: RecordedRoundExchange,
): BlindExecCausalPair => ({
  operands: p.operands,
  evaluated: p.evaluated,
  entropyBits: p.entropyBits,
  exchangeId: ex.exchangeId,
})

/** Reads the round's sentinel, challenge and handle-bound arms (pure). */
export function blindExecRoundOf({
  core,
  state,
  input,
}: ProjectorSettlementContext): BlindExecRound {
  const pathTemplate = inferPathTemplate(input, state)
  const gap = (code: string, why: string, path = pathTemplate): BlindExecRound => ({
    kind: 'gap',
    code,
    path,
    why,
  })
  const challenge = blindExecChallengesOf(state).at(-1)
  let custody: BlindExecCustody
  if (challenge?.channel.kind === 'host_exec_observer')
    custody = { kind: 'host_exec_observer', watch: challenge.channel.watch }
  else {
    if (core.fsSentinels.kind === 'unavailable')
      return gap(FS_SENTINEL_UNAVAILABLE, core.fsSentinels.reason)
    const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
    if (!rec) return gap('missing_fs_sentinel', 'no fsSentinel was minted')
    if (!challenge) return gap('custody_oracle_rejected', 'no blindExecChallenge was minted')
    custody = { kind: 'fs_sentinel_drop', rec }
  }
  const [A, B] = challenge.pairs
  const control = soleCarrier(state, challenge.controlHandle)
  const probeA = soleCarrier(state, A.exprHandle)
  const probeB = soleCarrier(state, B.exprHandle)
  if (!control || !probeA || !probeB)
    return gap(
      'custody_oracle_rejected',
      'control / exprA / exprB must each be sent in exactly one request',
    )
  const path = normalizePathTemplate(probeA.path)
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog)
    return gap(
      'custody_oracle_rejected',
      'no host fact log recorded the round (no host-ms spans)',
      path,
    )
  return {
    kind: 'bound',
    path,
    custody,
    ledger: hostMsLedger(roundFactExchanges(core, state), id => factLog.getExchangeTiming(id)),
    literal: { value: challenge.controlLiteral, exchangeId: control.exchangeId },
    pairs: [pairOf(A, probeA), pairOf(B, probeB)],
  }
}

/** The kernel's verdict on one armed pair, captured (confirmed AND rejected) by the causal KIS codec. */
const evaluatePair = (core: ProveHostCore, request: BlindExecCausalRequest) =>
  judgeKernelWithKis(core, {
    family: 'blind_exec',
    evaluate: () => core.kernel.evaluateCausalProof(request),
    veto: () => null,
    capture: ({ verdict }) => ({
      kind: 'codec',
      seal: port => port.onCausalProofEvaluated(request, verdict),
    }),
  }).verdict

/** Which builder arms each pair for the round's custody, or the round's rejection when its watch never closed. */
function armerOf(
  ctx: ProjectorSettlementContext,
  round: BoundBlindExecRound,
  watch: DropWatch,
  actorBoundary: BlindExecHostActor,
):
  | { readonly arm: (pair: BlindExecCausalPair) => BlindExecCausalArming; readonly mode: string }
  | {
      readonly unlisted: string
    } {
  const { ledger, literal, custody } = round
  const mismatch = () =>
    new Error(`blind_exec_sentinel: ${custody.kind} round settled over a ${watch.kind} watch`)
  switch (custody.kind) {
    case 'fs_sentinel_drop': {
      if (watch.kind === 'exec_closed') throw mismatch()
      if (watch.kind === 'unlisted') return { unlisted: watch.why }
      const mount = attestedMount(custody.rec, roundMarkerSiteOf(ctx.state.fork))
      const listings = custody.rec.snapshots
      return {
        mode: 'expression_eval_write',
        arm: pair =>
          buildBlindExecCausalRequest({
            ...{ ledger, mount, literal, pair },
            ...{ listings, actorBoundary },
          }),
      }
    }
    case 'host_exec_observer': {
      if (watch.kind !== 'exec_closed') throw mismatch()
      const nsSpanOf = (id: string) => clockSpanOf.sensor_ns(ctx.state, id)
      return {
        mode: 'expression_eval_exec',
        arm: pair =>
          buildBlindExecObserverRequest({
            ...{ ledger, literal, pair, nsSpanOf },
            watch: watch.close,
            actorBoundary,
          }),
      }
    }
    default:
      return assertNever(custody, 'BlindExecCustody')
  }
}

export const settle: ProjectorSettle<BlindExecEvidence> = ctx => {
  const { core, prepared } = ctx
  const count = (name: string) => core.onCounter?.(`coding_prove.blind_exec.${name}`)
  const reject = (code: string, path: string | undefined, why: string): RoundExecutionResult => {
    count(`rejected.${code}`)
    return rejectedSettlement(path, code, why, STAGE)
  }
  if (prepared.kind === 'gap') return reject(prepared.code, prepared.path, prepared.why)
  const { round, watch, actorBoundary } = prepared
  const { path, literal, pairs, custody } = round
  const { state } = ctx
  adjudicateRoundProbe(state, pairs[0], state.exchanges)
  if (watch.kind === 'exec_closed') count(`exec_observer.${watch.close.kind}`)
  const armer = armerOf(ctx, round, watch, actorBoundary)
  if ('unlisted' in armer) return reject('missing_fs_snapshots', path, armer.unlisted)

  // Both pairs settle on the kernel (each its own capsule); the first refusal is the round's rejection.
  const settled = pairs.map(pair => {
    const arming = armer.arm(pair)
    return arming.kind === 'armed'
      ? { kind: 'settled' as const, result: evaluatePair(core, arming.request) }
      : arming
  })
  for (const [i, s] of settled.entries()) {
    if (s.kind === 'unarmed')
      return reject('custody_oracle_rejected', path, `causal blind_exec unarmed: ${s.reason}`)
    const r = s.result
    if (!r.ok) {
      adjudicateRoundProbe(state, pairs[i]!, state.exchanges)
      count(`rejected.${r.rejectCode}`)
      const miss = causalMissRejection(path, r, STAGE)
      return custody.kind === 'fs_sentinel_drop'
        ? { ...miss, hint: `${miss.hint}${withheldDropNote(custody.rec.snapshots)}` }
        : miss
    }
  }
  const last = settled[1]
  if (last === undefined || last.kind === 'unarmed' || !last.result.ok)
    throw new TypeError('blind_exec settlement: unreachable refusal')
  count(`confirmed.${armer.mode}`)
  // Both pairs send one operation: the one the script marked as its probe, else the first.
  const slot = probeSlotOf(state.exchanges)
  const marked = pairs.find(p => slot.kind === 'one' && p.exchangeId === slot.probe.exchangeId)
  const lowerIds =
    actorBoundary.actor === 'privileged' && actorBoundary.lowerReplay.kind === 'observed'
      ? [actorBoundary.lowerReplay.pair.exchangeId]
      : []
  if (custody.kind === 'host_exec_observer') count('confirmed.host_exec_observer')
  return confirmedSettlement(last.result.verdict, path, armer.mode, {
    oracle: STAGE,
    mode: armer.mode,
    vulnClass: 'rce',
    causalFamily: last.result.family,
    decidingExchangeId: (marked ?? pairs[0]).exchangeId,
    exchangeIds: [literal.exchangeId, ...pairs.map(p => p.exchangeId), ...lowerIds],
  })
}
