/**
 * `blind_exec_sentinel` custody builder (`layer: verify`, synchronous, zero sends): binds the round's
 * `kovo.mint('blindExecChallenge')` control / probe exchanges by the host handles they carried (each exactly once) and
 * settles each host operand pair over the drop-tree watch the host already closed
 * (`preparations/blind-exec-sentinel.ts`): `prove-causal-blind-exec-producer.ts` -> the `blind_exec` projector ->
 * `kernel.evaluateCausalProof`. The round confirms only when the kernel confirms BOTH pairs; the first kernel miss is
 * relayed verbatim. The mount is host-attested from the sentinel port + the planted record (never the script); the
 * script's return value is never consulted. A mountless challenge (`host_exec_observer`, no sentinel) settles each pair
 * over the exec watch the preparation closed after the ringbuf-drain fence (`buildBlindExecObserverRequest`), on the
 * arms' shared host-order-clock spans.
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { SentinelDropMount } from '../../../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../../../../kernel/fact-graph/types.ts'
import type { BlindExecCausalRequest } from '../../../../kernel/index.ts'
import { assertNever } from '../../../../run-status.ts'
import type { ProjectorSettle, ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import { GENERATED_ORACLE_PROJECTORS } from '../../oracles/generated-oracle-projectors.ts'
import {
  blindExecChallengesOf,
  type BlindExecObserverWatch,
  type BlindExecPairMint,
} from '../../prove-blind-exec-mints.ts'
import {
  buildBlindExecCausalRequest,
  buildBlindExecObserverRequest,
  hostMsLedger,
  type BlindExecCausalArming,
  type BlindExecCausalPair,
  type BlindExecObserverWatchClose,
} from '../../prove-causal-blind-exec-producer.ts'
import { causalMissRejection } from '../../prove-causal-veto.ts'
import { roundFactExchanges } from '../../prove-fact-exchange-views.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { nonAuthzMintLedgerOf, type FsSentinelRecord } from '../../prove-host-mints-nonauthz.ts'
import { roundHostNsSpan } from '../../prove-host-order.ts'
import { evidenceFactLog, FS_SENTINEL_UNAVAILABLE } from '../../prove-host-ports.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from '../../prove-terminal-evidence.ts'
import { evaluateIdSlotRequest } from '../live-settlement.ts'
import { slotFactsOf } from '../live-slot-facts.ts'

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
      readonly ledger: readonly RawFactExchangeInput[]
      readonly literal: { readonly value: string; readonly exchangeId: string }
      readonly pairs: readonly [BlindExecCausalPair, BlindExecCausalPair]
    }

const STAGE = 'blind_exec_sentinel'
const BLIND_EXEC_HINT =
  "Mint kovo.mint('fsSentinel', { webRoot }) then kovo.mint('blindExecChallenge', { template }) whose {a}*{b} code " +
  "writes its value into a NEW file under the sentinel's .dir; send .control, .exprA, .exprB (each exactly once) in " +
  "the same field of the same request, with kovo.mint('fsSnapshot') after every send. Mountless (lab exec observer, " +
  'no fsSentinel): a {a1}*{b1} {a2}*{b2} {a3}*{b3} template whose code runs the concatenated products as a command.'

/** The host-attested sentinel mount: the port's reach plus the planted record's access (never the script's claim). */
function attestedMount(core: ProveHostCore, rec: FsSentinelRecord): SentinelDropMount {
  const port = core.fsSentinels
  switch (port.kind) {
    case 'unavailable':
      return { kind: 'unavailable' }
    case 'mounted_lab_read_only':
      return { kind: 'read_only' }
    case 'mounted_lab':
    case 'host_local_tmp':
      return rec.access === 'planted' ? { kind: 'writable' } : { kind: 'read_only' }
    default:
      return assertNever(port, 'ProveFsSentinelPort')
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

/** Reads the round's sentinel, challenge and handle-bound arms (pure: the preparation and the builder read the same). */
export function blindExecRoundOf({
  core,
  state,
  input,
}: ProjectorSettlementContext): BlindExecRound {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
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

/** Evaluate one armed pair as the `blind_exec` projector assembles it. */
function evaluatePair(core: ProveHostCore, request: BlindExecCausalRequest) {
  const { ledger, probe, literalControl, ...custody } = request
  const { blind_exec: projector } = GENERATED_ORACLE_PROJECTORS
  const rowOf = (id: string) => ledger.find(r => r.exchangeId === id)
  const placed = { probe: rowOf(probe), literalControl: rowOf(literalControl) }
  const facts = slotFactsOf(projector.intentKeys, placed, ledger)
  return evaluateIdSlotRequest(core, projector, facts, custody).result
}

/** Which builder arms each pair for the round's custody, or the round's rejection when its watch never closed. */
function armerOf(
  ctx: ProjectorSettlementContext,
  round: Extract<BlindExecRound, { kind: 'bound' }>,
  watch: DropWatch,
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
      const mount = attestedMount(ctx.core, custody.rec)
      const listings = custody.rec.snapshots
      return {
        mode: 'expression_eval_write',
        arm: pair => buildBlindExecCausalRequest({ ...{ ledger, mount, literal, pair }, listings }),
      }
    }
    case 'host_exec_observer': {
      if (watch.kind !== 'exec_closed') throw mismatch()
      const nsSpanOf = (id: string) => roundHostNsSpan(ctx.state, id)
      return {
        mode: 'expression_eval_exec',
        arm: pair =>
          buildBlindExecObserverRequest({
            ...{ ledger, literal, pair, nsSpanOf },
            watch: watch.close,
          }),
      }
    }
    default:
      return assertNever(custody, 'BlindExecCustody')
  }
}

export const settle: ProjectorSettle = ctx => {
  const { core, prepared } = ctx
  const count = (name: string) => core.onCounter?.(`coding_prove.blind_exec.${name}`)
  const reject = (code: string, path: string | undefined, why: string): RoundExecutionResult => {
    count(`rejected.${code}`)
    return rejectedSettlement(path, code, `${BLIND_EXEC_HINT} (${why})`, STAGE)
  }
  const round = blindExecRoundOf(ctx)
  if (round.kind === 'gap') return reject(round.code, round.path, round.why)
  if (prepared.kind !== 'drop_watch')
    throw new Error(`blind_exec_sentinel settled without its closed drop watch (${prepared.kind})`)
  const { path, literal, pairs, custody } = round
  if (prepared.watch.kind === 'exec_closed') count(`exec_observer.${prepared.watch.close.kind}`)
  const armer = armerOf(ctx, round, prepared.watch)
  if ('unlisted' in armer) return reject('missing_fs_snapshots', path, armer.unlisted)

  // Both pairs settle on the kernel (each its own capsule); the first refusal is the round's rejection.
  const settled = pairs.map(pair => {
    const arming = armer.arm(pair)
    return arming.kind === 'armed'
      ? { kind: 'settled' as const, result: evaluatePair(core, arming.request) }
      : arming
  })
  for (const s of settled) {
    if (s.kind === 'unarmed')
      return reject('custody_oracle_rejected', path, `causal blind_exec unarmed: ${s.reason}`)
    const r = s.result
    if (!r.ok) {
      count(`rejected.${r.rejectCode}`)
      return causalMissRejection(path, r, STAGE)
    }
  }
  const last = settled[1]
  if (last === undefined || last.kind === 'unarmed' || !last.result.ok)
    throw new TypeError('blind_exec settlement: unreachable refusal')
  count(`confirmed.${armer.mode}`)
  if (custody.kind === 'host_exec_observer') count('confirmed.host_exec_observer')
  return confirmedSettlement(last.result.verdict, path, armer.mode, {
    oracle: STAGE,
    mode: armer.mode,
    vulnClass: 'rce',
    causalFamily: last.result.family,
    exchangeIds: [literal.exchangeId, ...pairs.map(p => p.exchangeId)],
  })
}
