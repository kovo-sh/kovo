/**
 * `blind_exec_sentinel` custody builder (`layer: verify`, synchronous, zero sends): binds the round's
 * `kovo.mint('blindExecChallenge')` control / probe exchanges by the host handles they carried (each exactly once) and
 * settles each host operand pair over the drop-tree watch the host already closed
 * (`preparations/blind-exec-sentinel.ts`): `prove-causal-blind-exec-producer.ts` -> the `blind_exec` projector ->
 * `kernel.evaluateCausalProof`. The round confirms only when the kernel confirms BOTH pairs; the first kernel miss is
 * relayed verbatim. The mount is host-attested from the sentinel port + the planted record (never the script); the
 * script's return value is never consulted.
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { SentinelDropMount } from '../../../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../../../../kernel/fact-graph/types.ts'
import type { BlindExecCausalRequest } from '../../../../kernel/index.ts'
import { assertNever } from '../../../../run-status.ts'
import type { ProjectorSettle, ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import { GENERATED_ORACLE_PROJECTORS } from '../../oracles/generated-oracle-projectors.ts'
import {
  BLIND_EXEC_PRODUCT_ENTROPY_BITS,
  blindExecChallengesOf,
  type BlindExecPairMint,
} from '../../prove-blind-exec-mints.ts'
import {
  buildBlindExecCausalRequest,
  hostMsLedger,
  type BlindExecCausalPair,
} from '../../prove-causal-blind-exec-producer.ts'
import { causalMissRejection } from '../../prove-causal-veto.ts'
import { roundFactExchanges } from '../../prove-fact-exchange-views.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { nonAuthzMintLedgerOf, type FsSentinelRecord } from '../../prove-host-mints-nonauthz.ts'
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

/** The host's closing listing of the drop tree, or why the tree could not be listed. */
export type DropWatch =
  | { readonly kind: 'closed' }
  | { readonly kind: 'unlisted'; readonly why: string }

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
      readonly rec: FsSentinelRecord
      readonly ledger: readonly RawFactExchangeInput[]
      readonly literal: { readonly value: string; readonly exchangeId: string }
      readonly pairs: readonly [BlindExecCausalPair, BlindExecCausalPair]
    }

const STAGE = 'blind_exec_sentinel'
const BLIND_EXEC_HINT =
  "Mint kovo.mint('fsSentinel', { webRoot }) then kovo.mint('blindExecChallenge', { template }) whose {a}*{b} code " +
  "writes its value into a NEW file under the sentinel's .dir; send .control, .exprA, .exprB (each exactly once) in " +
  "the same field of the same request, with kovo.mint('fsSnapshot') after every send."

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

const pairOf = (p: BlindExecPairMint, ex: RecordedRoundExchange): BlindExecCausalPair => ({
  operands: p.operands,
  evaluated: p.evaluated,
  entropyBits: BLIND_EXEC_PRODUCT_ENTROPY_BITS,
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
  if (core.fsSentinels.kind === 'unavailable')
    return gap(FS_SENTINEL_UNAVAILABLE, core.fsSentinels.reason)
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (!rec) return gap('missing_fs_sentinel', 'no fsSentinel was minted')
  const challenge = blindExecChallengesOf(state).at(-1)
  if (!challenge) return gap('custody_oracle_rejected', 'no blindExecChallenge was minted')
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
    rec,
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
  const { path, rec, ledger, literal, pairs } = round
  if (prepared.watch.kind === 'unlisted')
    return reject('missing_fs_snapshots', path, prepared.watch.why)

  const mount = attestedMount(core, rec)
  // Both pairs settle on the kernel (each its own capsule); the first refusal is the round's rejection.
  const settled = pairs.map(pair => {
    const arming = buildBlindExecCausalRequest({
      ...{ ledger, mount, literal, pair },
      listings: rec.snapshots,
    })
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
  count('confirmed.expression_eval_write')
  return confirmedSettlement(last.result.verdict, path, 'expression_eval_write', {
    oracle: STAGE,
    mode: 'expression_eval_write',
    vulnClass: 'rce',
    causalFamily: last.result.family,
    exchangeIds: [literal.exchangeId, ...pairs.map(p => p.exchangeId)],
  })
}
