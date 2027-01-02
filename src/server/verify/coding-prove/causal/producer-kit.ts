/**
 * The ONE kit of the host causal producers (`prove-causal-*-producer.ts`, `layer: verify`). A producer assembles an
 * id-addressed request from host custody or names a typed miss; the kernel alone settles a verdict:
 *  - arming: `CausalArming` (a closed `unarmed` reason, or the `armed` request); a producer whose helpers miss deep in a
 *    walk runs inside `armWith` / `armWithAsync`, whose scoped `miss` unwinds to that same typed outcome;
 *  - clocks: `clockSpanOf`, one reader per `ClockAxis`. Spans of two axes have distinct shapes and never order together;
 *  - settling: `evaluateCausalProofWithKis` (the ONE verdict-bearing live `kernel.evaluateCausalProof` call site, KIS
 *    tapped) and `settleCausalArming`, which counts a round's arming and verdict;
 *  - relay: a refused request's typed UNSAT rides the settlement rejection by shape (an obligation diff or the kernel's
 *    `CausalPrimitiveMiss`), never only as hint prose. Nothing here re-reads evidence or decides a verdict.
 */
import { isBodilessReadMethod } from '../../../core/http/method-semantics.ts'
import { namesUncitedSlots } from '../../../kernel/causal/adapters/authz-causal-bridge-cross-tenant.ts'
import type { HostExchangeSpan } from '../../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { CausalPrimitiveMiss } from '../../../kernel/causal/evaluator-helpers.ts'
import type { FactExchange, RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import type {
  CausalAuthzResult,
  CausalProofFacadeResult,
  CausalProofRequest,
  CrossTenantDeltaRequest,
} from '../../../kernel/index.ts'
import { mintEvaluationId, tapsOfEvaluation } from '../prove-evaluation-identity.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { roundHostClockSpan, roundHostNsSpan } from '../prove-host-order.ts'
import {
  rejectedSettlement,
  type SettlementRejection,
  withObligationUnsat,
} from '../prove-terminal-evidence.ts'

/** A named producer miss: `Reason` is the producer's closed reason type, never an open `string`. */
export interface CausalUnarmed<Reason> {
  readonly kind: 'unarmed'
  readonly reason: Reason
}

/** The arming of one round: a named producer miss, or the kernel request. */
export type CausalArming<Reason, Request extends CausalProofRequest> =
  | CausalUnarmed<Reason>
  | { readonly kind: 'armed'; readonly request: Request }

/** A settled arming: the producer's named miss, or the kernel's verdict on the armed request. */
export type CausalSettlement<Reason, Request extends CausalProofRequest> =
  | CausalUnarmed<Reason>
  | {
      readonly kind: 'settled'
      readonly request: Request
      readonly result: CausalProofFacadeResult
    }

export const unarmed = <const Reason>(reason: Reason): CausalUnarmed<Reason> => ({
  kind: 'unarmed',
  reason,
})

/** Ends the enclosing `armWith` / `armWithAsync` scope with a named miss. */
export type ProducerMiss<Reason> = (reason: Reason) => never

/** One arming scope: its `miss`, and the reader of what the scope threw (any other error is rethrown untouched). */
function missScope<Reason>() {
  const unwind = new Error('causal producer miss')
  let missed: CausalUnarmed<Reason> | null = null
  const miss: ProducerMiss<Reason> = reason => {
    missed = { kind: 'unarmed', reason }
    throw unwind
  }
  const settle = (err: unknown): CausalUnarmed<Reason> => {
    if (err !== unwind || missed === null) throw err
    return missed
  }
  return { miss, settle }
}

/** Runs a producer whose helpers may `miss`: its own outcome, or the named miss. */
export function armWith<Reason, Armed>(
  arm: (miss: ProducerMiss<Reason>) => Armed,
): Armed | CausalUnarmed<Reason> {
  const { miss, settle } = missScope<Reason>()
  try {
    return arm(miss)
  } catch (err) {
    return settle(err)
  }
}

/** {@link armWith} for a producer that awaits its own host sends. */
export async function armWithAsync<Reason, Armed>(
  arm: (miss: ProducerMiss<Reason>) => Promise<Armed>,
): Promise<Armed | CausalUnarmed<Reason>> {
  const { miss, settle } = missScope<Reason>()
  try {
    return await arm(miss)
  } catch (err) {
    return settle(err)
  }
}

/**
 * The host clocks an arm's send / completion span is read on:
 *  - `round_tick`: the round's host event counter, as sealed on a ledger row;
 *  - `host_ms`: the fact log's host wall window, as re-stamped on a ledger row (`hostMsLedger`);
 *  - `browser_ms`: the browser recorders' clock at the round's ticks;
 *  - `sensor_ns`: the process host order clock every lab physical sensor record rides (one epoch per span).
 */
type ClockAxis = 'round_tick' | 'host_ms' | 'browser_ms' | 'sensor_ns'

/** The span reader of each axis (`null`: unstamped there, so the arm binds no span on it). */
export const clockSpanOf = {
  round_tick: (fact: Pick<FactExchange, 'hostOrder'>) => fact.hostOrder,
  host_ms: (row: RawFactExchangeInput): HostExchangeSpan | null => {
    const { exchangeId, startedAtMs, endedAtMs } = row
    return Number.isSafeInteger(startedAtMs) && Number.isSafeInteger(endedAtMs)
      ? { exchangeId, startedAtMs: startedAtMs!, endedAtMs: endedAtMs! }
      : null
  },
  browser_ms: roundHostClockSpan,
  sensor_ns: roundHostNsSpan,
} as const satisfies Readonly<Record<ClockAxis, (...args: never) => object | null>>

/** Every other host-recorded non-read exchange of the ledger (host-derived, never model-picked). */
export function otherLedgerWrites(
  ledger: readonly { readonly exchangeId: string; readonly method: string }[],
  named: ReadonlySet<string>,
): readonly string[] {
  return ledger
    .filter(x => !named.has(x.exchangeId) && !isBodilessReadMethod(x.method.toUpperCase()))
    .map(x => x.exchangeId)
}

/** The prove-host slice the tapped causal evaluation needs (the kernel, the run's KIS tap, its counters). */
export type CausalKisCore = Pick<ProveHostCore, 'kernel' | 'kernelSnapshots' | 'onCounter'>

/**
 * C95-S1E: the ONE verdict-bearing live `kernel.evaluateCausalProof` call site (`preparations/browser-exec.ts` reads the
 * pure kernel once more, only to plan a re-arm). Every evaluation, confirmed AND rejected, hands its exact
 * request + result to the run's KIS tap (a replayable `schemaVersion: 2` capsule); the tap never alters the verdict.
 */
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CrossTenantDeltaRequest,
): CausalAuthzResult
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CausalProofRequest,
): CausalProofFacadeResult
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CausalProofRequest,
): CausalProofFacadeResult {
  const result = core.kernel.evaluateCausalProof(request)
  if (core.kernelSnapshots.kind === 'bound')
    tapsOfEvaluation(core.kernelSnapshots, mintEvaluationId()).onCausalProofEvaluated(
      request,
      result,
    )
  else core.onCounter?.(`coding_prove.kis_unavailable.${core.kernelSnapshots.reason}`)
  return result
}

/** A producer's counter family: `coding_prove.<scope>.<unarmed | confirmed | refusal>`. */
interface CausalTally {
  readonly scope: 'causal_race' | 'causal_jwt' | 'causal_temporal'
  /** How the scope counts a kernel refusal (`vetoed`: the claim was already confirmed by the legacy kernel). */
  readonly refusal: 'rejected' | 'vetoed'
}

/** Settles an arming on the causal kernel (KIS-tapped, result verbatim) and counts it; a miss never confirms. */
export function settleCausalArming<Reason extends string, Request extends CausalProofRequest>(
  core: CausalKisCore,
  { scope, refusal }: CausalTally,
  arming: CausalArming<Reason, Request>,
): CausalSettlement<Reason, Request> {
  const count = (name: string) => core.onCounter?.(`coding_prove.${scope}.${name}`)
  if (arming.kind === 'unarmed') {
    count(`unarmed.${arming.reason}`)
    return arming
  }
  const { request } = arming
  const result = evaluateCausalProofWithKis(core, request)
  count(result.ok ? 'confirmed' : `${refusal}.${result.rejectCode}`)
  return { kind: 'settled', request, result }
}

/** A causal evaluation the kernel refused. */
export type CausalProofMiss = Extract<CausalProofFacadeResult, { readonly ok: false }>

/** A stage move only the host could make (it draws every mint), so no worker-facing surface names it. */
const HOST_ONLY_MOVE = 'redraw_host_entropy' satisfies CausalPrimitiveMiss['nextMove']

/** The next moves a worker can act on (a host-only stage move is dropped). */
export type WorkerCausalMove = Exclude<CausalPrimitiveMiss['nextMove'], typeof HOST_ONLY_MOVE>

/** The worker's move of a primitive miss (`null`: only the host could make it). */
export const workerMoveOf = (
  miss: Pick<CausalPrimitiveMiss, 'nextMove'>,
): WorkerCausalMove | null => (miss.nextMove === HOST_ONLY_MOVE ? null : miss.nextMove)

/** The hint's `; next move: <moves>` tail, verbatim (`''`: no move a worker can make). */
export function nextMoveClause(moves: readonly string[]): string {
  const own = moves.filter(m => m !== HOST_ONLY_MOVE)
  return own.length === 0 ? '' : `; next move: ${own.join(', ')}`
}

/**
 * Attach the typed UNSAT of a causal miss to its rejection: an obligation diff (with its arm citations) or the
 * primitive miss, both verbatim. A family gate miss (`adapter`) names no primitive and keeps the rejection as is.
 */
export function withCausalUnsat<C extends string>(
  rejection: SettlementRejection<C>,
  unsat: CausalProofMiss['unsat'],
):
  | ReturnType<typeof withObligationUnsat<C>>
  | (SettlementRejection<C> & { readonly primitiveMiss: CausalPrimitiveMiss }) {
  if ('cause' in unsat) return withObligationUnsat(rejection, unsat)
  return unsat.kind === 'primitive' ? { ...rejection, primitiveMiss: unsat } : rejection
}

/** The hint's clause naming each request slot whose cited exchange the kernel could not bind (`''`: another miss). */
function uncitedClause(unsat: CausalProofMiss['unsat']): string {
  if (!namesUncitedSlots(unsat)) return ''
  const named = unsat.uncited.map(
    u => `${u.slot} cites ${JSON.stringify(u.exchangeId)} (${u.problem})`,
  )
  return `; uncited: ${named.join(', ')}`
}

/** The kernel's causal refusal as a settlement rejection: its reject code, UNSAT locus, worker move and typed UNSAT. */
export function causalMissRejection(
  pathTemplate: string | undefined,
  miss: CausalProofMiss,
  failedStage: string = miss.rejectCode,
): ReturnType<typeof withCausalUnsat<string>> {
  const u = miss.unsat
  const locus = 'cause' in u ? `obligation:${u.code}` : `${u.kind}:${u.reason}`
  const hint = `causal ${miss.rejectCode} (${locus})${uncitedClause(u)}${nextMoveClause([u.nextMove])}`
  return withCausalUnsat(rejectedSettlement(pathTemplate, miss.rejectCode, hint, failedStage), u)
}
