/**
 * P2-2D-4a1 prereq: the host producer of the `algebraic_eval` causal round (`layer: verify`). It seals a settled
 * `compute_expr` round's arms into the kernel adapter's `AlgebraicEvalRound`
 * (`kernel/causal/adapters/algebraic-eval-adapter.ts`):
 *  - `NsSpan`: the round's host order stamps (`prove-host-order.ts`: one strictly increasing per-round reading at
 *    send and at completion, the same clock the `compute_expr` kernel orders by) on one round epoch; an unstamped arm
 *    carries an empty reading, which the adapter rejects (`span_not_monotonic`);
 *  - `EvalRequest`: the host's single-pass decode (canonical `METHOD pathname` route, `query:` leaves, the canonical
 *    body leaves of `extractWireLeafSet`, and every raw plane: request line, header lines, body);
 *  - the slot: the one decoded leaf of challenge A's request holding both host-minted operands; each challenge's
 *    `prefix` / `separator` / `suffix` is that leaf's value around its operands;
 *  - BOTH per-challenge twins, cited only when the round recorded a same-route exchange whose slot leaf is the twin's
 *    exact value (`missing` otherwise: the effect fails closed on `separator_twin_missing` / `malformed_twin_missing`).
 * The settled verdict is host telemetry beside the authoritative `compute_expr` kernel verdict (never a verdict input).
 */
import type { OrderEpochId } from '../../core/ports/kernel-host-ports.ts'
import {
  settleAlgebraicEvalRound,
  type AlgebraicEvalRound,
  type CitedActorBoundary,
  type CitedEvalDelivery,
  type CitedTwin,
} from '../../kernel/causal/adapters/algebraic-eval-adapter.ts'
import type {
  AlgebraicEvalEffectResult,
  AlgebraicOp,
  DecodedLeaf,
  EvalArm,
} from '../../kernel/causal/effects/algebraic-eval-effect.ts'
import type {
  ComputeExprActorBoundary,
  ComputeExprExchange,
} from '../../kernel/oracles/compute-expr.ts'
import {
  foldOutcome,
  outcomeIsAuthDenial,
  outcomeIsOk,
} from '../../kernel/support/typed-outcome.ts'
import { extractWireLeafSet, wireHeaderValues } from '../../kernel/wire-leaves.ts'
import { toOutcomeOracleExchange } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** One host delivery of a slot value: answered in its own exchange, or stored then rendered by a later read. */
export type HostEvalDelivery =
  | { readonly kind: 'same_exchange'; readonly arm: RecordedRoundExchange }
  | {
      readonly kind: 'stored'
      readonly store: RecordedRoundExchange
      readonly render: RecordedRoundExchange
    }

export interface HostEvalChallenge {
  readonly factors: readonly [string, string]
  readonly operator: '*' | '+'
  readonly delivery: HostEvalDelivery
}

export interface AlgebraicEvalProducerInput {
  readonly control: HostEvalDelivery
  /** Challenge A first: its request's slot leaf names the slot. */
  readonly challenges: readonly HostEvalChallenge[]
  readonly actorBoundary: ComputeExprActorBoundary
  /** The claim's probe exchange (one challenge's evaluated arm). */
  readonly probe: string
  /** A stored twin's render read (the round's first later readback series); unused for same-exchange rounds. */
  readonly renderAfter: (store: RecordedRoundExchange) => RecordedRoundExchange | undefined
}

/** The produced round's settlement, or why the host could not shape a round at all. */
export type AlgebraicEvalProduction =
  | { readonly kind: 'settled'; readonly result: AlgebraicEvalEffectResult }
  | { readonly kind: 'unproduced'; readonly reason: 'slot_unresolved' }

const OP_OF: Readonly<Record<HostEvalChallenge['operator'], AlgebraicOp>> = {
  '*': 'mul',
  '+': 'add',
}

interface Decoded {
  readonly arm: EvalArm
  readonly route: string
  readonly leaves: readonly DecodedLeaf[] | null
}

function decode(ex: ComputeExprExchange, state: RoundState, epoch: OrderEpochId): Decoded {
  const url = new URL(ex.pathAndQuery, 'http://round.invalid')
  const route = `${ex.method.toUpperCase()} ${url.pathname}`
  const headers = wireHeaderValues(ex.requestHeaders)
  const body = ex.requestBody ?? null
  const read = extractWireLeafSet({
    body,
    contentType: headers.values.get('content-type')?.[0] ?? '',
  })
  const leaves =
    read.truncated || headers.malformed
      ? null
      : [
          ...[...url.searchParams].map(([k, v]) => ({ path: `query:${k}`, value: v })),
          ...read.leaves.map(l => ({ path: l.path, value: l.value })),
        ]
  const headerLines = [...headers.values].flatMap(([k, vs]) => vs.map(v => `${k}: ${v}`))
  const planes = [`${ex.method} ${ex.pathAndQuery}`, headerLines.join('\n'), body ?? '']
  const order = roundHostOrder(state, ex.exchangeId)
  const text = ex.responseBody
  const outcome = foldOutcome(ex)
  const arm: EvalArm = {
    exchangeId: ex.exchangeId,
    span: {
      orderEpochId: epoch,
      startNs: order.sentOrder === null ? '' : String(order.sentOrder),
      endNs: order.doneOrder === null ? '' : String(order.doneOrder),
    },
    request: leaves === null ? { kind: 'truncated' } : { kind: 'decoded', route, leaves, planes },
    response:
      typeof text !== 'string'
        ? { kind: 'truncated' }
        : {
            kind: 'whole',
            outcome: outcomeIsOk(outcome)
              ? 'ok'
              : outcomeIsAuthDenial(outcome)
                ? 'auth_denied'
                : 'refused',
            text,
          },
  }
  return { arm, route, leaves }
}

/** Seals and settles one `algebraic_eval` round from a settled `compute_expr` round (module doc). */
function produceAlgebraicEval(
  core: ProveHostCore,
  state: RoundState,
  input: AlgebraicEvalProducerInput,
): AlgebraicEvalProduction {
  const epoch = `round-host-order:${core.runId}:${state.round}` as OrderEpochId
  // Decode cache over every exchange read (twin candidates included); only cited arms enter the sealed ledger.
  const decoded = new Map<string, Decoded>()
  const view = (ex: ComputeExprExchange): Decoded => {
    const known = decoded.get(ex.exchangeId)
    if (known) return known
    const d = decode(ex, state, epoch)
    decoded.set(ex.exchangeId, d)
    return d
  }
  const ledger = new Map<string, EvalArm>()
  const seal = (ex: ComputeExprExchange): Decoded => {
    const d = view(ex)
    ledger.set(ex.exchangeId, d.arm)
    return d
  }
  const reqOf = (d: HostEvalDelivery): RecordedRoundExchange =>
    d.kind === 'stored' ? d.store : d.arm
  const cite = (d: HostEvalDelivery): CitedEvalDelivery => {
    if (d.kind === 'same_exchange')
      return { kind: 'same_exchange', arm: seal(toOutcomeOracleExchange(d.arm)).arm.exchangeId }
    seal(toOutcomeOracleExchange(d.store))
    seal(toOutcomeOracleExchange(d.render))
    return { kind: 'stored', store: d.store.exchangeId, render: d.render.exchangeId }
  }
  const [first] = input.challenges
  if (!first) return { kind: 'unproduced', reason: 'slot_unresolved' }
  const firstReq = seal(toOutcomeOracleExchange(reqOf(first.delivery)))
  const holders = (firstReq.leaves ?? []).filter(l => first.factors.every(f => l.value.includes(f)))
  if (holders.length !== 1) return { kind: 'unproduced', reason: 'slot_unresolved' }
  const slot = holders[0]!.path
  const slotValue = (d: Decoded): string | undefined => {
    const at = (d.leaves ?? []).filter(l => l.path === slot)
    return at.length === 1 ? at[0]!.value : undefined
  }
  /** The latest recorded same-route exchange whose slot leaf is exactly `value`, as the challenge's delivery mode. */
  const twinOf = (value: string, mode: HostEvalDelivery['kind']): CitedTwin => {
    const hit = state.exchanges.findLast(e => {
      if (e.roleTag === 'afterRead') return false
      const d = view(toOutcomeOracleExchange(e))
      return d.route === firstReq.route && slotValue(d) === value
    })
    if (hit === undefined) return { kind: 'missing' }
    if (mode === 'same_exchange')
      return { kind: 'observed', delivery: cite({ kind: mode, arm: hit }) }
    const render = input.renderAfter(hit)
    return render === undefined
      ? { kind: 'missing' }
      : { kind: 'observed', delivery: cite({ kind: 'stored', store: hit, render }) }
  }
  const challenges: AlgebraicEvalRound['challenges'][number][] = []
  for (const c of input.challenges) {
    const v = slotValue(seal(toOutcomeOracleExchange(reqOf(c.delivery))))
    const [left, right] = c.factors
    const i = v?.indexOf(left) ?? -1
    const j = i < 0 ? -1 : v!.indexOf(right, i + left.length)
    if (v === undefined || j < 0) return { kind: 'unproduced', reason: 'slot_unresolved' }
    const prefix = v.slice(0, i)
    const separator = v.slice(i + left.length, j)
    challenges.push({
      op: OP_OF[c.operator],
      operands: { kind: 'host_minted', left, right },
      prefix,
      separator,
      suffix: v.slice(j + right.length),
      delivery: cite(c.delivery),
      separatorTwin: twinOf(left + separator + right, c.delivery.kind),
      malformedTwin: twinOf(prefix + left + separator + right, c.delivery.kind),
    })
  }
  const control = cite(input.control)
  const controlReq = view(toOutcomeOracleExchange(reqOf(input.control)))
  const b = input.actorBoundary
  let actorBoundary: CitedActorBoundary
  if (b.actorPrivilege !== 'privileged') actorBoundary = { actor: b.actorPrivilege }
  else if (b.lowerReplay === null)
    actorBoundary = { actor: 'privileged', lowerReplay: { kind: 'not_replayed' } }
  else {
    const arm = seal(b.lowerReplay.exchange).arm.exchangeId
    actorBoundary = {
      actor: 'privileged',
      lowerReplay: { kind: 'observed', privilege: b.lowerReplay.privilege, arm },
    }
  }
  const round: AlgebraicEvalRound = {
    ledger: [...ledger.values()],
    probe: input.probe,
    slot,
    control: { literal: slotValue(controlReq) ?? '', delivery: control },
    challenges,
    actorBoundary,
  }
  return { kind: 'settled', result: settleAlgebraicEvalRound(round) }
}

/** Host telemetry of one produced round (`confirmed`, or the typed miss's reason code without its cited id). */
export function recordAlgebraicEvalRound(
  core: ProveHostCore,
  state: RoundState,
  input: AlgebraicEvalProducerInput,
): AlgebraicEvalProduction {
  const p = produceAlgebraicEval(core, state, input)
  const tag =
    p.kind === 'unproduced'
      ? p.reason
      : p.result.ok
        ? 'confirmed'
        : p.result.unsat.reason.split(':', 1)[0]
  core.onCounter?.(`coding_prove.compute_expr.algebraic_eval.${tag}`)
  return p
}
