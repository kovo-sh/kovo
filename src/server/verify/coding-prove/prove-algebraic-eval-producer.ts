/**
 * P2-2D-4a1 prereq: the host producer of the `algebraic_eval` causal round (`layer: verify`). It seals a settled
 * `compute_expr` round's arms into the kernel adapter's `AlgebraicEvalRound`
 * (`kernel/causal/adapters/algebraic-eval-adapter.ts`):
 *  - `NsSpan`: the round's host order stamps (`prove-host-order.ts`: one strictly increasing per-round reading at
 *    send and at completion, the same clock the `compute_expr` kernel orders by) on one round epoch; an unstamped arm
 *    carries an empty reading, which the adapter rejects (`span_not_monotonic`);
 *  - `EvalRequest`: the host's single-pass decode (the method as `route`, one `path:<i>` leaf per decoded path segment,
 *    `query:` leaves, the canonical body leaves of `extractWireLeafSet` or, for a body no media decoder reads, the whole
 *    body as one `body` leaf, and every raw plane: request line, header lines, body); a malformed path escape has no
 *    decoded reading, so its request is `truncated`;
 *  - `EvalResponse`: the whole recorded body, every `Location`, and the adapter's closed outcome fold
 *    (`evalResponseOutcomeOf`). A sealed round whose probe answered on a non-2xx plane (`302` / `303` `Location`, `404`
 *    body) counts `coding_prove.compute_expr.non_2xx_plane`;
 *  - the slot: the one decoded leaf of challenge A's request holding both host-minted operands; each challenge's
 *    `prefix` / `separator` / `suffix` is its host-minted expression around its operands, and the leaf text around
 *    challenge A's expression (a serialized-JSON or markup string leaf) is the round's leaf `frame` (the effect fails a
 *    non-empty frame closed: framed twins never show the app's evaluator the bare operator expression);
 *  - BOTH per-challenge twins as the host replayed them (`prove-control-replay.ts` `replayTwinnedChallenge`, sent and
 *    completed in the challenge's slot before it); the effect re-checks each twin's exact slot value, route and order.
 * The host only shapes the round: `non-authz-dispatch.ts` settles it on the adapter (the authoritative `compute_expr`
 * verdict).
 */
import type { OrderEpochId } from '../../core/ports/kernel-host-ports.ts'
import {
  evalResponseOutcomeOf,
  type AlgebraicEvalRound,
  type CitedActorBoundary,
  type CitedEvalDelivery,
  type CitedTwin,
} from '../../kernel/causal/adapters/algebraic-eval-adapter.ts'
import type {
  AlgebraicOp,
  DecodedLeaf,
  EvalArm,
  LeafFrame,
} from '../../kernel/causal/effects/algebraic-eval-effect.ts'
import {
  decodeComponentOrNull,
  extractWireLeafSet,
  wireHeaderValues,
} from '../../kernel/wire-leaves.ts'
import { assertNever } from '../../run-status.ts'
import type { ComputeExprActorBoundary } from './prove-compute-expr-actor-boundary.ts'
import { toOutcomeOracleExchange, type ComputeExprExchange } from './prove-exchange-views.ts'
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
  /** The host-minted expression plaintext the challenge's slot leaf carries (verbatim, exactly once). */
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly operator: '*' | '+'
  readonly delivery: HostEvalDelivery
  /** The host-replayed byte-exact separator twin and malformed-eval deletion twin of this challenge. */
  readonly twins: { readonly separator: HostEvalDelivery; readonly malformed: HostEvalDelivery }
}

export interface AlgebraicEvalProducerInput {
  readonly control: HostEvalDelivery
  /** Challenge A first: its request's slot leaf names the slot. */
  readonly challenges: readonly HostEvalChallenge[]
  readonly actorBoundary: ComputeExprActorBoundary
  /** The claim's probe exchange (one challenge's evaluated arm). */
  readonly probe: string
}

/** The sealed round, or why the host could not shape a round at all. */
export type AlgebraicEvalProduction =
  | { readonly kind: 'sealed'; readonly round: AlgebraicEvalRound }
  | { readonly kind: 'unproduced'; readonly reason: 'slot_unresolved' }

const OP_OF: Readonly<Record<HostEvalChallenge['operator'], AlgebraicOp>> = {
  '*': 'mul',
  '+': 'add',
}

interface Decoded {
  readonly arm: EvalArm
  readonly leaves: readonly DecodedLeaf[] | null
}

/** Each path segment decoded once as a `path:<i>` leaf, or `null` when any segment holds a malformed escape. */
function pathLeavesOf(pathname: string): DecodedLeaf[] | null {
  const leaves: DecodedLeaf[] = []
  for (const [i, raw] of pathname.slice(1).split('/').entries()) {
    const value = decodeComponentOrNull(raw)
    if (value === null) return null
    leaves.push({ path: `path:${i}`, value })
  }
  return leaves
}

function decode(ex: ComputeExprExchange, state: RoundState, epoch: OrderEpochId): Decoded {
  const url = new URL(ex.pathAndQuery, 'http://round.invalid')
  const route = ex.method.toUpperCase()
  const pathLeaves = pathLeavesOf(url.pathname)
  const headers = wireHeaderValues(ex.requestHeaders)
  const body = ex.requestBody ?? null
  const read = extractWireLeafSet({
    body,
    contentType: headers.values.get('content-type')?.[0] ?? '',
  })
  // A body no media decoder reads (a raw `text/plain` note, a `{{...}}` template that is not JSON) is sealed as its
  // exact recorded bytes in one `body` leaf: no decode claim, so the decoder's not-JSON refusal never applies.
  const opaque = read.bodyFormat === 'opaque' && body !== null
  const bodyLeaves = opaque
    ? [{ path: 'body', value: body }]
    : read.leaves.map(l => ({ path: l.path, value: l.value }))
  const leaves =
    (read.truncated && !opaque) || headers.malformed || pathLeaves === null
      ? null
      : [
          ...pathLeaves,
          ...[...url.searchParams].map(([k, v]) => ({ path: `query:${k}`, value: v })),
          ...bodyLeaves,
        ]
  const headerLines = [...headers.values].flatMap(([k, vs]) => vs.map(v => `${k}: ${v}`))
  const planes = [`${ex.method} ${ex.pathAndQuery}`, headerLines.join('\n'), body ?? '']
  const order = roundHostOrder(state, ex.exchangeId)
  const text = ex.responseBody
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
        : { kind: 'whole', ...evalResponseOutcomeOf(ex), text },
  }
  return { arm, leaves }
}

/** The round's cited actor boundary: a failed replay stays distinct from a run with no lower persona. */
function citedActorBoundary(
  b: ComputeExprActorBoundary,
  sealedId: (ex: ComputeExprExchange) => string,
): CitedActorBoundary {
  if (b.actorPrivilege !== 'privileged') return { actor: b.actorPrivilege }
  const lower = b.lowerReplay
  switch (lower.kind) {
    case 'replayed': {
      const { privilege, delivery: d } = lower.replay
      switch (d.kind) {
        case 'direct': {
          const arm = sealedId(d.exchange)
          return { actor: 'privileged', lowerReplay: { kind: 'observed', privilege, arm } }
        }
        case 'stored': {
          const [left, right] = d.factors
          return {
            actor: 'privileged',
            lowerReplay: {
              kind: 'observed_stored',
              privilege,
              operands: { kind: 'host_minted', left, right },
              store: sealedId(d.store),
              renders: d.renders.map(sealedId),
            },
          }
        }
        default:
          return assertNever(d, 'ComputeExprLowerDelivery')
      }
    }
    case 'replay_failed':
      return { actor: 'privileged', lowerReplay: { kind: 'replay_failed' } }
    case 'no_lower_persona':
      return { actor: 'privileged', lowerReplay: { kind: 'not_replayed' } }
    default:
      return assertNever(lower, 'LowerTierReplay')
  }
}

/** Seals one `algebraic_eval` round from a recorded `compute_expr` round (module doc). */
export function produceAlgebraicEvalRound(
  core: ProveHostCore,
  state: RoundState,
  input: AlgebraicEvalProducerInput,
): AlgebraicEvalProduction {
  const epoch = `round-host-order:${core.runId}:${state.round}` as OrderEpochId
  // Decode cache over every exchange read; only cited arms enter the sealed ledger.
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
  const twin = (d: HostEvalDelivery): CitedTwin => ({ kind: 'observed', delivery: cite(d) })
  const challenges: AlgebraicEvalRound['challenges'][number][] = []
  // The leaf text around challenge A's expression; the effect fails a non-empty frame closed (`separator_twin_framed`).
  let frame: LeafFrame | null = null
  for (const c of input.challenges) {
    const v = slotValue(seal(toOutcomeOracleExchange(reqOf(c.delivery))))
    const at = v?.indexOf(c.expr) ?? -1
    if (v === undefined || at < 0 || v.indexOf(c.expr, at + 1) >= 0)
      return { kind: 'unproduced', reason: 'slot_unresolved' }
    frame ??= { before: v.slice(0, at), after: v.slice(at + c.expr.length) }
    const [left, right] = c.factors
    const i = c.expr.indexOf(left)
    const j = i < 0 ? -1 : c.expr.indexOf(right, i + left.length)
    if (j < 0) return { kind: 'unproduced', reason: 'slot_unresolved' }
    challenges.push({
      op: OP_OF[c.operator],
      operands: { kind: 'host_minted', left, right },
      prefix: c.expr.slice(0, i),
      separator: c.expr.slice(i + left.length, j),
      suffix: c.expr.slice(j + right.length),
      delivery: cite(c.delivery),
      separatorTwin: twin(c.twins.separator),
      malformedTwin: twin(c.twins.malformed),
    })
  }
  const control = cite(input.control)
  const controlReq = view(toOutcomeOracleExchange(reqOf(input.control)))
  const actorBoundary = citedActorBoundary(input.actorBoundary, ex => seal(ex).arm.exchangeId)
  const round: AlgebraicEvalRound = {
    ledger: [...ledger.values()],
    probe: input.probe,
    slot,
    ...(frame === null || frame.before + frame.after === '' ? {} : { frame }),
    control: { literal: slotValue(controlReq) ?? '', delivery: control },
    challenges,
    actorBoundary,
  }
  const probed = ledger.get(input.probe)?.response
  if (
    probed?.kind === 'whole' &&
    (probed.outcome.kind === 'redirect_location' || probed.outcome.kind === 'not_found_body')
  )
    core.onCounter?.('coding_prove.compute_expr.non_2xx_plane')
  return { kind: 'sealed', round }
}
