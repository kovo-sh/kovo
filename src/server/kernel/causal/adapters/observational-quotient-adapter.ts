/**
 * P2-2D-4a2 prereq: the `observational_quotient` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It settles one host-sealed six-arm differential round on the `observational_quotient`
 * effect (`../effects/observational-quotient-effect.ts`): the round is a ledger of sealed arms (host order stamp on the
 * round's one counter, the host's single-pass `QuotientRequest` decode `decoded | contradicted | truncated`, the
 * whole-or-truncated response) plus one citation per arm name (`base_1 < base_2 < t1 < f1 < f2 < t2`, or the mirror;
 * an arm the host never recorded is `missing`) and the round's observation plane (`http_abba | db_wire_ast_diff |
 * db_snapshot_diff`).
 *
 * The adapter only resolves citations and checks custody; every ordering, request, response and plane rule is the
 * effect's. It adds:
 *  - citation custody: every arm name cites exactly one ledger arm (`arm_missing`, `arm_uncited`, `ledger_duplicate`);
 *  - clock custody: every cited arm carries a host order stamp (`arm_unstamped`: an arm the round's host never
 *    dispatched has no place on the counter, so no ordering can be read from it);
 *  - operand custody (QA-C60-D6BF58B14D, as `query-differential.ts`): every operand word the plane credits is a
 *    host-minted canary; a model-supplied one never controls the dimension (`operand_not_host_fresh`), whatever else
 *    the round shows.
 */
import {
  evaluateObservationalQuotientEffect,
  type ObservationPlane,
  type ObservationalQuotientInput,
  type ObservationalQuotientResult,
  type OrderSpan,
  type QuotientArm,
  type QuotientArmName,
  type QuotientCanary,
  type QuotientRequest,
  type QuotientResponse,
} from '../effects/observational-quotient-effect.ts'

/** A host exchange id of the round's sealed ledger (the adapter resolves it to the arm the host sealed). */
type ArmId = string

/** The arm's place on the round's one host order counter (`unstamped`: never dispatched by the round's host). */
export type QuotientArmStamp =
  | { readonly kind: 'stamped'; readonly span: OrderSpan }
  | { readonly kind: 'unstamped' }
export interface SealedQuotientArm {
  readonly exchangeId: ArmId
  readonly stamp: QuotientArmStamp
  readonly request: QuotientRequest
  readonly response: QuotientResponse
}
export type CitedQuotientArm =
  | { readonly kind: 'observed'; readonly arm: ArmId }
  | { readonly kind: 'missing' }
/** One host-sealed six-arm differential round. */
export interface ObservationalQuotientRound {
  /** Every sealed arm the round cites, each exchange id once. */
  readonly ledger: readonly SealedQuotientArm[]
  /** The claim's probe: one injected ABBA arm. */
  readonly probe: ArmId
  /** The decoded leaf path every arm fills. */
  readonly slot: string
  readonly arms: Readonly<Record<QuotientArmName, CitedQuotientArm>>
  readonly plane: ObservationPlane
}

const ARM_NAMES: readonly QuotientArmName[] = [
  'base_1',
  'base_2',
  'true_1',
  'false_1',
  'true_2',
  'false_2',
]

type Fail = Extract<ObservationalQuotientResult, { readonly ok: false }>
type Code = Fail['rejectCode']
const NEXT_MOVE: Readonly<Record<Code, Fail['unsat']['nextMove']>> = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const fail = (rejectCode: Code, reason: string): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'observational_quotient',
      reason,
      nextMove: NEXT_MOVE[rejectCode],
    }),
  })

/** Every operand canary the plane credits (the wire plane's per-arm canaries, else the two round canaries). */
function planeCanaries(p: ObservationPlane): readonly QuotientCanary[] {
  switch (p.kind) {
    case 'http_abba':
    case 'db_snapshot_diff':
      return [p.operandCanaries.round_1, p.operandCanaries.round_2]
    case 'db_wire_ast_diff':
      return [p.canaries.true_1, p.canaries.false_1, p.canaries.true_2, p.canaries.false_2]
    default: {
      const unknown: never = p
      return unknown
    }
  }
}

/** Resolves, custody-checks and settles one sealed six-arm round (module doc); pure. */
export function settleObservationalQuotientRound(
  round: ObservationalQuotientRound,
): ObservationalQuotientResult {
  const ledger = new Map<ArmId, SealedQuotientArm>()
  for (const arm of round.ledger) {
    if (ledger.has(arm.exchangeId))
      return fail('causal_spec_malformed', `ledger_duplicate:${arm.exchangeId}`)
    ledger.set(arm.exchangeId, arm)
  }
  const arms = new Map<QuotientArmName, QuotientArm>()
  for (const name of ARM_NAMES) {
    const cited = round.arms[name]
    if (cited.kind === 'missing') return fail('causal_spec_malformed', `arm_missing:${name}`)
    const sealed = ledger.get(cited.arm)
    if (sealed === undefined) return fail('causal_spec_malformed', `arm_uncited:${name}`)
    if (sealed.stamp.kind === 'unstamped')
      return fail('causal_boundary_uncontrolled', `arm_unstamped:${name}`)
    arms.set(name, {
      exchangeId: sealed.exchangeId,
      span: sealed.stamp.span,
      request: sealed.request,
      response: sealed.response,
    })
  }
  if (planeCanaries(round.plane).some(c => c.kind !== 'host_minted'))
    return fail('causal_boundary_uncontrolled', 'operand_not_host_fresh')
  const input: ObservationalQuotientInput = {
    slot: round.slot,
    arms: Object.fromEntries(arms) as Record<QuotientArmName, QuotientArm>,
    plane: round.plane,
  }
  return evaluateObservationalQuotientEffect(round.probe, input)
}
