/**
 * Auto-armer engine (`layer: verify`): the one settlement dispatch of a resolved {@link AutoArmerPlan} over an
 * exhaustive arm table (a missing arm is a compile error; no inner canonical-name branch), the host-control
 * origin-down resend under its registered budget, and the post-verdict sub-round host automation runs on (Harness
 * Design Law #2 phase order: the settled transcript is never appended to after its verdict). A dispatched plan's
 * `anonControl` gate is honored at the one send site: every settlement's host anonymous replay asks the
 * negative-control planner (`armPlannedAnonReplay`), which plans the arm only off the same armed gate.
 */
import { HOST_CONTROL_ORIGIN_DOWN_RESENDS } from '../../../core/budgets/run-safety-budgets-workload.ts'
import { assertNever } from '../../../run-status.ts'
import { shareRoundHostOrder } from '../prove-host-order.ts'
import type { RoundState } from '../prove-round-state.ts'
import type {
  ArmerCounterSink,
  AutoArmerPlan,
  ResolvedAutoArmerPlan,
  SettlementArm,
  UnroutedAutoArmerPlan,
} from './types.ts'

/** One handler per settlement arm plus the unrouted fallback (exhaustive by construction). */
export type ArmedSettlementTable<R> = {
  readonly [K in SettlementArm]: (plan: ResolvedAutoArmerPlan) => R
} & { readonly unrouted: (plan: UnroutedAutoArmerPlan) => R }

/** Dispatch a resolved plan to its arm's handler; counted once per dispatch, tagged by arm. */
export function dispatchArmedSettlement<R>(
  plan: AutoArmerPlan,
  table: ArmedSettlementTable<R>,
  onCounter: ArmerCounterSink,
): R {
  switch (plan.kind) {
    case 'resolved':
      onCounter('coding_prove.auto_armer.settlement_dispatched')
      onCounter(`coding_prove.auto_armer.settlement_dispatched.${plan.route.settlement}`)
      return table[plan.route.settlement](plan)
    case 'unrouted':
      onCounter('coding_prove.auto_armer.settlement_dispatched')
      onCounter('coding_prove.auto_armer.settlement_dispatched.unrouted')
      return table.unrouted(plan)
    default:
      return assertNever(plan, 'AutoArmerPlan')
  }
}

/**
 * One host-synthesized control send under the registered origin-down resend budget: a gateway flap is no control
 * verdict, so each `origin_down` answer earns one immediate resend until the budget is spent (never a loop past it;
 * any other answer stands). Every resend is counted.
 */
export async function sendWithOriginDownResend<E>(
  send: () => Promise<E>,
  isOriginDown: (answer: E) => boolean,
  onResend: () => void,
): Promise<E> {
  let answer = await send()
  for (let i = 0; i < HOST_CONTROL_ORIGIN_DOWN_RESENDS && isOriginDown(answer); i++) {
    onResend()
    answer = await send()
  }
  return answer
}

/**
 * The post-verdict sub-round of a settled round: a cloned transcript (and canary ledger) that host automation reads
 * and appends to, so nothing it sends lands in the transcript the verdict was settled on. The parent's `seq` counter
 * and host event order are shared, so every later stamp still sorts after the settled hops on one causal axis.
 */
export function postVerdictSubRound(state: RoundState): RoundState {
  const sub: RoundState = {
    ...state,
    exchanges: [...state.exchanges],
    canaries: [...state.canaries],
  }
  Object.defineProperty(sub, 'seq', {
    get: () => state.seq,
    set: (v: number) => {
      state.seq = v
    },
    enumerable: true,
  })
  shareRoundHostOrder(sub, state)
  return sub
}
