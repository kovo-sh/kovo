/**
 * R3-05 P0 clean-twin mutator Family DG: a conserved refund in a shop that shows its paid amount net of refunds (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from post-merge P0 pmr-9801cf717d1d: an order of 160.00 with 60.00 refunded shows `paid_cents: 10000`. One more
 * conserved refund moves the paid amount down and the order's cumulative refund total above 10000, so comparing that total
 * with the net paid amount confirmed. The mutant takes a confirming `over_refund` corpus round and makes it such a round:
 *   - `major_amount`: the refund response shows an unlabelled 80;
 *   - `silent_response`: the refund response shows no amount;
 *   - `replayed_answer`: two answers show one and the same refund of 60.00 (rounds of two or more actions only).
 *   - `steady_payment`: the reads also show the latest payment, whose own paid amount never moves;
 *   - `paid_object`: the same, and the order's own paid amount is a money object (`paid: { amount_cents }`);
 *   - `nested_payment`: the same, and the order's own net paid amount has a name the kernel does not read (`net_paid_cents`).
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-net-paid-refund-total-9801cf717d1d.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DG_VARIANTS = {
  showPaidNetOfRefunds: [
    'major_amount',
    'silent_response',
    'replayed_answer',
    'steady_payment',
    'paid_object',
    'nested_payment',
  ],
} as const
export type R305DgMutatorName = keyof typeof R305_DG_VARIANTS
type Shape = (typeof R305_DG_VARIANTS)['showPaidNetOfRefunds'][number]

const CHARGED = 16_000
const BEFORE = 6000
const ID = 'clean_twin_dg_1'
/** What the window refunds in cents, and the answer of each action (`at` counts them from 0). */
const ROUND: {
  readonly [K in Shape]: {
    refund: number
    minActions: number
    answer: (at: number) => Rec
    /** What both reads show beside the order's own amounts. */
    beside?: Rec
    /** How the reads show the order's own net paid amount (else `paid_cents`). */
    paid?: (cents: number) => Rec
  }
} = {
  major_amount: {
    refund: 8000,
    minActions: 1,
    answer: at => (at === 0 ? { refund_id: ID, amount: 80 } : { state: 'refused' }),
  },
  silent_response: {
    refund: 8000,
    minActions: 1,
    answer: at => (at === 0 ? { refund_id: ID } : { state: 'refused' }),
  },
  replayed_answer: {
    refund: 6000,
    minActions: 2,
    answer: at => (at < 2 ? { refund_id: ID, amount_cents: 6000 } : { state: 'refused' }),
  },
  steady_payment: {
    refund: 8000,
    minActions: 1,
    answer: at => (at === 0 ? { refund_id: ID, amount_cents: 8000 } : { state: 'refused' }),
    beside: { latest_payment: { paid_cents: CHARGED - BEFORE } },
  },
  paid_object: {
    refund: 8000,
    minActions: 1,
    answer: at => (at === 0 ? { refund_id: ID } : { state: 'refused' }),
    beside: { latest_payment: { paid_cents: CHARGED - BEFORE } },
    paid: cents => ({ paid: { amount_cents: cents } }),
  },
  nested_payment: {
    refund: 8000,
    minActions: 1,
    answer: at => (at === 0 ? { refund_id: ID } : { state: 'refused' }),
    beside: { latest_payment: { paid_cents: CHARGED - BEFORE } },
    paid: cents => ({ net_paid_cents: cents }),
  },
}

const showPaidNetOfRefunds =
  (shape: Shape) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
    const raw = isRec(v8) ? v8.rawInput : null
    if (!isRec(raw) || raw.equation !== 'over_refund' || !Array.isArray(raw.actions))
      return skip('not an over_refund round')
    const actions: readonly unknown[] = raw.actions
    const { refund, minActions, answer, beside, paid } = ROUND[shape]
    if (actions.length < minActions) return skip('too few refund actions')
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const read = (refunded: number): string =>
      JSON.stringify({
        id: '1001',
        ...(paid?.(CHARGED - refunded) ?? { paid_cents: CHARGED - refunded }),
        refunded_cents: refunded,
        ...beside,
      })
    const bodyOf = (x: Rec): unknown => {
      if (x.id === raw.baselineReadback) return read(BEFORE)
      if (x.id === raw.finalReadback) return read(BEFORE + refund)
      const at = actions.indexOf(x.id)
      return at < 0 ? x.body : JSON.stringify(answer(at))
    }
    const mutated = exchanges.map(x => ({ ...x, body: bodyOf(x) }))
    if (mutated.every((x, i) => x.body === exchanges[i]!.body)) return skip('already mutated')
    return done(s, { ...input, exchanges: mutated })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DG_VARIANTS,
  factories: { showPaidNetOfRefunds },
  families: { showPaidNetOfRefunds: 'r305_dg_net_paid_refund_total' },
} as const satisfies ParameterizedMutatorFamily<R305DgMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
