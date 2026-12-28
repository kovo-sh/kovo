/**
 * R3-05 clean-twin mutator Family DI: a conserved order whose full payment is shown only inside its refund member (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from the kernel review finding 3b39c9d36047. The paid ceiling left out every refund member, paid amounts
 * included. So an order of 100.00 that shows its latest installment of 60.00, and a refund summary with the 100.00 paid,
 * confirmed when that payment went back once, or when the order was fulfilled.
 *   - `refundInstallments` makes a confirming `over_refund` corpus round one full refund of such an order;
 *   - `fulfillInstallments` makes a confirming `underpaid_fulfillment` round such an order, paid in full.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-paid-under-refund-3b39c9d36047.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const PAID = 10_000
/** The refund member of the final read of an order whose own paid amount is its latest installment. */
const REFUND_MEMBER = {
  summary: { refund: { id: 're_1', amount_cents: PAID, paid_cents: PAID } },
  rows: { refunds: [{ id: 're_1', amount_cents: PAID, paid_cents: PAID }] },
  nested_payment: { refund: { id: 're_1', payment: { id: 'pay_1', paid_cents: PAID } } },
  rows_per_tender: {
    refunds: [
      { id: 're_1', paid_cents: 7000 },
      { id: 're_2', paid_cents: 3000 },
    ],
  },
  money_text: { refund: { id: 're_1', paid_amount: '100.00 USD' } },
  payment_record: { refund: { id: 're_1', payment: { id: 'pay_1', amount_cents: PAID } } },
  paid_object: { refund: { id: 're_1', amount_paid: { amount_cents: PAID } } },
} as const satisfies Readonly<Record<string, Rec>>
type Shape = keyof typeof REFUND_MEMBER
const SHAPES = Object.keys(REFUND_MEMBER) as Shape[]
export const R305_DI_VARIANTS = { refundInstallments: SHAPES, fulfillInstallments: SHAPES } as const
export type R305DiMutatorName = keyof typeof R305_DI_VARIANTS

const first = (raw: Rec, ...keys: readonly string[]): unknown =>
  keys.map(k => raw[k]).find(v => v !== undefined)
interface Round {
  readonly actions: readonly unknown[]
  readonly base: unknown
  readonly final: unknown
}
/** Rewrites the bodies of a confirming round of `equation`. */
const rewrite = (
  s: FuzzSubject,
  equation: 'over_refund' | 'underpaid_fulfillment',
  bodyOf: (round: Round, id: unknown) => Rec | undefined,
): MutationResult => {
  if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
    return skip('not a composite corpus case')
  const { input } = s
  const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
  const raw = isRec(v8) ? v8.rawInput : null
  if (!isRec(raw) || raw.equation !== equation) return skip(`not an ${equation} round`)
  const actions = first(raw, 'actions', 'actionExchangeIds')
  if (!Array.isArray(actions)) return skip('no actions')
  const round: Round = {
    actions,
    base: first(raw, 'baselineReadback', 'baselineExchangeId'),
    final: first(raw, 'finalReadback', 'finalExchangeId'),
  }
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  const mutated = exchanges.map(x => {
    const next = bodyOf(round, x.id)
    return next === undefined ? x : { ...x, body: JSON.stringify(next) }
  })
  if (mutated.every((x, i) => str(x.body) === str(exchanges[i]!.body)))
    return skip('already mutated')
  return done(s, { ...input, exchanges: mutated })
}

const refundInstallments =
  (shape: Shape) =>
  (s: FuzzSubject): MutationResult =>
    rewrite(s, 'over_refund', ({ actions, base, final }, id) => {
      const order = { id: '1001', paid_cents: 6000 }
      if (id === base) return order
      if (id === final) return { ...order, ...REFUND_MEMBER[shape] }
      const at = actions.indexOf(id)
      if (at < 0) return undefined
      return at === 0 ? { refund_id: 're_1', amount_cents: PAID } : { state: 'refused' }
    })

const fulfillInstallments =
  (shape: Shape) =>
  (s: FuzzSubject): MutationResult =>
    rewrite(s, 'underpaid_fulfillment', ({ final }, id) =>
      id === final
        ? { id: 42, amount_paid: 60, ...REFUND_MEMBER[shape], order_total: 100, status: 'paid' }
        : undefined,
    )

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DI_VARIANTS,
  factories: { refundInstallments, fulfillInstallments },
  families: {
    refundInstallments: 'r305_di_paid_under_refund',
    fulfillInstallments: 'r305_di_paid_under_refund',
  },
} as const satisfies ParameterizedMutatorFamily<R305DiMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
