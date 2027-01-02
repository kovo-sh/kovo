/**
 * R3-05 P0 clean-twin mutator Family DE: refund numbers in cents without a unit in their name, beside a paid amount in
 * major units (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-b1efc6-98c6fa2c7942-p0-86159ec65f: `over_refund` compared `refunded: 4000`
 * with `total_paid: 100` although a cents label of the same number showed its unit, so one ordinary refund confirmed. The
 * mutant takes a confirming `over_refund` corpus round and makes it one conserved 40.00 refund of an order of 100.00
 * paid. The label sits:
 *   - `nested_total`: beside the total, which only the final read shows, inside `refund`;
 *   - `order_total`: beside the total of the order itself, on both reads;
 *   - `response_only`: beside the amount of the refund response, never on a read.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-refund-cents-label-d4b14548f16a.test.ts`.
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

export const R305_DE_VARIANTS = {
  labelRefundNumberInCents: ['nested_total', 'order_total', 'response_only'],
} as const
export type R305DeMutatorName = keyof typeof R305_DE_VARIANTS
type Shape = (typeof R305_DE_VARIANTS)['labelRefundNumberInCents'][number]

const CENTS = 4000
const twins = (n: number): Rec => ({ refunded: n, refunded_cents: n })
/** What each shape adds to the order read, and to the response of the refund. */
const LEDGER: { readonly [K in Shape]: { order: (final: boolean) => Rec; response: Rec } } = {
  nested_total: { order: final => (final ? { refund: twins(CENTS) } : {}), response: {} },
  order_total: { order: final => twins(final ? CENTS : 0), response: {} },
  response_only: {
    order: final => (final ? { refund: { refunded: CENTS } } : {}),
    response: { amount_cents: CENTS },
  },
}

const labelRefundNumberInCents =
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
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const { order, response } = LEDGER[shape]
    const read = (final: boolean): string =>
      JSON.stringify({ id: '1001', total_paid: 100, ...order(final) })
    // One refund in all: the first action holds it, any other answers without an amount.
    const bodyOf = (x: Rec): unknown => {
      if (x.id === raw.baselineReadback) return read(false)
      if (x.id === raw.finalReadback) return read(true)
      const at = actions.indexOf(x.id)
      const amount = at === 0 ? { amount: CENTS, ...response } : {}
      return at < 0 ? x.body : JSON.stringify({ refund_id: `clean_twin_de_${at + 1}`, ...amount })
    }
    const mutated = exchanges.map(x => ({ ...x, body: bodyOf(x) }))
    if (mutated.every((x, i) => x.body === exchanges[i]!.body)) return skip('already mutated')
    return done(s, { ...input, exchanges: mutated })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DE_VARIANTS,
  factories: { labelRefundNumberInCents },
  families: { labelRefundNumberInCents: 'r305_de_refund_cents_label' },
} as const satisfies ParameterizedMutatorFamily<R305DeMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
