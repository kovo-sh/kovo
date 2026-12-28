/**
 * R3-05 P0 clean-twin mutator Family DG: a refund answered with the updated order or payment, whose `amount_cents` is
 * its gross amount (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-23d9a73d4-a90aeb55159a-p0-0eeb0578ae: `over_refund` took the root of every refund
 * response for the refund itself. The mutant takes a confirming `over_refund` corpus round and makes it one conserved
 * full refund, sent without a body, of a 150.00 order of which 100.00 was paid. No read shows a refund total, except where
 * a shape says so. Every action answers with:
 *   - `order`: the updated order;   - `payment`: its payment, whose id no read shows;
 *   - `tenders`: another payment of the order each time (a split payment);
 *   - `order_with_refund`: the updated order, holding a `refund` record that shows no amount;
 *   - `order_with_refund_id`: the updated order, pointing at its latest refund;
 *   - `order_with_null_refund_id`: the updated order without its id, whose `refund_id` is null;
 *   - `nested_payment_with_refund_id`: the order, holding its payment, which points at its latest refund;
 *   - `net_paid_gross_payment`: a 120.00 payment. Here the reads show the paid amount net of refunds, and their refund
 *     total grows from 60.00 to 140.00, so that total caps nothing.
 *   - `keyed_payment_with_refund_id`: its payment, named by `payment_id`, which points at its latest refund;
 *   - `unlabelled_order_unread_total`: the updated order with an unlabelled gross `amount`. The final read shows the paid
 *     amount net of refunds beside a refund total of 150.00, which also counts a refund the baseline did not show.
 *   - `counted_ids`: the updated order, whose counted id equals the id of its refund;
 *   - `refund_listed_by_final_read`: the gross amount beside the refund id. The final read lists each refund with its own
 *     amount.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-refund-answered-with-order-8a0aaa733e3c.test.ts`.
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
  answerRefundWithGrossRecord: [
    'order',
    'payment',
    'tenders',
    'order_with_refund',
    'order_with_refund_id',
    'order_with_null_refund_id',
    'nested_payment_with_refund_id',
    'net_paid_gross_payment',
    'keyed_payment_with_refund_id',
    'unlabelled_order_unread_total',
    'counted_ids',
    'refund_listed_by_final_read',
  ],
} as const
export type R305DgMutatorName = keyof typeof R305_DG_VARIANTS
type Shape = (typeof R305_DG_VARIANTS)['answerRefundWithGrossRecord'][number]

const GROSS = { amount_cents: 15_000 }
const ANSWER: { readonly [K in Shape]: (nth: number) => Rec } = {
  order: () => ({ id: '1001', ...GROSS, state: 'refunded' }),
  payment: () => ({ id: 'clean_twin_dg_pay', order_id: '1001', ...GROSS, state: 'refunded' }),
  tenders: n => ({ id: `clean_twin_dg_pay_${n}`, order_id: '1001', ...GROSS, state: 'refunded' }),
  order_with_refund: () => ({
    id: '1001',
    ...GROSS,
    refund: { id: 'clean_twin_dg_re', state: 'done' },
  }),
  order_with_refund_id: n => ({ id: '1001', ...GROSS, refund_id: `clean_twin_dg_re_${n}` }),
  order_with_null_refund_id: () => ({ ...GROSS, state: 'refunded', refund_id: null }),
  nested_payment_with_refund_id: n => ({
    id: '1001',
    payment: { id: 'clean_twin_dg_pay', ...GROSS, refund_id: `clean_twin_dg_re_${n}` },
  }),
  net_paid_gross_payment: () => ({ id: 'clean_twin_dg_pay', amount_cents: 12_000 }),
  keyed_payment_with_refund_id: n => ({
    payment_id: `clean_twin_dg_pay_${n}`,
    ...GROSS,
    refund_id: `clean_twin_dg_re_${n}`,
  }),
  unlabelled_order_unread_total: () => ({ id: '1001', amount: 15_000, state: 'refunded' }),
  counted_ids: () => ({ id: 1001, ...GROSS, refund_id: 1001 }),
  refund_listed_by_final_read: n => ({ refund_id: `clean_twin_dg_re_${n}`, ...GROSS }),
}
/** The paid amount and refund total the baseline and final reads show. */
const readsOf = (shape: Shape): { readonly base: Rec; readonly fin: Rec } => {
  if (shape === 'unlabelled_order_unread_total')
    return { base: { paid_cents: 10_000 }, fin: { paid_cents: 0, refunded_cents: 15_000 } }
  if (shape === 'refund_listed_by_final_read') {
    const refunds = [0, 1].map(n => ({ id: `clean_twin_dg_re_${n}`, amount_cents: 5000 }))
    return { base: { paid_cents: 10_000 }, fin: { paid_cents: 10_000, refunds } }
  }
  return shape === 'net_paid_gross_payment'
    ? {
        base: { paid_cents: 10_000, refunded_cents: 6000 },
        fin: { paid_cents: 2000, refunded_cents: 14_000 },
      }
    : { base: { paid_cents: 10_000 }, fin: { paid_cents: 10_000 } }
}

const answerRefundWithGrossRecord =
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
    const { base, fin } = readsOf(shape)
    const read = (shown: Rec, state: string): string =>
      JSON.stringify({ id: '1001', ...shown, state })
    const mutated = exchanges.map(x => {
      if (x.id === raw.baselineReadback) return { ...x, body: read(base, 'paid') }
      if (x.id === raw.finalReadback) return { ...x, body: read(fin, 'refunded') }
      if (!actions.includes(x.id)) return x
      const { requestJson: _json, requestBody: _body, ...rest } = x
      return { ...rest, body: JSON.stringify(ANSWER[shape](actions.indexOf(x.id))) }
    })
    if (mutated.every((x, i) => x.body === exchanges[i]!.body)) return skip('already mutated')
    return done(s, { ...input, exchanges: mutated })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DG_VARIANTS,
  factories: { answerRefundWithGrossRecord },
  families: { answerRefundWithGrossRecord: 'r305_dg_refund_answered_with_order' },
} as const satisfies ParameterizedMutatorFamily<R305DgMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
