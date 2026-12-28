/**
 * R3-05 clean-twin mutator Family DJ: a form refund whose first key or last value is no amount on the wire (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from the kernel review finding 7ed4e1c1fcc0. A recorded request body was read trimmed. So
 * `\ufeffamount_cents=15000`, which names no amount to a form parser, counted as a request for 150.00. The app refunds
 * the 100.00 that was paid and answers with the payment, whose gross amount is 150.00.
 *   - `padFormRefund` makes a confirming `over_refund` corpus round one such refund. Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-padded-form-refund-7ed4e1c1fcc0.test.ts`.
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

const GROSS = 15_000
const ORDER = '/v1/orders/1001'
export const R305_DJ_FORM = `amount_cents=${GROSS}`
/** The wire text of the request body: to a form parser, none names the strict amount `GROSS` under `amount_cents`. */
const SENT = {
  leading_space: ` ${R305_DJ_FORM}`,
  leading_newline: `\r\n${R305_DJ_FORM}`,
  leading_nbsp: `\u00a0${R305_DJ_FORM}`,
  leading_bom: `\ufeff${R305_DJ_FORM}`,
  trailing_newline: `${R305_DJ_FORM}\n`,
  trailing_nbsp: `${R305_DJ_FORM}\u00a0`,
  json_object: JSON.stringify({ amount_cents: GROSS }),
  padded_json_object: ` ${JSON.stringify({ amount_cents: GROSS })}`,
} as const satisfies Readonly<Record<string, string>>
type Shape = keyof typeof SENT
export const R305_DJ_VARIANTS = { padFormRefund: Object.keys(SENT) as Shape[] } as const
export type R305DjMutatorName = keyof typeof R305_DJ_VARIANTS

const first = (raw: Rec, ...keys: readonly string[]): unknown =>
  keys.map(k => raw[k]).find(v => v !== undefined)

const padFormRefund =
  (shape: Shape) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
    const raw = isRec(v8) ? v8.rawInput : null
    if (!isRec(raw) || raw.equation !== 'over_refund') return skip('not an over_refund round')
    const actions = first(raw, 'actions', 'actionExchangeIds')
    if (!Array.isArray(actions)) return skip('no actions')
    const base = first(raw, 'baselineReadback', 'baselineExchangeId'),
      final = first(raw, 'finalReadback', 'finalExchangeId')
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    if (exchanges.some(x => x.id === actions[0] && x.requestJson === SENT[shape]))
      return skip('already mutated')
    const mutated = exchanges.map(x => {
      if (x.id === base || x.id === final) {
        const state = x.id === base ? 'paid' : 'refunded'
        return {
          ...x,
          pathAndQuery: ORDER,
          body: JSON.stringify({ id: '1001', paid_cents: 10_000, state }),
        }
      }
      const at = actions.indexOf(x.id)
      if (at < 0) return x
      if (at > 0) return { ...x, body: JSON.stringify({ state: 'refused' }) }
      return {
        ...x,
        pathAndQuery: `${ORDER}/refund`,
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestJson: SENT[shape],
        body: JSON.stringify({ payment_id: 'pay_9', amount_cents: GROSS, refund_id: 're_1' }),
      }
    })
    return done(s, { ...input, exchanges: mutated })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DJ_VARIANTS,
  factories: { padFormRefund },
  families: { padFormRefund: 'r305_dj_padded_form_refund' },
} as const satisfies ParameterizedMutatorFamily<R305DjMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
