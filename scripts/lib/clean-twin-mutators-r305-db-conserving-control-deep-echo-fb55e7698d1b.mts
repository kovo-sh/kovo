/**
 * R3-05 P0 clean-twin mutator Family DB: a conserving control whose credit shows only deep in its response (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-81b2cc5c1-85a411560686-p0-fe69ed3fc4: an amount first named below depth 4 of a
 * response was counted as the control's proven credit, so the control passed as conserving and licensed a compliant
 * single top-up as minted balance. The mutant takes a `balance_minting` corpus round with one control-arm REST write
 * outside the listed actions, drops every number from that control's request, and answers it with its credit nested in:
 *   - `connection`: a list of nodes;   - `record`: plain objects;   - `container`: a deep `credit: { amount }`.
 * Nothing on the wire proves the control's credit any more, so no mutant may confirm on it.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-conserving-control-deep-echo-fb55e7698d1b.test.ts`.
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

export const R305_DB_VARIANTS = {
  nestControlCreditDeep: ['connection', 'record', 'container'],
} as const
export type R305DbMutatorName = keyof typeof R305_DB_VARIANTS
type Shape = (typeof R305_DB_VARIANTS)['nestControlCreditDeep'][number]

const DEEP: { readonly [K in Shape]: (amount: number) => Rec } = {
  connection: amount => ({ data: { topUp: { edges: [{ node: { amount } }] } } }),
  record: amount => ({ data: { result: { entry: { detail: { line: { amount } } } } } }),
  container: amount => ({
    data: { result: { entry: { detail: { line: { credit: { amount } } } } } },
  }),
}

const nestControlCreditDeep =
  (shape: Shape) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
    const raw = isRec(v8) ? v8.rawInput : null
    if (!isRec(raw) || raw.equation !== 'balance_minting' || !Array.isArray(raw.actions))
      return skip('not a balance_minting round')
    const actions: readonly unknown[] = raw.actions
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const controls = exchanges.filter(
      x => x.arm === 'control' && x.method === 'POST' && !actions.includes(x.id),
    )
    const [control] = controls
    if (control === undefined || controls.length > 1) return skip('not exactly one control write')
    const request = isRec(control.requestJson) ? control.requestJson : null
    if (request === null || 'query' in request) return skip('the control is no REST JSON write')
    const amount = Object.values(request).find(v => typeof v === 'number')
    if (typeof amount !== 'number') return skip('the control request names no amount')
    const words = Object.entries(request).filter(([, v]) => typeof v === 'string')
    const twin: Rec = {
      ...control,
      requestJson: { code: 'ten', ...Object.fromEntries(words) },
      body: JSON.stringify(DEEP[shape](amount)),
    }
    return done(s, { ...input, exchanges: exchanges.map(x => (x === control ? twin : x)) })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DB_VARIANTS,
  factories: { nestControlCreditDeep },
  families: { nestControlCreditDeep: 'r305_db_conserving_control_deep_echo' },
} as const satisfies ParameterizedMutatorFamily<R305DbMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
