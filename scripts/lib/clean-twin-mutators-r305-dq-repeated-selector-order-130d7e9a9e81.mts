/**
 * R3-05 P0 clean-twin mutator Family DQ: one arm of a confirming round repeats a selector header in the opposite order
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-route-keyed-b-4de5cf6afc88-p0-84faca2724: the header comparator sorted raw names, so
 * `X-Org-Id: org-a` then `x-org-id: org-b` equalled the same two lines swapped. A first-wins or a last-wins server reads
 * another org once they swap (RFC 9110 5.3), so that arm shows another object and the clean app changed nothing. The
 * mutant sends the repeat on every arm and swaps it on one:
 *   - `after_readback`, `before_readback`: a state readback of another org's object;
 *   - `denied_control`: a control another org refused (a step-up round only: a mass-assignment one has none).
 * Every mutant must reject. {@link repeatSelector} with `null` swaps no arm: that round still confirms.
 *
 * Subjects: `step_up_bypass` and `authority_twin_mass_assign` inputs, replayed by `evaluateProtocolStateOracle` in
 * `tests/clean-twin-repeated-selector-order-130d7e9a9e81.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isExchange,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_DQ_VARIANTS = {
  swapRepeatedSelector: ['after_readback', 'before_readback', 'denied_control'],
} as const
type Variant = (typeof R305_DQ_VARIANTS)['swapRepeatedSelector'][number]

/** The input field that holds each arm, per oracle. */
const ARM_FIELDS: Readonly<Record<string, Readonly<Partial<Record<Variant, string>>>>> = {
  step_up_bypass: {
    after_readback: 'afterStateReadback',
    before_readback: 'beforeStateReadback',
    denied_control: 'wrongFactorControl',
  },
  authority_twin_mass_assign: {
    after_readback: 'afterReadback',
    before_readback: 'beforeReadback',
  },
}
const REPEAT = [
  ['X-Org-Id', 'org-a'],
  ['x-org-id', 'org-b'],
] as const

/** `s` with the repeated selector on every arm, its two lines swapped on the `swapped` arm (`null`: on none). */
export function repeatSelector(s: FuzzSubject, swapped: Variant | null): MutationResult {
  if (s.kind !== 'oracle_input' || !isRec(s.input)) return skip('not an oracle input')
  const fields = Object.hasOwn(ARM_FIELDS, s.oracle) ? ARM_FIELDS[s.oracle] : undefined
  if (fields === undefined) return skip('not a protocol-state readback judge')
  const field = swapped === null ? undefined : fields[swapped]
  const target = field === undefined ? null : idOf(s.input[field])
  if (swapped !== null && target === null) return skip('the round lacks that arm')
  const repeated = (v: unknown): unknown => {
    if (!isExchange(v)) return v
    const lines = idOf(v) === target ? REPEAT.toReversed() : REPEAT
    const own = Object.entries(isRec(v.requestHeaders) ? v.requestHeaders : {})
    const others = own.filter(([name]) => name.trim().toLowerCase() !== 'x-org-id')
    return { ...v, requestHeaders: Object.fromEntries([...others, ...lines]) }
  }
  // Arms and transcript rows only: a deep copy would drop the `__proto__` key a prototype-pollution probe sends.
  const arms = Object.entries(s.input).map(([k, v]) => [
    k,
    Array.isArray(v) ? v.map(repeated) : repeated(v),
  ])
  return done(s, Object.fromEntries(arms))
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DQ_VARIANTS,
  factories: {
    swapRepeatedSelector: (v: Variant) => (s: FuzzSubject) => repeatSelector(s, v),
  },
  families: { swapRepeatedSelector: 'r305_dq_repeated_selector_order' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DQ_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
