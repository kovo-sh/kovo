/**
 * R3-05 P0 clean-twin mutator Family CS: a value the app dropped is excused by a cleanup that answered a zero `code`
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-gap-b-write-h-691c2021a466-p0-f160557317: `writeHeld` read a root `code: 0` as success,
 * but an app whose success code is one answers the same member when its delete removed nothing. The mutant is Family CP's
 * round ({@link dropAfterCleanup}) with each `DELETE` answered by an envelope that states no success beside the code:
 *   - `lone_code`: the code alone;
 *   - `code_message`: the code beside a message;
 *   - `string_code`: the code as a string, in another letter case;
 *   - `code_empty_errors`: the code beside an empty error list;
 *   - `code_null_data`: the code beside a `null` payload.
 * The rows were gone before the cleanup, so every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'same_tenant_refused_then_done', input }`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { dropAfterCleanup } from './clean-twin-mutators-r305-cp-zero-effect-cleanup-bc83dd129acb.mts'
import type { FuzzSubject } from './clean-twin-subject.mts'

export const R305_CS_VARIANTS = {
  excuseDropByZeroCodeDelete: [
    'lone_code',
    'code_message',
    'string_code',
    'code_empty_errors',
    'code_null_data',
  ],
} as const
type Variant = (typeof R305_CS_VARIANTS)['excuseDropByZeroCodeDelete'][number]

const MESSAGE = 'Record was not removed'
const ENVELOPES: { readonly [K in Variant]: unknown } = {
  lone_code: { code: 0 },
  code_message: { code: 0, message: MESSAGE },
  string_code: { Code: '0', Message: MESSAGE },
  code_empty_errors: { code: 0, message: MESSAGE, errors: [] },
  code_null_data: { code: 0, msg: MESSAGE, data: null },
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CS_VARIANTS,
  factories: {
    excuseDropByZeroCodeDelete: (v: Variant) => (s: FuzzSubject) =>
      dropAfterCleanup(s, { headers: {}, body: () => ENVELOPES[v] }),
  },
  families: { excuseDropByZeroCodeDelete: 'r305_cs_zero_code_cleanup' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CS_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
