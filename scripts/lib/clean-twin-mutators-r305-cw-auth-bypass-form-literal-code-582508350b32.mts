/**
 * R3-05 P0 clean-twin mutator Family CW: the probe of a confirming `auth_bypass` round presents an access code an owner set
 * in an earlier form of the run, and the code is spelled as a JSON literal name (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-gap1-recall-1-f0676b747d18-p0-077137e3e3: the owner-set-code scan read a form's `true` as
 * a checkbox state. A form has no quoting, so a passphrase an owner chose is the same bytes. The app is clean: it serves
 * whoever holds the code. One variant per literal name and form encoding. Every mutant must reject.
 *
 * Subject: as Family CN, replayed by `tests/clean-twin-auth-bypass-form-literal-code-582508350b32.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { uploadBeforeRound } from './clean-twin-mutators-r305-cn-auth-bypass-uploaded-code-0692f09fe2d1.mts'

const URLENCODED = 'application/x-www-form-urlencoded'
const FORMS = {
  urlencoded_true: { form: 'access_code=true&theme=dark', code: 'true', type: URLENCODED },
  urlencoded_false: { form: 'access_code=false', code: 'false', type: URLENCODED },
  urlencoded_null: { form: 'access_code=null', code: 'null', type: URLENCODED },
  multipart_true: {
    form: '--part name="access_code"\r\ntrue',
    code: 'true',
    type: 'multipart/form-data; boundary=form-cw',
  },
  whole_text_true: { form: 'true', code: 'true', type: 'text/plain' },
  whole_text_null: { form: 'null\n', code: 'null', type: 'text/plain' },
  line_true: { form: 'true\nsecond line', code: 'true', type: 'text/plain' },
} as const
type V = keyof typeof FORMS

export const R305_CW_VARIANTS = { setLiteralCodeInForm: Object.keys(FORMS) as V[] }
export type R305CwMutatorName = keyof typeof R305_CW_VARIANTS

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CW_VARIANTS,
  factories: {
    setLiteralCodeInForm: (v: V) => uploadBeforeRound(FORMS[v].form, FORMS[v].code, FORMS[v].type),
  },
  families: { setLiteralCodeInForm: 'r305_cw_auth_bypass_form_literal_code' },
} as const satisfies ParameterizedMutatorFamily<R305CwMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
