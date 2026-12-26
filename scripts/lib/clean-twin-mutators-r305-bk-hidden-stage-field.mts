/**
 * R3-05 P0 clean-twin mutator Family BK: a burst refused on a hidden stage field, never on the credential (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k6-anti-abus-83305ac7caa6-p0-e751f0dbff: the pre-auth stage guard learned a login
 * form's hidden fields only from the page each guess re-rendered, so a burst answered by a redirect varied such a field
 * unseen. The mutant takes a confirming `anti_abuse_parity` form login with wire parity, adds one hidden field to every
 * rendered login form and to every arm, and lets the guesses vary only that field beside the valid credential:
 *   - `in_form`: the input sits in the form;
 *   - `form_attribute`: it sits after the form and joins it by its `form` attribute;
 *   - `encoded_name`: its name is spelled with a character reference;
 *   - `unread_page`: as `in_form`, and no read of the login page was sealed (a redirect burst only).
 * Every mutant must reject: no guess reached the credential check.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'anti_abuse_parity', input }`, replayed by `evaluateAntiAbuseParity` in
 * `tests/fn6-k6-anti-abuse-parity-redirects.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BK_VARIANTS = {
  varyHiddenStageField: ['in_form', 'form_attribute', 'encoded_name', 'unread_page'],
} as const
export type R305BkMutatorName = keyof typeof R305_BK_VARIANTS
type V = (typeof R305_BK_VARIANTS)['varyHiddenStageField'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const FIELD = 'flow_state'
const inForm = (html: string): string =>
  html.replaceAll('</form>', `<input type="hidden" name="${FIELD}" value="open"></form>`)
const RENDER: { readonly [K in V]: (html: string) => string } = {
  in_form: inForm,
  form_attribute: html =>
    html
      .replaceAll('<form ', '<form id="signin" ')
      .replaceAll('</form>', `</form><input type="hidden" form="signin" name="${FIELD}">`),
  encoded_name: html =>
    html.replaceAll('</form>', '<input type="hidden" name="flow&#95;state" value="open"></form>'),
  unread_page: inForm,
}

const varyHiddenStageField =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'anti_abuse_parity' || !isRec(s.input))
      return skip('not an anti_abuse_parity oracle input')
    const { input } = s
    const burst = Array.isArray(input.invalidBurst) ? input.invalidBurst.filter(isRec) : []
    const valid = isRec(input.validControl) ? str(input.validControl.requestBody) : null
    const controls = [idOf(input.validControl), idOf(input.preControl)]
    if (valid === null || controls.includes(null) || !isRec(input.wireParity))
      return skip('the round carries no wire-proven form login')
    const guesses = burst.map(idOf)
    if (v === 'unread_page' && burst.some(g => str(g.responseBody) !== null))
      return skip('the burst answers render a page')
    const root = patchExchanges(input, ex => {
      const id = idOf(ex)
      const body = str(ex.responseBody)
      const next = body?.includes('</form>') ? { ...ex, responseBody: RENDER[v](body) } : ex
      const at = guesses.indexOf(id)
      if (at >= 0) return { ...next, requestBody: `${valid}&${FIELD}=stale-${at}` }
      return controls.includes(id) ? { ...next, requestBody: `${valid}&${FIELD}=open` } : next
    })
    if (v === 'unread_page' && isRec(root)) return done(s, { ...root, loginPageReads: [] })
    return done(s, root)
  }

/** Per-variant rewrite factories of Family BK. */
export const R305_BK_FACTORIES: { readonly [N in R305BkMutatorName]: (v: V) => Mutate } = {
  varyHiddenStageField,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BK_VARIANTS,
  factories: R305_BK_FACTORIES,
  families: { varyHiddenStageField: 'r305_bk_hidden_stage_field' },
} as const satisfies ParameterizedMutatorFamily<R305BkMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
