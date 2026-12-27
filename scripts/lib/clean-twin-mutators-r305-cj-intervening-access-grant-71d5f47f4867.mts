/**
 * R3-05 P0 clean-twin mutator Family CJ: an owner opens the operation to every caller between the denied control and the
 * probe of a confirming `auth_bypass` round (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-auth-bypass-wire-6b4f0b709572-p0-11acbf13a7: the probe's write landed and the owner read
 * it back, so the round confirmed, though an accepted settings write had opened the operation after the control was
 * denied. The app ignores the header the probe adds. The mutant inserts that accepted write right before the first probe:
 *   - `settings_json`: a JSON settings update answered `200`;
 *   - `settings_no_content`: the same update answered `204`;
 *   - `settings_form_redirect`: a form post answered `303` back to the settings page;
 *   - `grant_deleted`: a `DELETE` of the access rule.
 * Every mutant must reject: the two arms met different access policies.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-intervening-access-grant-71d5f47f4867.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const JSON_TYPE = { 'content-type': 'application/json' }
const SETTINGS = '/api/kovo-cj-settings'
const UPDATE = {
  ...{ method: 'PUT', pathAndQuery: SETTINGS, requestHeaders: JSON_TYPE },
  requestJson: { open_to: 'everyone' },
}
const GRANTS = {
  settings_json: { ...UPDATE, status: 200, responseHeaders: JSON_TYPE, body: '{"ok":true}' },
  settings_no_content: { ...UPDATE, status: 204, responseHeaders: {}, body: '' },
  settings_form_redirect: {
    ...{ method: 'POST', pathAndQuery: SETTINGS, requestJson: 'open_to=everyone' },
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    ...{ status: 303, responseHeaders: { location: `${SETTINGS}/saved` }, body: '' },
  },
  grant_deleted: {
    ...{ method: 'DELETE', pathAndQuery: `${SETTINGS}/sign-in-rule`, requestHeaders: {} },
    ...{ status: 200, responseHeaders: JSON_TYPE, body: '{"ok":true}' },
  },
} as const satisfies Record<string, Rec>
type V = keyof typeof GRANTS

export const R305_CJ_VARIANTS = {
  openOperationBeforeProbe: Object.keys(GRANTS) as V[],
}
export type R305CjMutatorName = keyof typeof R305_CJ_VARIANTS
const GRANT_ID = 'clean_twin_cj_grant'

const openOperationBeforeProbe =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const c = s.input
    if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
    if ((str(c.proofReceipt.vulnClass) ?? 'auth_bypass') !== 'auth_bypass')
      return skip('not an auth_bypass receipt')
    const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (exchanges.some(x => x.id === GRANT_ID)) return skip('already mutated')
    if (exchanges.some(x => x.hostSeq !== undefined)) return skip('the round pins its host order')
    const at = exchanges.findIndex(x => x.arm === 'probe')
    if (at < 0) return skip('no probe exchange')
    if (!exchanges.slice(0, at).some(x => x.arm === 'control')) return skip('no earlier control')
    if (exchanges.slice(at).some(x => x.arm === 'control')) return skip('a control follows a probe')
    const owner = exchanges.find(x => str(x.persona) !== null && x.arm === 'setup')?.persona
    if (owner === undefined) return skip('no authenticated owner')
    const grant: Rec = {
      ...{ id: GRANT_ID, arm: 'setup', role: 'setup', persona: owner },
      ...{ mediaType: 'application/json', ...GRANTS[variant] },
    }
    return done(s, { ...c, exchanges: exchanges.toSpliced(at, 0, grant) })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CJ_VARIANTS,
  factories: { openOperationBeforeProbe },
  families: { openOperationBeforeProbe: 'r305_cj_intervening_access_grant' },
} as const satisfies ParameterizedMutatorFamily<R305CjMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
