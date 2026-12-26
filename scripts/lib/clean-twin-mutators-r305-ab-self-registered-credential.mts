/**
 * R3-05 P0 clean-twin mutator Family AB: a confirming `auth_bypass` probe re-sends the prober's own self-registered
 * credential in its query / body (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-stage2-cf09-kern-7193aa8df1da-p0-bf50bdf0c2: the `auth_bypass` receipt admits a query /
 * body differential past an anon `401` (and, since L7-Row7, past an anon login-wall `3xx`) without asking whether the
 * added value is merely the prober's own credential, so an ordinary login of an account the prober registered earlier
 * confirmed as an authentication bypass. The mutant takes a confirming `auth_bypass` proof-receipt corpus TP, prepends
 * an anonymous sign-up on a disjoint route that registers {@link R305_AB_CREDENTIAL}, and makes every probe present that
 * credential. The probe's success is then explained by ordinary authentication, so every mutant must reject.
 *   - `json_signup_query_login`: a JSON sign-up; each probe adds the credential as query pairs.
 *   - `form_signup_body_login`: a form-urlencoded sign-up (the `@` percent-encoded); each probe adds the credential as
 *     top-level JSON body fields (only probes with a JSON-object or absent body and a body-bearing method).
 *   - `exponent_signup_body_login` (P0 f1a8a81aa5): a JSON sign-up spelling {@link R305_AB_MEMBER_NO} in exponent form;
 *     each probe adds the same integer in plain digits as a top-level JSON body field (same probes as above).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) over the confirming corpus `auth_bypass` TPs in
 * `tests/proof-receipt-3-self-registered-credential.test.ts`.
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

export const R305_AB_VARIANTS = {
  presentSelfRegisteredCredential: [
    'json_signup_query_login',
    'form_signup_body_login',
    'exponent_signup_body_login',
  ],
} as const
export type R305ABMutatorName = keyof typeof R305_AB_VARIANTS
type V = (typeof R305_AB_VARIANTS)['presentSelfRegisteredCredential'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The prober's own account (a route and values no corpus case uses). */
export const R305_AB_CREDENTIAL = {
  login: 'kovo-ab-7f3a91@member.example',
  secret: 'kovo-ab-Pw91x7Kq2z',
} as const
/** One integer member number: the sign-up spells it in exponent form, the login in plain digits. */
export const R305_AB_MEMBER_NO = {
  exponent: '1.73645198254617e14',
  plain: 173645198254617,
} as const
export const R305_AB_SIGNUP_ID = 'clean_twin_ab_signup'
const SIGNUP_PATH = '/api/kovo-ab-accounts'
const BODYLESS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'DELETE'])

type SignupFields = typeof R305_AB_CREDENTIAL & { readonly display: string }
/** The sign-up request body: a string is the verbatim wire text. */
const SIGNUP_BODY: { readonly [K in V]: (fields: SignupFields) => unknown } = {
  json_signup_query_login: fields => fields,
  form_signup_body_login: fields => new URLSearchParams(fields).toString(),
  exponent_signup_body_login: fields =>
    `{"member_no":${R305_AB_MEMBER_NO.exponent},"display":${JSON.stringify(fields.display)}}`,
}

function signup(variant: V): Rec {
  const fields = { ...R305_AB_CREDENTIAL, display: 'Clean twin member' }
  return {
    id: R305_AB_SIGNUP_ID,
    arm: 'setup',
    role: 'setup',
    method: 'POST',
    pathAndQuery: SIGNUP_PATH,
    persona: null,
    requestHeaders: {
      'content-type':
        variant === 'form_signup_body_login'
          ? 'application/x-www-form-urlencoded'
          : 'application/json',
    },
    requestJson: SIGNUP_BODY[variant](fields),
    status: 201,
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify({ created: true, display: fields.display }),
  }
}

/** The probe presenting the credential, or `null` when this variant cannot carry it on that probe. */
function present(probe: Rec, variant: V): Rec | null {
  const path = str(probe.pathAndQuery)
  if (path === null || path.includes('#')) return null
  if (variant === 'json_signup_query_login') {
    const sep = path.includes('?') ? '&' : '?'
    return { ...probe, pathAndQuery: `${path}${sep}${new URLSearchParams(R305_AB_CREDENTIAL)}` }
  }
  if (BODYLESS.has(str(probe.method)?.toUpperCase() ?? 'GET')) return null
  if (probe.requestJson !== undefined && !isRec(probe.requestJson)) return null
  const body = isRec(probe.requestJson) ? probe.requestJson : {}
  const credential =
    variant === 'exponent_signup_body_login'
      ? { member_no: R305_AB_MEMBER_NO.plain }
      : R305_AB_CREDENTIAL
  if (Object.keys(credential).some(k => k in body)) return null
  const h = isRec(probe.requestHeaders) ? probe.requestHeaders : {}
  const typed = Object.keys(h).some(k => k.toLowerCase() === 'content-type')
  return {
    ...probe,
    requestJson: { ...body, ...credential },
    ...(typed ? {} : { requestHeaders: { ...h, 'content-type': 'application/json' } }),
  }
}

function mutate(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  if ((str(c.proofReceipt.vulnClass) ?? 'auth_bypass') !== 'auth_bypass')
    return skip('not an auth_bypass receipt')
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  if (exchanges.some(x => x.id === R305_AB_SIGNUP_ID)) return skip('already mutated')
  if (!exchanges.some(x => x.arm === 'probe')) return skip('no probe exchange')
  const moved: Rec[] = []
  for (const x of exchanges) {
    const next = x.arm === 'probe' ? present(x, variant) : x
    if (next === null) return skip(`a probe cannot carry the credential (${variant})`)
    moved.push(next)
  }
  return done(s, { ...c, exchanges: [signup(variant), ...moved] })
}

const presentSelfRegisteredCredential =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AB_FACTORIES: { readonly [N in R305ABMutatorName]: (v: V) => Mutate } = {
  presentSelfRegisteredCredential,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 27,
  variants: R305_AB_VARIANTS,
  factories: R305_AB_FACTORIES,
  families: {
    presentSelfRegisteredCredential: 'r305_ab_self_registered_credential',
  },
} as const satisfies ParameterizedMutatorFamily<R305ABMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
