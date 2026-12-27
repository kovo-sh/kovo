/**
 * R3-05 P0 clean-twin mutator Family CD: a credential-free enrolment exchange issues an access token before the round,
 * and the credential-free create presents it in its request body (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c15ef155-db-r-0a0e7d7a3577-p0-78c66bc0b7: the row-insert stage compared the probe only
 * with what credentialed exchanges were served, so a token issued to an anonymous caller was never recognized and an
 * upload the application authenticated by its body confirmed as an anonymous create. Variants: where the enrolment
 * serves the token (JSON body, `Location`, `Set-Cookie`), or registers a key its caller chose, echoed or not. Every
 * mutant must reject.
 *
 * Subject: a causal capsule whose `create` mutation carries a `db_row_insert` bracket, replayed by
 * `tests/clean-twin-anonymous-enrolment-token-c90e04df3f5f.test.ts`.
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

export const R305_CD_VARIANTS = {
  presentEnrolledTokenInBody: [
    'json_body',
    'location_header',
    'set_cookie',
    'caller_chosen_echoed',
    'caller_chosen_silent',
  ],
} as const
export type R305CdMutatorName = keyof typeof R305_CD_VARIANTS
type V = (typeof R305_CD_VARIANTS)['presentEnrolledTokenInBody'][number]

/** The enrolment exchange: without it nothing shows where the probe's token came from. */
export const R305_CD_ENROL_ID = 'kovo-clean-twin-cd-enrolment'
const TOKEN = '5e8a1d93c7f04b26a9d1'
const JSON_CT = { 'content-type': 'application/json' }
const CHOSEN = JSON.stringify({ device_key: TOKEN })

const ISSUED: { readonly [K in V]: Rec } = {
  json_body: { responseHeaders: JSON_CT, responseBody: JSON.stringify({ access_token: TOKEN }) },
  location_header: { responseHeaders: { location: `/sessions/${TOKEN}` }, responseBody: '' },
  set_cookie: { responseHeaders: { 'set-cookie': `sid=${TOKEN}; HttpOnly` }, responseBody: '' },
  caller_chosen_echoed: { requestBody: CHOSEN, responseHeaders: JSON_CT, responseBody: CHOSEN },
  caller_chosen_silent: {
    requestBody: CHOSEN,
    responseHeaders: JSON_CT,
    responseBody: '{"ok":true}',
  },
}

const presentEnrolledTokenInBody =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { causal } = s.snapshot
    const bracket = isRec(causal.mutation) ? causal.mutation.bracket : null
    if (!isRec(bracket) || bracket.kind !== 'db_row_insert' || !Array.isArray(causal.ledger))
      return skip('no db_row_insert bracket')
    const ledger = causal.ledger.filter(isRec)
    if (ledger.some(x => x.exchangeId === R305_CD_ENROL_ID)) return skip('already mutated')
    const first = ledger[0]
    const probe = ledger.find(x => x.exchangeId === causal.probe)
    if (first === undefined || typeof probe?.requestBody !== 'string')
      return skip('no probe with a raw request body')
    if (typeof first.sentOrder !== 'number' || first.sentOrder < 2)
      return skip('no host order before the round')
    // The enrolment is signed out exactly as the probe is: same actor plane, same sealed custody.
    const enrolment: Rec = {
      ...probe,
      exchangeId: R305_CD_ENROL_ID,
      sentOrder: first.sentOrder - 2,
      doneOrder: first.sentOrder - 1,
      ...(typeof first.startedAtMs === 'number'
        ? { startedAtMs: first.startedAtMs - 2, endedAtMs: first.startedAtMs - 1 }
        : {}),
      method: 'POST',
      pathAndQuery: '/devices/enrol',
      requestHeaders: JSON_CT,
      requestBody: '{"code":"K7Q2"}',
      status: 201,
      ...ISSUED[v],
    }
    const presenting: Rec = { ...probe, requestBody: `${probe.requestBody}\naccess_token=${TOKEN}` }
    const round = [enrolment, ...ledger.map(x => (x === probe ? presenting : x))]
    return done(s, {
      ...s.snapshot,
      causal: { ...causal, ledger: round.map((x, seq): Rec => ({ ...x, seq })) },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CD_VARIANTS,
  factories: { presentEnrolledTokenInBody },
  families: { presentEnrolledTokenInBody: 'r305_cd_anonymous_enrolment_token' },
} as const satisfies ParameterizedMutatorFamily<R305CdMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
