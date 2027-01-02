// @kernel
/**
 * Every `probe_not_anonymous` refusal of the anonymous-create differential names what it found: the carrier of a probe
 * that is not credential-free, or the rule 8 condition its cookie session failed. It never repeats a value. Each case
 * edits one fact of a round that confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { MISSING_AUTHENTICATION_REJECT_CODES } from '../src/server/verify/leads/reject-codes/missing-authentication.ts'
import { anonymousCreateVerdict } from './helpers/anonymous-create-verdict.ts'

type Ex = ScriptProofExchange
const ORIGIN = 'https://app-a.example.invalid'
const CREATE = '/app/notes/new'
const SIBLING = '/app/notes/import'
const LIST = '/app/notes/'
const CANARY = 'kovo_tc_8d1f4a7c2e9b40d6a3c5e7f1b9d2a4c6'
const FORM = 'application/x-www-form-urlencoded'
const ANON_VALUE = 'anon-sess-2c9e5a1f7b3d6e80'
const MINTED_VALUE = 'minted-sess-7c1e4a9b2d6f0e3a'
const OWNER_VALUE = 'sess-alice-0123456789abcdef'
const HEADER_VALUE = 'header-value-5d2e8c1b9a7f4036'
const ANON = `app_session=${ANON_VALUE}`
const OWNER = `app_session=${OWNER_VALUE}`
/** Nothing a refusal may repeat. */
const SECRETS = [ANON_VALUE, MINTED_VALUE, OWNER_VALUE, HEADER_VALUE, CANARY]

const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: [],
  cookieNames: ['app_session'],
  vaultCookieNames: ['app_session'],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}
const anon = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: CREATE,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: 0,
  requestHeaders: { 'content-type': FORM },
  ...o,
})
const owner = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex =>
  anon({
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'cookie',
    requestHeaders: { 'content-type': FORM, cookie: OWNER },
    wireCredentialProvenance: WIRE,
    ...o,
  })
const ownerRead = (exchangeId: string, body: string): Ex =>
  owner({
    exchangeId,
    status: 200,
    method: 'GET',
    pathAndQuery: LIST,
    requestHeaders: { cookie: OWNER },
    body,
    responseHeaders: { 'content-type': 'text/html' },
  })
const ROUND: readonly Ex[] = [
  anon({ exchangeId: 'ex-guard', status: 401, pathAndQuery: SIBLING, body: 'Unauthorized' }),
  owner({
    exchangeId: 'ex-guard-authed',
    status: 200,
    pathAndQuery: SIBLING,
    body: '<p>import ready</p>',
  }),
  ownerRead('ex-before', '<ul><li>Grace owner-note</li></ul>'),
  anon({
    exchangeId: 'ex-form',
    status: 200,
    method: 'GET',
    requestHeaders: {},
    body: '<form method="post"><input name="title"></form>',
    responseHeaders: { 'content-type': 'text/html', 'set-cookie': `${ANON}; path=/` },
  }),
  owner({
    exchangeId: 'ex-ctl',
    status: 302,
    requestBody: 'title=Grace&note=owner-note',
    responseHeaders: { location: LIST, 'content-type': 'text/html' },
  }),
  anon({
    exchangeId: 'ex-prb',
    status: 302,
    requestBody: `title=Ada&note=${CANARY}`,
    requestHeaders: { 'content-type': FORM, cookie: ANON },
    responseHeaders: { location: LIST, 'content-type': 'text/html' },
  }),
  ownerRead('ex-after', `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`),
  anon({
    exchangeId: 'ex-witness',
    status: 401,
    pathAndQuery: SIBLING,
    body: 'Unauthorized',
    requestHeaders: { 'content-type': FORM, cookie: ANON },
  }),
]
type Edit = (round: readonly Ex[]) => readonly Ex[]
const change =
  (id: string, by: Partial<Ex>): Edit =>
  round => {
    assert.ok(round.some(e => e.exchangeId === id))
    return round.map(e => (e.exchangeId === id ? { ...e, ...by } : e))
  }
const drop =
  (id: string): Edit =>
  round =>
    round.filter(e => e.exchangeId !== id)
const insertBefore =
  (id: string, added: Ex): Edit =>
  round =>
    round.flatMap(e => (e.exchangeId === id ? [added, e] : [e]))
const judge = (...edits: readonly Edit[]) =>
  anonymousCreateVerdict(
    edits.reduce<readonly Ex[]>((r, edit) => edit(r), ROUND).map((e, i) => ({ ...e, seq: i + 1 })),
  )
/** The refusal's reason, checked to be this code and to repeat no value. */
const refusal = (...edits: readonly Edit[]): string => {
  const v = judge(...edits)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'probe_not_anonymous', v.reason)
  const shown = JSON.stringify([v.reason, v.evidence])
  for (const secret of SECRETS) assert.ok(!shown.includes(secret), `the refusal repeats ${secret}`)
  return v.reason
}
const probeHeaders = (headers: Record<string, string>): Edit =>
  change('ex-prb', { requestHeaders: { 'content-type': FORM, ...headers } })
const probeSets = (cookie: string): Edit =>
  change('ex-prb', {
    responseHeaders: { location: LIST, 'content-type': 'text/html', 'set-cookie': cookie },
  })

test('the round every case below edits confirms, with and without the cookie session', () => {
  const session = judge()
  assert.equal(session.confirmed, true, session.reason)
  const bare = judge(probeHeaders({}), drop('ex-witness'))
  assert.equal(bare.confirmed, true, bare.reason)
})

describe('a probe that is not credential-free names its carrier', () => {
  test('a non-transport header, by lowercased name', () => {
    const reason = refusal(
      probeHeaders({ cookie: ANON, 'X-Org-Key': HEADER_VALUE, 'X-App-Build': '12' }),
    )
    assert.match(reason, /header/)
    assert.match(reason, /x-app-build, .*x-org-key/)
    assert.match(
      refusal(probeHeaders({ 'X-Org-Key': HEADER_VALUE })),
      /a non-transport request header \(x-org-key\)/,
    )
  })

  test('a credential header', () => {
    const reason = refusal(probeHeaders({ Authorization: `Bearer ${HEADER_VALUE}` }))
    assert.match(reason, /credential header \(.*headers: authorization/)
  })

  test('a header name that is no RFC 9110 token is not repeated', () => {
    const reason = refusal(probeHeaders({ [`x ${HEADER_VALUE}`]: '1' }))
    assert.match(reason, /a header with an invalid name/)
  })

  test('a trace header whose value is no trace context', () => {
    const reason = refusal(probeHeaders({ traceparent: HEADER_VALUE }))
    assert.match(reason, /traceparent with a malformed value/)
  })

  test('a cookie no signed-out page set, also when its token stands where a name goes', () => {
    for (const cookie of [`app_session=${MINTED_VALUE}`, `${MINTED_VALUE}==`]) {
      const reason = refusal(probeHeaders({ cookie }))
      assert.match(reason, /headers: cookie; a cookie is anonymous only when an earlier signed-out/)
    }
  })

  test('a cookie a signed-out page set, which a request with another header sent too', () => {
    const reason = refusal(
      change('ex-witness', {
        requestHeaders: { 'content-type': FORM, cookie: ANON, 'x-app-build': '12' },
      }),
    )
    assert.match(reason, /headers: cookie; .*every request that sent it was signed out too/)
  })

  test('an actor and its persona', () => {
    const reason = refusal(
      change('ex-prb', { personaHandle: 'alice', wireCredentialProvenance: WIRE }),
    )
    assert.match(reason, /an actor handle; .*a persona; headers: cookie/)
  })

  test('a query string, URL userinfo, and a body the host could not read are told apart', () => {
    const bare = probeHeaders({})
    assert.match(
      refusal(bare, change('ex-prb', { pathAndQuery: `${CREATE}?tab=1` })),
      /carried a query string\./,
    )
    const json = { 'content-type': 'application/json' }
    const unread = change('ex-prb', {
      requestHeaders: json,
      requestBody: '{"note":"a","note":"b"}',
    })
    assert.match(refusal(unread), /an unobservable request body/)
    const userinfo = change('ex-prb', { origin: 'https://u@app-a.example.invalid' })
    assert.match(refusal(bare, userinfo), /URL userinfo/)
  })
})

describe('a cookie session not proven to stay anonymous names the condition it failed', () => {
  const write = (exchangeId: string): Ex =>
    anon({ exchangeId, status: 200, pathAndQuery: '/app/pair', body: '<p>paired</p>' })
  const cases: ReadonlyArray<readonly [string, string, readonly Edit[]]> = [
    [
      'the probe response deletes the cookie',
      'probe_set_cookie_unreadable',
      [probeSets('app_session=; path=/')],
    ],
    [
      'the probe starts its own session',
      'no_prior_issuer',
      [drop('ex-form'), probeHeaders({}), probeSets(`${ANON}; path=/`)],
    ],
    [
      'a write between the form page and the probe',
      'issuer_window_not_quiet',
      [insertBefore('ex-prb', write('ex-w'))],
    ],
    ['no replay', 'no_post_probe_replay', [drop('ex-witness')]],
    [
      'a write before the replay',
      'post_probe_window_not_quiet',
      [insertBefore('ex-witness', write('ex-w'))],
    ],
    [
      'a replay of another request',
      'replay_request_mismatch',
      [change('ex-witness', { pathAndQuery: '/app/other' })],
    ],
    [
      'a replay without the cookie the probe was given',
      'cookie_set_mismatch',
      [probeSets(`extra=${MINTED_VALUE}; path=/`)],
    ],
    [
      'a replay with another header',
      'replay_not_bare',
      [
        probeHeaders({}),
        probeSets(`app_session=${MINTED_VALUE}; path=/`),
        change('ex-witness', {
          requestHeaders: {
            'content-type': FORM,
            cookie: `app_session=${MINTED_VALUE}`,
            'x-app-build': '12',
          },
        }),
      ],
    ],
    [
      'clean twin: the create signed the session in, so the guard serves it',
      'replay_not_denied',
      [change('ex-witness', { status: 200, body: '<p>import ready</p>' })],
    ],
    [
      'the signed-in replay also sends a bearer token',
      'authed_twin_missing',
      [
        change('ex-guard-authed', {
          requestHeaders: {
            'content-type': FORM,
            cookie: OWNER,
            authorization: `Bearer ${HEADER_VALUE}`,
          },
          wireCredentialProvenance: { ...WIRE, headerNames: ['authorization'] },
        }),
      ],
    ],
  ]
  for (const [name, miss, edits] of cases)
    test(`${name} -> ${miss}`, () => {
      const reason = refusal(...edits)
      assert.deepEqual(reason.match(/\b[a-z]+(?:_[a-z]+)+(?= \()/g), [miss], reason)
    })

  test('a miss on each side of the probe: both are named, so one retry can repair both', () => {
    const reason = refusal(insertBefore('ex-prb', write('ex-w')), drop('ex-witness'))
    assert.match(reason, /issuer_window_not_quiet .*; no_post_probe_replay /)
  })
})

test('the code stays a script defect: it is retried, and never refutes the lead', () => {
  assert.equal(MISSING_AUTHENTICATION_REJECT_CODES.kernel.probe_not_anonymous, 'script_defect')
  assert.deepEqual(MISSING_AUTHENTICATION_REJECT_CODES.refuted, {})
})
