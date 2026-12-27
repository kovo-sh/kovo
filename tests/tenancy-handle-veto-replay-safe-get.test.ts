/**
 * FIX-C10V15-P0-2B-HANDLE-VETO-REPLAY-SAFE-GET (R3-05): `victimIssuedHandle` no longer reads a credential-less refused
 * exploratory GET (anonymous, no credential plane, GET / HEAD Operation-IR read with an empty body and a query term, integer
 * 4xx, no Set-Cookie / Location, readable body that hands no fresh token on) as the redemption of a token a principal_b
 * replay-safe GET only listed. Every other shape fails closed and still vetoes `intervening_share_or_grant`: a fulfilled
 * (2xx) or redirecting carrier, a cookie, any credential plane (header, fingerprint, a persona credential value in the
 * query), a write or verb-overridden carrier, a blind body, a fresh handle relayed onward, a write-issued token, an issuer
 * that set a cookie or redirected, and the probe presenting the listed token itself. Rung-1 (<5s, zero LLM) through the
 * real `evaluateTenancyCanary` (principal_b = `owner_b`, principal_a = `member_a`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const CANARY = 'kovo_tc_3e8a1c7b5d9f2a4e6c0b8d1f3a5e7c92'
const DOC_ID = 'doc_8Hn3vR6t'
const ACCT = '000000417'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer replay-safe-get-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer replay-safe-get-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>

function ex(
  id: string,
  seq: number,
  persona: keyof typeof PERSONAS | null,
  o: Over,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: p.auth } : {}), ...o.requestHeaders },
  }
}
/** principal_b lists its accounts with a replay-safe GET: the body names the sequential account number. */
const listing = (o: Over = {}): TenancyCanaryExchange => {
  const json = { accounts: [{ accountNo: ACCT, doc: DOC_ID }] }
  return ex('owner_list', 2, 'owner_b', {
    path: '/api/accounts',
    responseJson: json,
    responseBody: JSON.stringify(json),
    ...o,
    responseHeaders: { ...JSON_HDR, ...o.responseHeaders },
  })
}
/** An anonymous exploratory search for that number, refused with 400 (the error body names the victim document). */
const search = (
  o: Over = {},
  persona: keyof typeof PERSONAS | null = null,
): TenancyCanaryExchange => {
  const json = 'responseJson' in o ? o.responseJson : { errors: [{ field: 'query', doc: DOC_ID }] }
  return ex('anon_search', 3, persona, {
    path: `/api/search?query=${ACCT}&resource=accounts`,
    status: 400,
    responseJson: json,
    responseBody: JSON.stringify(json),
    ...o,
    responseHeaders: { ...JSON_HDR, ...o.responseHeaders },
  })
}

function verdict(
  transcript: readonly TenancyCanaryExchange[],
  probe: Over = {},
  priorRunGrants: readonly TenancyCanaryExchange[] = [],
) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 4 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: `/api/docs/${DOC_ID}`,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: `/api/docs/${DOC_ID}`,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants,
  })
}
const confirms = (label: string, ...args: Parameters<typeof verdict>) => {
  const v = verdict(...args)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, ...args: Parameters<typeof verdict>) => {
  const v = verdict(...args)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('handle veto: credential-less refused exploratory GET', () => {
  it('a refused anonymous search for a GET-listed number redeems nothing', () => {
    confirms('400 query search', [listing(), search()])
    confirms('422 query search', [listing(), search({ status: 422 })])
    // RFC 9110 9.3.2: the refused `HEAD` carries no content on the wire.
    const head = { method: 'HEAD', responseJson: undefined, responseBody: '' }
    confirms('HEAD search', [listing(), search(head)])
    // The issuer's own query (a paged listing) does not matter: the carrier fulfilled nothing.
    confirms('queried listing', [listing({ path: '/api/accounts?limit=50' }), search()])
  })

  it('a run-wide exploratory pair does not veto a later unrelated proof', () => {
    confirms('run-wide listing + search', [], {}, [listing(), search()])
    confirms('run-wide listing, round search', [search()], {}, [listing()])
  })

  it('the base twin: the same search fulfilled, redirected or carrying a cookie still vetoes', () => {
    vetoes('200 magic link', [listing(), search({ status: 200 })])
    vetoes('302 location', [
      listing(),
      search({ status: 302, responseHeaders: { location: '/a' } }),
    ])
    vetoes('set-cookie', [
      listing(),
      search({ responseHeaders: { 'set-cookie': 'sid=q7Wm2xK9; Path=/' } }),
    ])
    vetoes('5xx', [listing(), search({ status: 500 })])
    vetoes('run-wide 200', [], {}, [listing(), search({ status: 200 })])
  })

  it('any credential plane on the carrier fails closed', () => {
    vetoes('prober persona', [listing(), search({}, 'member_a')])
    vetoes('authorization header', [
      listing(),
      search({ requestHeaders: { authorization: PERSONAS.member_a.auth } }),
    ])
    vetoes('cookie header', [listing(), search({ requestHeaders: { cookie: 'sid=m4Rt8Qw2' } })])
    vetoes('credential fingerprint', [listing(), search({ credentialFingerprint: 'fp-member-a' })])
    vetoes('prober credential in the query', [
      listing(),
      search({ path: `/api/search?query=${ACCT}&t=replay-safe-get-member-a` }),
    ])
  })

  it('a non-safe or blind carrier, or a relayed fresh handle, fails closed', () => {
    vetoes('POST carrier', [
      listing(),
      search({ method: 'POST', requestHeaders: JSON_HDR, requestBody: { q: ACCT } }),
    ])
    vetoes('method override', [
      listing(),
      search({ requestHeaders: { 'x-http-method-override': 'PUT' } }),
    ])
    vetoes('pre-parsed only body', [listing(), search({ responseBody: undefined })])
    const relay = { errors: [{ doc: DOC_ID, retry: 'rt_9Kx2Qm7p' }] }
    vetoes('fresh handle relayed to the probe', [listing(), search({ responseJson: relay })], {
      requestHeaders: { 'x-retry': 'rt_9Kx2Qm7p' },
    })
  })

  it('a write-issued, header-issued or probe-presented token still vetoes', () => {
    const write = ex('owner_list', 2, 'owner_b', {
      method: 'POST',
      path: '/api/accounts',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { kind: 'savings' },
      responseJson: { accountNo: ACCT, doc: DOC_ID },
    })
    vetoes('write issuer', [write, search()])
    vetoes('issuer set-cookie', [
      listing({ responseHeaders: { 'set-cookie': `grant=${ACCT}x; Path=/` } }),
      search(),
    ])
    vetoes('issuer location', [
      listing({ status: 302, responseHeaders: { location: `/api/accounts/${ACCT}` } }),
      search(),
    ])
    vetoes('probe presents the listed token', [listing(), search()], {
      path: `/api/docs/${DOC_ID}?acct=${ACCT}`,
    })
  })

  it('R3-05 review: 2-step non-cand0 relay, RPC 400 partial data, and credential-plane evasions fail closed', () => {
    const relay = { errors: [{ doc: DOC_ID, pending: 'pd_7Xq2Lm9w' }] }
    vetoes('2-step relay via 200 POST echoing victim-listed number', [
      listing(),
      search({ responseJson: relay }),
      ex('member_confirm', 4, 'member_a', {
        method: 'POST',
        path: '/api/confirm',
        status: 200,
        requestHeaders: JSON_HDR,
        requestBody: { code: 'pd_7Xq2Lm9w' },
        responseJson: { status: 'confirmed', accountNo: ACCT },
        responseBody: JSON.stringify({ status: 'confirmed', accountNo: ACCT }),
      }),
    ])
    vetoes('2-step relay via DELETE 204', [
      listing(),
      search({ responseJson: relay }),
      ex('member_del', 4, 'member_a', {
        method: 'DELETE',
        path: '/api/locks/pd_7Xq2Lm9w',
        status: 204,
        responseBody: '',
      }),
    ])
    vetoes(
      'fresh mailbox relayed to the probe',
      [
        listing(),
        search({ responseJson: { errors: [{ doc: DOC_ID, contact: 'invitee@tenant-b.test' }] } }),
      ],
      { requestHeaders: { 'x-contact': 'invitee@tenant-b.test' } },
    )
    vetoes('GraphQL GET 400 with partial data', [
      listing(),
      search({
        path: `/graphql?query=${encodeURIComponent(`query { lookup(code: "${ACCT}") { doc } }`)}`,
        responseJson: { data: { lookup: { doc: DOC_ID } }, errors: [{ message: 'partial_error' }] },
      }),
    ])
    vetoes('percent-encoded prober credential in URL path', [
      listing(),
      search({ path: `/api/search/replay%2Dsafe%2Dget%2Dmember%2Da?query=${ACCT}` }),
    ])
    vetoes('named persona with unresolved tenant', [
      listing(),
      search({
        actorPersona: 'member_a',
        actorTenant: null,
        actorRole: 'member',
        requestHeaders: {},
      }),
    ])
    vetoes('Set-Cookie credential from earlier response carried in query', [
      listing(),
      ex('member_login', 3, 'member_a', {
        method: 'POST',
        path: '/api/login',
        status: 200,
        requestHeaders: JSON_HDR,
        requestBody: { u: 'a' },
        responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid=sess_9Km4Pq7Wx2; Path=/; HttpOnly' },
        responseJson: { ok: true },
        responseBody: '{"ok":true}',
      }),
      search({ seq: 4, path: `/api/search?query=${ACCT}&sid=sess_9Km4Pq7Wx2` }),
    ])
    vetoes('Refresh redirect header on 400', [
      listing(),
      search({ responseHeaders: { refresh: `0; url=/api/docs/${DOC_ID}` } }),
    ])
  })

  it('R3-05 review2: lowercase Cookie/header relays, unauthenticated login Set-Cookie, attributed tenant/role, and share-flagged issuer fail closed', () => {
    vetoes(
      'fresh lowercase session token relayed via Cookie on probe',
      [
        listing(),
        search({ responseJson: { errors: [{ doc: DOC_ID, grant: 'alpha_grant_session' }] } }),
      ],
      { requestHeaders: { cookie: 'grant=alpha_grant_session' } },
    )
    vetoes(
      'fresh delimiter-bearing token relayed via Authorization on probe',
      [
        listing(),
        search({
          responseJson: { errors: [{ doc: DOC_ID, grant: 'alpha/grant/session==' }] },
        }),
      ],
      { requestHeaders: { authorization: 'Bearer alpha/grant/session==' } },
    )
    vetoes(
      'fresh lowercase credential relayed via X-Api-Key on probe',
      [
        listing(),
        search({ responseJson: { errors: [{ doc: DOC_ID, key: 'alpha_api_grant_key' }] } }),
      ],
      { requestHeaders: { 'x-api-key': 'alpha_api_grant_key' } },
    )
    vetoes('unauthenticated login Set-Cookie carried in anon query', [
      listing(),
      ex('anon_login', 3, null, {
        method: 'POST',
        path: '/api/login',
        status: 200,
        requestHeaders: JSON_HDR,
        requestBody: { u: 'member_a' },
        responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid=sess_8Kp3Rm6Wx4; Path=/; HttpOnly' },
        responseJson: { ok: true },
        responseBody: '{"ok":true}',
      }),
      search({ seq: 4, path: `/api/search?query=${ACCT}&sid=sess_8Kp3Rm6Wx4` }),
    ])
    vetoes('RFC 6265 quoted Set-Cookie credential carried unquoted in anon query', [
      listing(),
      ex('anon_login_quoted', 3, null, {
        method: 'POST',
        path: '/api/login',
        status: 200,
        requestHeaders: JSON_HDR,
        requestBody: { u: 'member_a' },
        responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid="sess_5Qm9Lk2Wx8"; Path=/' },
        responseJson: { ok: true },
        responseBody: '{"ok":true}',
      }),
      search({ seq: 4, path: `/api/search?query=${ACCT}&sid=sess_5Qm9Lk2Wx8` }),
    ])
    vetoes('double-percent-encoded prober credential in anon query', [
      listing(),
      search({ path: `/api/search?query=${ACCT}&t=replay%252Dsafe%252Dget%252Dmember%252Da` }),
    ])
    vetoes('null persona with named actorTenant', [
      listing(),
      search({
        actorPersona: null,
        actorTenant: 'tenant-a',
        actorRole: null,
        requestHeaders: {},
      }),
    ])
    vetoes('null persona with named actorRole', [
      listing(),
      search({
        actorPersona: null,
        actorTenant: null,
        actorRole: 'member',
        requestHeaders: {},
      }),
    ])
    vetoes('victim GET issuer explicitly marked isShareOrGrantMutation', [
      listing({ isShareOrGrantMutation: true }),
      search(),
    ])
    vetoes('victim GET issuer carrying Refresh header', [
      listing({ responseHeaders: { refresh: `0; url=/api/docs/${DOC_ID}` } }),
      search(),
    ])
  })
})
