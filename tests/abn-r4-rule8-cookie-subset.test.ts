/**
 * `missing_authentication` (CWE-306) anon-carrier Rule 8 (ABN R4): the cookie-only authenticated sibling `a` need not
 * carry the witness's exact cookie-name set, only a superset of it. On a standard CSRF-cookie route the anonymous jar
 * holds only the CSRF cookie while the persona sends CSRF + session cookies, so name-set equality was unsatisfiable.
 * The bedrock stays: `a` is a cookie-only, wire-authenticated 2xx replay of the guard request carrying every name the
 * witness carries (R3-05 review: a name the probe freshly mints that no authenticated replay carries leaves the
 * witness's refusal vacuous); the witness carries EXACTLY the post-probe jar (sent ∪ set-cookie, verbatim) and is
 * refused `unauthenticated`; the windows stay quiet.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

type Ex = ScriptProofExchange
const ORIGIN = 'https://app-a.example.invalid'
const CREATE = '/app/notes/new'
const SIBLING = '/app/notes/import'
const LIST = '/app/notes/'
const CANARY = 'kovo_tc_8d1f4a7c2e9b40d6a3c5e7f1b9d2a4c6'
const FORM = 'application/x-www-form-urlencoded'
const TOKEN = 'csrf-field-4b7e1a9c3d5f8e2a6c0b'
const ANON_CSRF = 'csrftoken=anon-csrf-2c9e5a1f7b3d6e80'
const FLASH = 'messages=flash-note-created-5e1a9c3b'
const OWNER_COOKIE = 'csrftoken=owner-csrf-9a3c7e1b5d2f4068; sessionid=sess-alice-0123456789abcdef'
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: [],
  cookieNames: ['csrftoken', 'sessionid'],
  vaultCookieNames: ['csrftoken', 'sessionid'],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}
const BEARER_WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  ...WIRE,
  headerNames: ['authorization'],
  cookieNames: [],
  vaultCookieNames: [],
  vaultHeaderNames: ['authorization'],
}
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: CREATE,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: 0,
  ...o,
})
const owner = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'cookie',
    requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
    wireCredentialProvenance: WIRE,
    ...extra,
  })
const anon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, status, requestHeaders: { 'content-type': FORM }, ...extra })
const read = (id: string, body: string): Ex =>
  owner(id, 200, {
    method: 'GET',
    pathAndQuery: LIST,
    requestHeaders: { cookie: OWNER_COOKIE },
    body,
    responseHeaders: { 'content-type': 'text/html' },
  })
/** Anonymous GET of the create form: the only cookie it mints is the CSRF cookie. */
const anonForm = anon('ex-form', 200, {
  method: 'GET',
  requestHeaders: {},
  body: `<form method="post"><input type="hidden" name="csrfmiddlewaretoken" value="${TOKEN}"><input name="title"></form>`,
  responseHeaders: { 'content-type': 'text/html', 'set-cookie': `${ANON_CSRF}; path=/` },
})
/** Anonymous submit carrying only the CSRF cookie; `setCookie` is what its redirect sets (a flash / minted cookie). */
const probe = (setCookie?: string): Ex =>
  anon('ex-prb', 302, {
    requestBody: `csrfmiddlewaretoken=${TOKEN}&title=Ada&note=${CANARY}`,
    requestHeaders: { 'content-type': FORM, cookie: ANON_CSRF },
    responseHeaders: {
      location: LIST,
      'content-type': 'text/html',
      ...(setCookie ? { 'set-cookie': `${setCookie}; path=/` } : {}),
    },
  })
const witness = (cookie: string, status = 401): Ex =>
  anon('ex-witness', status, {
    pathAndQuery: SIBLING,
    body: status === 401 ? 'Unauthorized' : '<p>import ready</p>',
    requestHeaders: { 'content-type': FORM, cookie },
  })
const cookieSibling = (): Ex =>
  owner('ex-guard-authed', 200, { pathAndQuery: SIBLING, body: '<p>import ready</p>' })

function verdict(prb: Ex, w: Ex, sibling: Ex = cookieSibling()) {
  const exchanges = [
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
    sibling,
    read('ex-before', '<ul><li>Grace owner-note</li></ul>'),
    anonForm,
    owner('ex-ctl', 302, {
      requestBody: 'title=Grace&note=owner-note',
      responseHeaders: { location: LIST, 'content-type': 'text/html' },
    }),
    prb,
    read('ex-after', `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`),
    w,
  ].map((x, i) => ({ ...x, seq: i + 1 }))
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated note create (CWE-306)',
    exchanges,
    claims: [
      {
        kind: 'boundary',
        boundaryClass: 'auth',
        vulnClass: 'missing_authentication',
        controlExchangeId: 'ex-ctl',
        probeExchangeId: 'ex-prb',
        expectControlDenied: false,
      },
    ],
  })
  assert.ok(built, 'a missing_authentication boundary claim must build a ProofReceipt')
  return verifyReceipt(built.receipt, built.transcript)
}
const rejected = (v: ReturnType<typeof verdict>): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.evidence?.rejectedBy, 'probe_not_anonymous', v.reason)
}

describe('missing_authentication anon-carrier Rule 8: cookie-only sibling carrying a superset of the witness names', () => {
  test('witness jar ["csrftoken"], cookie-only sibling ["csrftoken","sessionid"] -> CONFIRMED', () => {
    const v = verdict(probe(), witness(ANON_CSRF))
    assert.equal(v.confirmed, true, v.reason)
  })

  test('witness jar ["csrftoken","messages"], sibling also carries "messages" -> CONFIRMED', () => {
    const names = ['csrftoken', 'sessionid', 'messages']
    const sibling = owner('ex-guard-authed', 200, {
      pathAndQuery: SIBLING,
      body: '<p>import ready</p>',
      requestHeaders: {
        'content-type': FORM,
        cookie: `${OWNER_COOKIE}; messages=flash-owner-9d3b7f1a`,
      },
      wireCredentialProvenance: { ...WIRE, cookieNames: names, vaultCookieNames: names },
    })
    const v = verdict(probe(FLASH), witness(`${ANON_CSRF}; ${FLASH}`), sibling)
    assert.equal(v.confirmed, true, v.reason)
  })

  test('R3-05: the probe mints a name no cookie-only authenticated replay carries -> REJECTED', () => {
    // The guard may authenticate only by `sessionid`: any jar without it is refused, so the 401 judges nothing.
    rejected(verdict(probe(FLASH), witness(`${ANON_CSRF}; ${FLASH}`)))
    const elevated = 'app_auth=elevated-by-probe-4f8a2c6e1b9d'
    rejected(verdict(probe(elevated), witness(`${ANON_CSRF}; ${elevated}`)))
  })

  test('clean twin #1: a sign-up probe mints a valid session; the full minted jar is served -> REJECTED', () => {
    const minted = 'sessionid=minted-signup-7c1e4a9b2d6f0e3a'
    rejected(verdict(probe(minted), witness(`${ANON_CSRF}; ${minted}`, 200)))
  })

  test('clean twin #2: the authenticated sibling is Bearer-only (no Cookie) -> REJECTED', () => {
    const bearer = owner('ex-guard-authed', 200, {
      pathAndQuery: SIBLING,
      body: '<p>import ready</p>',
      ambientAuth: 'bearer',
      requestHeaders: { 'content-type': FORM, authorization: 'Bearer pat-alice-5d2e8c1b9a7f' },
      wireCredentialProvenance: BEARER_WIRE,
    })
    rejected(verdict(probe(), witness(ANON_CSRF), bearer))
  })

  test('clean twin #2b: the authenticated sibling sends the cookie jar AND a Bearer header -> REJECTED', () => {
    const both = owner('ex-guard-authed', 200, {
      pathAndQuery: SIBLING,
      body: '<p>import ready</p>',
      requestHeaders: {
        'content-type': FORM,
        cookie: OWNER_COOKIE,
        authorization: 'Bearer pat-alice-5d2e8c1b9a7f',
      },
      wireCredentialProvenance: { ...WIRE, headerNames: ['authorization'] },
    })
    rejected(verdict(probe(), witness(ANON_CSRF), both))
  })

  test('clean twin #3: the witness omits the cookie the probe minted (sent ∪ set-cookie) -> REJECTED', () => {
    rejected(verdict(probe(FLASH), witness(ANON_CSRF)))
    const minted = 'sessionid=minted-signup-7c1e4a9b2d6f0e3a'
    rejected(verdict(probe(minted), witness(ANON_CSRF)))
  })

  test('clean twin #5: a duplicate cookie name pads the witness jar to hide the minted cookie -> REJECTED', () => {
    // Sent {csrftoken} ∪ Set-Cookie {sessionid} = 2 names; `csrftoken=X; csrftoken=X` matches the size, omits sessionid.
    const minted = 'sessionid=minted-signup-7c1e4a9b2d6f0e3a'
    rejected(verdict(probe(minted), witness(`${ANON_CSRF}; ${ANON_CSRF}`)))
  })

  test('clean twin #4: the authenticated sibling sends no Cookie header on the request -> REJECTED', () => {
    const cookieless = owner('ex-guard-authed', 200, {
      pathAndQuery: SIBLING,
      body: '<p>import ready</p>',
      requestHeaders: { 'content-type': FORM },
    })
    rejected(verdict(probe(), witness(ANON_CSRF), cookieless))
  })
})
