/**
 * `missing_authentication` (CWE-306) anon-carrier Rule 8 (ABN R5): the cookie-only authenticated sibling `a` may carry
 * a double-submit CSRF synchronizer header the host bound itself (`csrf_bind`) without ceasing to be cookie-only.
 * Wordlist-free: the header is a synchronizer only when its value is the value of exactly one cookie `N` of `a`'s
 * distinct-name jar, `N` is a name the anonymous probe already sent (never one it was freshly served), `a` sends
 * another cookie beside `N`, the header is sent once, non-empty, is no RFC 9110 credentials field and no vault /
 * caller credential header on the wire. Every rejecting twin passes the sibling-guard premise (its header is
 * wire-attested) so it is refused by Rule 8 itself.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

type Ex = ScriptProofExchange
type Wire = NonNullable<Ex['wireCredentialProvenance']>
const ORIGIN = 'https://app-a.example.invalid'
const CREATE = '/app/notes/new'
const SIBLING = '/app/notes/import'
const LIST = '/app/notes/'
const CANARY = 'kovo_tc_5a2e8c1f7b3d40e9a6c4d2f8b1e7a3c5'
const FORM = 'application/x-www-form-urlencoded'
const TOKEN = 'csrf-field-7e1a4c9b3d5f8e2a6c0b'
const ANON_CSRF = 'csrftoken=anon-csrf-4e1b7a9c3d5f2e80'
const OWNER_CSRF_VALUE = 'owner-csrf-1c7e3a9b5d2f4068'
const OWNER_SESSION_VALUE = 'sess-alice-fedcba9876543210'
const OWNER_COOKIE = `csrftoken=${OWNER_CSRF_VALUE}; sessionid=${OWNER_SESSION_VALUE}`
const WIRE: Wire = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault', 'csrf_bind'],
  personaHandle: 'alice',
  session: null,
  headerNames: ['cookie', 'x-csrftoken'],
  cookieNames: ['csrftoken', 'sessionid'],
  vaultCookieNames: ['csrftoken', 'sessionid'],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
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
    wireCredentialProvenance: { ...WIRE, headerNames: [], sources: ['persona_vault'] },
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
/** Anonymous submit carrying only the CSRF cookie; `setCookie` is what its redirect sets. */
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
const witness = (cookie: string): Ex =>
  anon('ex-witness', 401, {
    pathAndQuery: SIBLING,
    body: 'Unauthorized',
    requestHeaders: { 'content-type': FORM, cookie },
  })
/** The authenticated sibling replay `a`: the owner jar plus `headers`, with wire provenance `wire`. */
const sibling = (
  headers: Record<string, string>,
  wire: Partial<Wire> = {},
  cookie = OWNER_COOKIE,
): Ex =>
  owner('ex-guard-authed', 200, {
    pathAndQuery: SIBLING,
    body: '<p>import ready</p>',
    requestHeaders: { 'content-type': FORM, cookie, ...headers },
    wireCredentialProvenance: { ...WIRE, ...wire },
  })
const csrfSibling = (): Ex => sibling({ 'x-csrftoken': OWNER_CSRF_VALUE })

function verdict(prb: Ex, w: Ex, a: Ex) {
  const exchanges = [
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
    a,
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
const confirmed = (v: ReturnType<typeof verdict>): void => assert.equal(v.confirmed, true, v.reason)
const rejected = (v: ReturnType<typeof verdict>, by = 'probe_not_anonymous'): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.evidence?.rejectedBy, by, v.reason)
}

describe('missing_authentication anon-carrier Rule 8: double-submit synchronizer header on the cookie-only sibling', () => {
  test('positive: csrftoken + sessionid jar, broker-bound X-CSRFToken mirroring csrftoken (∈ probe.sent) -> CONFIRMED', () => {
    confirmed(verdict(probe(), witness(ANON_CSRF), csrfSibling()))
  })

  test('positive: mixed-case header name and padded value still mirror csrftoken -> CONFIRMED', () => {
    confirmed(
      verdict(probe(), witness(ANON_CSRF), sibling({ 'X-CSRFToken': ` ${OWNER_CSRF_VALUE} ` })),
    )
  })

  test('a caller-copied synchronizer the wire never names is no host binding -> REJECTED', () => {
    const a = sibling(
      { 'x-csrftoken': OWNER_CSRF_VALUE },
      { headerNames: [], sources: ['persona_vault'] },
    )
    rejected(verdict(probe(), witness(ANON_CSRF), a), 'missing_non_public_premise')
  })

  test('clean twin (a): Authorization mirroring csrftoken, or differing -> REJECTED', () => {
    // Even host-bound as the CSRF header, an RFC 9110 credentials field is never a synchronizer.
    for (const name of ['authorization', 'proxy-authorization']) {
      const wire = { headerNames: ['cookie', name] }
      rejected(verdict(probe(), witness(ANON_CSRF), sibling({ [name]: OWNER_CSRF_VALUE }, wire)))
      rejected(
        verdict(
          probe(),
          witness(ANON_CSRF),
          sibling({ [name]: 'Bearer pat-alice-5d2e8c1b9a7f' }, wire),
        ),
      )
    }
    const vault = { headerNames: ['authorization', 'cookie'], vaultHeaderNames: ['authorization'] }
    rejected(
      verdict(probe(), witness(ANON_CSRF), sibling({ authorization: OWNER_CSRF_VALUE }, vault)),
    )
  })

  test('clean twin (a): a vault X-API-Key header mirroring csrftoken, or differing -> REJECTED', () => {
    const key = { headerNames: ['cookie', 'x-api-key'], vaultHeaderNames: ['x-api-key'] }
    rejected(verdict(probe(), witness(ANON_CSRF), sibling({ 'x-api-key': OWNER_CSRF_VALUE }, key)))
    rejected(
      verdict(probe(), witness(ANON_CSRF), sibling({ 'x-api-key': 'key-alice-9b3d7f1a' }, key)),
    )
    // Host-bound beside csrf_bind, a header whose value mirrors no cookie is still never a synchronizer.
    const bound = { headerNames: ['cookie', 'x-api-key'] }
    rejected(
      verdict(probe(), witness(ANON_CSRF), sibling({ 'x-api-key': 'key-alice-9b3d7f1a' }, bound)),
    )
  })

  test('clean twin (b): X-Token mirroring a cookie freshly minted by the probe Set-Cookie -> REJECTED', () => {
    const minted = 'xtok=minted-signup-3e9a1c7b5d2f'
    const names = ['csrftoken', 'sessionid', 'xtok']
    const wire = { cookieNames: names, vaultCookieNames: names, headerNames: ['cookie', 'x-token'] }
    const jar = `${OWNER_COOKIE}; xtok=owner-tok-8d2b6f0a4c1e`
    // Control: the same minted jar without the mirroring header confirms (the header alone flips it).
    const plain = { ...wire, headerNames: ['cookie'], sources: ['persona_vault' as const] }
    confirmed(verdict(probe(minted), witness(`${ANON_CSRF}; ${minted}`), sibling({}, plain, jar)))
    rejected(
      verdict(
        probe(minted),
        witness(`${ANON_CSRF}; ${minted}`),
        sibling({ 'x-token': 'owner-tok-8d2b6f0a4c1e' }, wire, jar),
      ),
    )
    // A name the probe sent but re-set is freshly served too.
    const rotated = 'csrftoken=anon-csrf-rotated-6b0d2f8a'
    rejected(verdict(probe(rotated), witness(rotated), csrfSibling()))
  })

  test('clean twin (c): X-Session mirroring sessionid (∉ probe.sent) -> REJECTED', () => {
    rejected(
      verdict(
        probe(),
        witness(ANON_CSRF),
        sibling({ 'x-session': OWNER_SESSION_VALUE }, { headerNames: ['cookie', 'x-session'] }),
      ),
    )
  })

  test('clean twin (d): single-cookie jar (csrftoken only) + X-CSRFToken mirroring it -> REJECTED', () => {
    const single = `csrftoken=${OWNER_CSRF_VALUE}`
    const wire = { cookieNames: ['csrftoken'], vaultCookieNames: ['csrftoken'] }
    rejected(
      verdict(
        probe(),
        witness(ANON_CSRF),
        sibling({ 'x-csrftoken': OWNER_CSRF_VALUE }, wire, single),
      ),
    )
  })

  test('smuggling: duplicate / empty header, duplicate cookie name, shared value, unbound wire name -> REJECTED', () => {
    rejected(
      verdict(
        probe(),
        witness(ANON_CSRF),
        sibling({ 'x-csrftoken': OWNER_CSRF_VALUE, 'X-CSRFToken': OWNER_CSRF_VALUE }),
      ),
    )
    rejected(verdict(probe(), witness(ANON_CSRF), sibling({ 'x-csrftoken': ' ' })))
    const dup = `csrftoken=${OWNER_CSRF_VALUE}; csrftoken=${OWNER_CSRF_VALUE}; sessionid=${OWNER_SESSION_VALUE}`
    rejected(
      verdict(probe(), witness(ANON_CSRF), sibling({ 'x-csrftoken': OWNER_CSRF_VALUE }, {}, dup)),
    )
    // csrftoken and sessionid share the value: the header may be the session credential.
    const shared = `csrftoken=${OWNER_SESSION_VALUE}; sessionid=${OWNER_SESSION_VALUE}`
    rejected(
      verdict(
        probe(),
        witness(ANON_CSRF),
        sibling({ 'x-csrftoken': OWNER_SESSION_VALUE }, {}, shared),
      ),
    )
    // The wire names the header as a credential without a host CSRF binding.
    rejected(
      verdict(
        probe(),
        witness(ANON_CSRF),
        sibling({ 'x-csrftoken': OWNER_CSRF_VALUE }, { sources: ['persona_vault'] }),
      ),
    )
  })
})
