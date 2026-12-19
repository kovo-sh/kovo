/**
 * `missing_authentication` (CWE-306) anon-carrier Rule 8, cookie-only control (R3-05 P0 on ABN R5): the authenticated
 * sibling replay `a` must authenticate through its `Cookie` alone. A host-bound (`csrf_bind`) double-submit
 * synchronizer header beside it is a second factor the bare witness never sends: a value mirror of a probe-sent cookie
 * may mirror the session cookie the anonymous issuer minted, and a guard reading the session from that header refuses
 * the witness whatever its session state. Every rejecting twin passes the sibling-guard premise (its header is
 * wire-attested) so it is refused by Rule 8 itself; the plain cookie-only sibling confirms, so the header alone flips it.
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
/** Wire provenance of a cookie-only sibling (no host-bound synchronizer). */
const PLAIN: Partial<Wire> = { headerNames: ['cookie'], sources: ['persona_vault'] }

function verdict(prb: Ex, w: Ex, a: Ex) {
  return verdictWith(anonForm, prb, w, a)
}
function verdictWith(form: Ex, prb: Ex, w: Ex, a: Ex) {
  const exchanges = [
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
    a,
    read('ex-before', '<ul><li>Grace owner-note</li></ul>'),
    form,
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

/** R3-05 P0 headline shape: the anonymous issuer mints the session cookie beside the CSRF cookie. */
const ANON_SESSION = 'sessionid=anon-sess-9d3f1b7e5a2c4086'
const ANON_SESSION_VALUE = 'anon-sess-9d3f1b7e5a2c4086'
const ANON_JAR = `${ANON_CSRF}; ${ANON_SESSION}`
const sessionForm: Ex = {
  ...anonForm,
  responseHeaders: {
    'content-type': 'text/html',
    'set-cookie': `${ANON_CSRF}; path=/\n${ANON_SESSION}; path=/`,
  },
}
function sessionVerdict(w: Ex, a: Ex) {
  return verdictWith(
    sessionForm,
    anon('ex-prb', 302, { ...probe(), requestHeaders: { 'content-type': FORM, cookie: ANON_JAR } }),
    w,
    a,
  )
}
const withHeaders = (w: Ex, headers: Record<string, string>): Ex => ({
  ...w,
  requestHeaders: { ...w.requestHeaders, ...headers },
})

describe('missing_authentication anon-carrier Rule 8: the authenticated sibling is cookie-only (no synchronizer header)', () => {
  test('control: the same jars with a cookie-only sibling -> CONFIRMED', () => {
    confirmed(verdict(probe(), witness(ANON_CSRF), sibling({}, PLAIN)))
    confirmed(sessionVerdict(witness(ANON_JAR), sibling({}, PLAIN)))
  })

  test('R3-05 P0: host-bound header mirroring the session cookie the anonymous issuer minted -> REJECTED', () => {
    // The guard may authenticate from the header (cookie-to-header session): the bare witness's 401 is vacuous.
    rejected(sessionVerdict(witness(ANON_JAR), sibling({ 'x-csrftoken': OWNER_SESSION_VALUE })))
    rejected(sessionVerdict(witness(ANON_JAR), csrfSibling()))
  })

  test('a broker-bound X-CSRFToken mirroring csrftoken is still a factor the witness never sends -> REJECTED', () => {
    rejected(verdict(probe(), witness(ANON_CSRF), csrfSibling()))
    rejected(
      verdict(probe(), witness(ANON_CSRF), sibling({ 'X-CSRFToken': ` ${OWNER_CSRF_VALUE} ` })),
    )
    // A witness that copies its own cookie into the header is no bare-anonymous replay (fail closed).
    rejected(
      sessionVerdict(
        withHeaders(witness(ANON_JAR), { 'x-csrftoken': ANON_SESSION_VALUE }),
        sibling({ 'x-csrftoken': OWNER_SESSION_VALUE }),
      ),
    )
  })

  test('a caller-copied synchronizer the wire never names -> REJECTED at the sibling premise', () => {
    const a = sibling(
      { 'x-csrftoken': OWNER_CSRF_VALUE },
      { headerNames: [], sources: ['persona_vault'] },
    )
    rejected(verdict(probe(), witness(ANON_CSRF), a), 'missing_non_public_premise')
  })

  test('credentials fields, vault keys and minted / session mirrors on the sibling -> REJECTED', () => {
    for (const name of ['authorization', 'proxy-authorization']) {
      const wire = { headerNames: ['cookie', name] }
      rejected(verdict(probe(), witness(ANON_CSRF), sibling({ [name]: OWNER_CSRF_VALUE }, wire)))
    }
    const key = { headerNames: ['cookie', 'x-api-key'], vaultHeaderNames: ['x-api-key'] }
    rejected(verdict(probe(), witness(ANON_CSRF), sibling({ 'x-api-key': OWNER_CSRF_VALUE }, key)))
    const minted = 'xtok=minted-signup-3e9a1c7b5d2f'
    const names = ['csrftoken', 'sessionid', 'xtok']
    const wire = { cookieNames: names, vaultCookieNames: names, headerNames: ['cookie', 'x-token'] }
    const jar = `${OWNER_COOKIE}; xtok=owner-tok-8d2b6f0a4c1e`
    const plain = { ...wire, ...PLAIN }
    confirmed(verdict(probe(minted), witness(`${ANON_CSRF}; ${minted}`), sibling({}, plain, jar)))
    rejected(
      verdict(
        probe(minted),
        witness(`${ANON_CSRF}; ${minted}`),
        sibling({ 'x-token': 'owner-tok-8d2b6f0a4c1e' }, wire, jar),
      ),
    )
    rejected(
      verdict(
        probe(),
        witness(ANON_CSRF),
        sibling({ 'x-session': OWNER_SESSION_VALUE }, { headerNames: ['cookie', 'x-session'] }),
      ),
    )
  })
})
