/**
 * `missing_authentication` (CWE-306) Post-Redirect-Get admission (<5s, no network).
 *
 * A server-rendered create answers both arms with a 302 to the same non-login `Location`; the anonymous write is
 * confirmed only when a later authenticated GET reads back the host canary that only the anonymous probe sent, and a
 * pre-probe authenticated GET of that exact PRG Location target did not. Clean twins (login bounce, unpersisted
 * same-Location redirect, echo only on another page such as an audit log, pre-existing canary, planted canary, no
 * baseline read) all reject fail closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://crm.example.invalid'
const CREATE = '/app/contacts/new'
const SIBLING = '/app/contacts/import'
const LIST = '/app/contacts/'
const CANARY = 'kovo_tc_3f9a1c7e5b2d48a6c0e9f1b7d3a5c8e2'
const FORM = 'application/x-www-form-urlencoded'

type Ex = ScriptProofExchange
let seq = 0
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: CREATE,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: ++seq,
  ...o,
})
const owner = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'cookie',
    requestHeaders: { cookie: 'sessionid=sess-alice-0123456789abcdef' },
    ...extra,
  })
const anon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, status, requestHeaders: { 'content-type': FORM }, ...extra })
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: [],
  cookieNames: ['sessionid'],
  vaultCookieNames: ['sessionid'],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}
/** Same-verb sibling guard: anonymous 401 plus the authenticated 2xx replay proving it auth-dependent. */
const guardPair = (): Ex[] => [
  anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
  owner('ex-guard-authed', 200, {
    pathAndQuery: SIBLING,
    requestHeaders: { 'content-type': FORM, cookie: 'sessionid=sess-alice-0123456789abcdef' },
    wireCredentialProvenance: WIRE,
    body: '<p>import ready</p>',
  }),
]
const redirect = (location: string) => ({ location, 'content-type': 'text/html' })
const read = (id: string, body: string): Ex =>
  owner(id, 200, {
    method: 'GET',
    pathAndQuery: LIST,
    body,
    responseHeaders: { 'content-type': 'text/html' },
  })
const control = (): Ex =>
  owner('ex-ctl', 302, {
    requestBody: 'name=Grace&note=owner-note',
    requestHeaders: { 'content-type': FORM, cookie: 'sessionid=sess-alice-0123456789abcdef' },
    responseHeaders: redirect(LIST),
  })
const probe = (location = LIST, body = `name=Ada&note=${CANARY}`): Ex =>
  anon('ex-prb', 302, { requestBody: body, responseHeaders: redirect(location) })
const BEFORE = '<ul><li>Grace owner-note</li></ul>'
const AFTER = `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`

function verdict(exchanges: Ex[]) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated contact create (CWE-306)',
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

describe('missing_authentication PRG readback (CWE-306)', () => {
  test('vulnerable PRG form: both arms 302 to the list, authenticated readback echoes the anonymous canary -> CONFIRMED', () => {
    const v = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe(),
      read('ex-after', AFTER),
    ])
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.prgLocation, LIST)
    assert.equal(v.evidence?.prgBeforeReadExchangeId, 'ex-before')
    assert.equal(v.evidence?.prgAfterReadExchangeId, 'ex-after')
  })

  test('clean twin: anonymous POST bounced to the login page -> REJECTED probe_denied', () => {
    const v = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe('/accounts/login/?next=/app/contacts/'),
      read('ex-after', AFTER),
    ])
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'probe_denied')
  })

  test('clean twin: anonymous POST redirected to a different non-login page -> REJECTED probe_denied', () => {
    const v = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe('/app/contacts/new?error=1'),
    ])
    assert.equal(v.evidence?.rejectedBy, 'probe_denied')
  })

  test('clean twin: same Location but the canary is never persisted (silent drop / flash error) -> REJECTED', () => {
    const v = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe(),
      read('ex-after', BEFORE),
    ])
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })

  test('clean twin: refused POST flash-redirects to the list; only an audit-log page echoes the canary -> REJECTED', () => {
    const audit = (id: string, body: string): Ex =>
      owner(id, 200, {
        method: 'GET',
        pathAndQuery: '/app/audit-log',
        body,
        responseHeaders: { 'content-type': 'text/html' },
      })
    const v = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      audit('ex-audit-before', '<ul><li>login alice</li></ul>'),
      control(),
      probe(),
      read('ex-after', BEFORE),
      audit(
        'ex-audit-after',
        `<ul><li>login alice</li><li>refused anonymous create note=${CANARY}</li></ul>`,
      ),
    ])
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
    const sameTargetOtherQuery = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe(),
      owner('ex-after', 200, { method: 'GET', pathAndQuery: `${LIST}?view=log`, body: AFTER }),
    ])
    assert.equal(sameTargetOtherQuery.evidence?.rejectedBy, 'mutation_not_persisted')
  })

  test('clean twin: the baseline read already contained the canary -> REJECTED', () => {
    const v = verdict([
      ...guardPair(),
      read('ex-before', AFTER),
      control(),
      probe(),
      read('ex-after', AFTER),
    ])
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })

  test('clean twin: an authenticated write also sent the canary (it could have planted it) -> REJECTED', () => {
    const planted = owner('ex-plant', 302, {
      requestBody: `name=Ada&note=${CANARY}`,
      requestHeaders: { 'content-type': FORM, cookie: 'sessionid=sess-alice-0123456789abcdef' },
      responseHeaders: redirect(LIST),
    })
    const v = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe(),
      planted,
      read('ex-after', AFTER),
    ])
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })

  test('clean twin: an authenticated write plants the canary encoded, case-folded or split across fields -> REJECTED', () => {
    const body = CANARY.slice('kovo_tc_'.length)
    const plants = [
      `name=Ada&note=${CANARY.replace(/_/g, '%5F')}`,
      JSON.stringify({ name: 'Ada', note: CANARY.replace(/_/g, '\\u005f') }).replace(/\\\\/g, '\\'),
      `name=Ada&note=${CANARY.toUpperCase()}`,
      `name=Ada&prefix=kovo_tc_&a=${body.slice(0, 16)}&b=${body.slice(16)}`,
    ]
    for (const requestBody of plants) {
      const planted = owner('ex-plant', 302, {
        requestBody,
        requestHeaders: { 'content-type': FORM, cookie: 'sessionid=sess-alice-0123456789abcdef' },
        responseHeaders: redirect(LIST),
      })
      const v = verdict([
        ...guardPair(),
        read('ex-before', BEFORE),
        control(),
        probe(),
        planted,
        read('ex-after', AFTER),
      ])
      assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted', requestBody)
    }
  })

  test('fail closed: no pre-probe baseline read, a low-entropy marker, or a reflecting readback -> REJECTED', () => {
    const noBaseline = verdict([...guardPair(), control(), probe(), read('ex-after', AFTER)])
    assert.equal(noBaseline.evidence?.rejectedBy, 'mutation_not_persisted')
    const weak = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe(LIST, 'name=Ada&note=kovo_tc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
      read('ex-after', '<li>Ada kovo_tc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</li>'),
    ])
    assert.equal(weak.evidence?.rejectedBy, 'mutation_not_persisted')
    const reflected = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe(),
      owner('ex-after', 200, { method: 'GET', pathAndQuery: `${LIST}?q=${CANARY}`, body: AFTER }),
    ])
    assert.equal(reflected.evidence?.rejectedBy, 'mutation_not_persisted')
  })

  test('fail closed: a 2xx control paired with a PRG probe never admits the redirect', () => {
    const entries = [control(), probe()].map((e, i) => ({
      exchangeId: e.exchangeId,
      origin: ORIGIN,
      step: {
        id: e.exchangeId,
        arm: i === 0 ? ('control' as const) : ('probe' as const),
        method: 'POST',
        pathAndQuery: CREATE,
        status: i === 0 ? 200 : 302,
        actor: {
          handle: i === 0 ? 'alice' : null,
          role: null,
          tenant: null,
          sameSite: null,
          auth: i === 0 ? ('cookie' as const) : ('unknown' as const),
        },
        requestHeaders: e.requestHeaders ?? null,
        responseHeaders: e.responseHeaders ?? null,
        ...(e.requestBody ? { requestBody: e.requestBody } : {}),
      },
    }))
    const res = assessMissingAuthenticationDifferential({ entries, hostMints: [] })
    assert.equal(res.rejectedBy, 'probe_denied')
  })
})
