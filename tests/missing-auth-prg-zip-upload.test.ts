/**
 * `missing_authentication` (CWE-306) PRG anonymous upload / mutation flows after the anon-carrier Rule 7 subtraction:
 * a cookie the anonymous response freshly mints (a flash notice) is no veto of its own; it joins the rule 8
 * post-probe session, which must be witnessed still refused as unauthenticated on the sibling guard while a
 * wire-authenticated replay with the same cookie names is served. Pending-signup and public-form decoys stay rejected.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

type Ex = ScriptProofExchange
const ORIGIN = 'https://app-a.example.invalid'
const UPLOAD = '/app/files/new'
const SIBLING = '/app/files/import'
const LIST = '/app/files/'
const CANARY = 'kovo_tc_3e8b1d6a9f2c47e0b5a1d8c3f6e9b2a4'
const FORM = 'application/x-www-form-urlencoded'
const SESS = 'anon-sess-1f6c0a9e7b3d4e52'
const FLASH = 'fn-8a2d6c1e9b4f7a3d'
const CSRF = 'csrf-4e7b1a9d2c6f0e8b3a5d'
const OWNER_COOKIE = 'app_session=sess-alice-0123456789abcdef'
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

const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: UPLOAD,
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
    requestHeaders: { cookie: OWNER_COOKIE },
    ...extra,
  })
const anon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, status, requestHeaders: { 'content-type': FORM }, ...extra })

/** Credential-free 401 on the same-verb sibling, proven auth-dependent by the owner's same-request 2xx. */
const guardPair = (authedStatus = 200): Ex[] => [
  anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
  owner('ex-guard-authed', authedStatus, {
    pathAndQuery: SIBLING,
    requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
    wireCredentialProvenance: WIRE,
    body: authedStatus === 200 ? '<p>import ready</p>' : 'Unauthorized',
  }),
]
/** Owner replay of the guard request with the post-probe session's cookie names (the guard reads that cookie set). */
const authedSameNames = (names = ['app_session', 'flash_notice']): Ex => {
  const cookie = names
    .map(n => (n === 'app_session' ? OWNER_COOKIE : `${n}=fn-owner-5c0e7a2b9d4f`))
    .join('; ')
  return owner('ex-guard-authed-names', 200, {
    pathAndQuery: SIBLING,
    requestHeaders: { 'content-type': FORM, cookie },
    wireCredentialProvenance: { ...WIRE, cookieNames: names },
    body: '<p>import ready</p>',
  })
}
const read = (id: string, body: string): Ex =>
  owner(id, 200, {
    method: 'GET',
    pathAndQuery: LIST,
    body,
    responseHeaders: { 'content-type': 'text/html' },
  })
/** Anonymous GET of the upload form: mints the anonymous session and renders the synchronizer. */
const anonForm = (): Ex =>
  anon('ex-form', 200, {
    method: 'GET',
    requestHeaders: {},
    body: `<form method="post"><input type="hidden" name="_token" value="${CSRF}"><input name="title"></form>`,
    responseHeaders: { 'content-type': 'text/html', 'set-cookie': `app_session=${SESS}; path=/` },
  })
const control = (): Ex =>
  owner('ex-ctl', 302, {
    requestBody: 'title=Grace&note=owner-note',
    requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
    responseHeaders: { location: LIST, 'content-type': 'text/html' },
  })
/** The anonymous PRG submit: sends the anonymous session, and its 302 mints a NEW `flash_notice` cookie name. */
const probe = (o: { setCookie?: string; body?: string; cookie?: string | null } = {}): Ex => {
  const cookie = o.cookie === undefined ? `app_session=${SESS}` : o.cookie
  return anon('ex-prb', 302, {
    requestBody: o.body ?? `_token=${CSRF}&title=Ada&note=${CANARY}`,
    requestHeaders: { 'content-type': FORM, ...(cookie ? { cookie } : {}) },
    responseHeaders: {
      location: LIST,
      'content-type': 'text/html',
      'set-cookie': o.setCookie ?? `flash_notice=${FLASH}; path=/`,
    },
  })
}
/** Bare-anonymous replay of the guard request carrying `cookie`. */
const witness = (cookie = `app_session=${SESS}; flash_notice=${FLASH}`, status = 401): Ex =>
  anon('ex-witness', status, {
    pathAndQuery: SIBLING,
    body: status === 401 ? 'Unauthorized' : '<p>import ready</p>',
    requestHeaders: { 'content-type': FORM, cookie },
  })
const BEFORE = '<ul><li>Grace owner-note</li></ul>'
const AFTER = `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`

const flow = (o: { guard?: Ex[]; pre?: Ex[]; prb?: Ex; post?: Ex[]; names?: Ex[] } = {}): Ex[] =>
  [
    ...(o.guard ?? guardPair()),
    ...(o.names ?? [authedSameNames()]),
    read('ex-before', BEFORE),
    ...(o.pre ?? [anonForm()]),
    control(),
    o.prb ?? probe(),
    read('ex-after', AFTER),
    ...(o.post ?? [witness()]),
  ].map((x, i) => ({ ...x, seq: i + 1 }))

function verdict(exchanges: Ex[]) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated file upload (CWE-306)',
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
const rejected = (v: ReturnType<typeof verdict>, code: string): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.evidence?.rejectedBy, code, v.reason)
}

describe('missing_authentication PRG anonymous upload with a freshly minted cookie (Rule 7 subtracted)', () => {
  test('(d) true PRG upload: new flash cookie witnessed anonymous on the guard -> CONFIRMED', () => {
    const v = verdict(flow())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.prgAfterReadExchangeId, 'ex-after')
  })

  test('(a) pending-signup decoy: the minted session is served the guarded sibling -> REJECTED', () => {
    const prb = probe({ setCookie: 'pending_signup=ps-9c3e7a1b5d2f8e4a; path=/' })
    const post = [witness(`app_session=${SESS}; pending_signup=ps-9c3e7a1b5d2f8e4a`, 200)]
    const names = [authedSameNames(['app_session', 'pending_signup'])]
    rejected(verdict(flow({ prb, post, names })), 'probe_not_anonymous')
  })

  test('(a) pending-signup decoy: the witness omits the minted cookie -> REJECTED', () => {
    const prb = probe({ setCookie: 'pending_signup=ps-9c3e7a1b5d2f8e4a; path=/' })
    rejected(verdict(flow({ prb, post: [witness(`app_session=${SESS}`)] })), 'probe_not_anonymous')
  })

  test('(a) pending-signup decoy: the minted cookie is used before any guard witness -> REJECTED', () => {
    const prb = probe({ setCookie: 'pending_signup=ps-9c3e7a1b5d2f8e4a; path=/' })
    const use = anon('ex-me', 200, {
      method: 'GET',
      pathAndQuery: '/app/me',
      requestHeaders: { cookie: `app_session=${SESS}; pending_signup=ps-9c3e7a1b5d2f8e4a` },
      body: '<p>finish your profile</p>',
    })
    const post = [use, witness(`app_session=${SESS}; pending_signup=ps-9c3e7a1b5d2f8e4a`)]
    const names = [authedSameNames(['app_session', 'pending_signup'])]
    rejected(verdict(flow({ prb, post, names })), 'probe_not_anonymous')
  })

  test('(a) pending-signup decoy submitting a password never joins the anonymous session -> REJECTED', () => {
    const body = `_token=${CSRF}&email=a%40b.c&password=hunter2hunter2&note=${CANARY}`
    const setCookie = 'pending_signup=ps-9c3e7a1b5d2f8e4a; path=/'
    rejected(verdict(flow({ prb: probe({ setCookie, body }) })), 'probe_not_anonymous')
    const cookieless = probe({ setCookie, body, cookie: null })
    rejected(verdict(flow({ prb: cookieless })), 'credential_lifecycle')
  })

  test('(a) a deleting (empty-valued) Set-Cookie on the probe fails closed -> REJECTED', () => {
    const prb = probe({ setCookie: 'app_session=; Max-Age=0; path=/' })
    rejected(verdict(flow({ prb, post: [witness(`app_session=${SESS}`)] })), 'probe_not_anonymous')
  })

  test('(b) public-form decoy: no authenticated same-cookie-names replay of the guard -> REJECTED', () => {
    rejected(verdict(flow({ names: [] })), 'probe_not_anonymous')
  })

  test('(b) public-form decoy: the sibling 401 blocks every caller (no premise) -> REJECTED', () => {
    rejected(verdict(flow({ guard: guardPair(401) })), 'missing_non_public_premise')
  })

  test('(b) public-form decoy: cookieless submit with no anonymous issuer minting a cookie -> REJECTED', () => {
    const prb = probe({ cookie: null, body: `title=Ada&note=${CANARY}` })
    const post = [witness(`flash_notice=${FLASH}`)]
    rejected(verdict(flow({ pre: [], prb, post })), 'probe_not_anonymous')
  })
})
