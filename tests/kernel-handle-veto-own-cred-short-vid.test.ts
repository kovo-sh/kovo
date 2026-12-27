/**
 * EP-W1 (Move M2b, R3-05): own-credential decoupling, generalized prober custody and first-sighting public provenance in the
 * tenancy handle veto (`src/server/kernel/support/handle-veto-own-cred.ts`).
 *
 * Positive pins: a short numeric probe id no longer blocks the own-credential exemption against a benign run-wide victim read,
 * and a truncated victim startup `GET /` clears when every probe token was prober-held (own-jar first sighting) or public at
 * first sighting before it. Rejecting FP bypass pins: visibility flips, owner hand-offs (403 body, custom header, Set-Cookie),
 * genuinely truncated grants, prober-held tokens the owner activated, subdomain `Host` handles and refused third-tenant links.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4481'
const CANARY = 'kovo_tc_3d8a1f6c9e2b5d7a0c4f8e1b6d9a2c53'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const CUT = { ...HTML_HDR, 'x-kovo-truncated': '1' }
/** The prober's own session value (host-injected from principal_a's custody jar). */
const SESSION_VAL = 'sess4Qm8Zt2Wk6Rp9Xc'
const SESSION = `app_session=${SESSION_VAL}`
/** An opaque handle (invite / share / ref token). */
const HANDLE = 'inv5Rk9Tq2Wm7Zb'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
  member_c: { tenant: 'tenant-c', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    factLogSeq: fl,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}
/** principal_a's probe: own session via a host-injected (attested) `Cookie`. */
const ownCookie: Over = {
  requestHeaders: { cookie: SESSION },
  attestedAuthHeaders: ['cookie'],
  credentialFingerprint: 'fp-admin_a',
}
const withOwn = (o: Over): Over => ({
  ...ownCookie,
  ...o,
  requestHeaders: { ...ownCookie.requestHeaders, ...o.requestHeaders },
})
/** principal_a's own hop (same jar as the probe). */
const mine = (id: string, fl: number, o: Over) => ex(id, fl, 'admin_a', withOwn(o))

function verdict(
  prior: readonly TenancyCanaryExchange[],
  transcript: readonly TenancyCanaryExchange[] = [],
  probe: Over = ownCookie,
  docPath = '/api/docs/doc_8Hn3Qx5Lp',
) {
  const docId = docPath.split('/').pop()!
  const setup = ex('setup', 10, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: { id: docId, title: CANARY },
  })
  const prb = ex('prb', 30, 'admin_a', {
    path: docPath,
    responseJson: { id: docId, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', 31, null, {
    path: probe.path ?? docPath,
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
    priorRunGrants: prior,
  })
}
const confirms = (label: string, v: ReturnType<typeof verdict>) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>, from: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes(`victim-issued handle from ${from}`), `${label}: ${v.reason}`)
}

/** The prober's login: its own jar's complete response mints the session cookie. */
const login = (fl: number, hdr: Record<string, string> = {}) =>
  ex('a_login', fl, 'admin_a', {
    method: 'POST',
    path: '/login',
    requestHeaders: JSON_HDR,
    requestBody: { user: 'admin_a' },
    responseHeaders: { ...JSON_HDR, 'set-cookie': `${SESSION}; Path=/; HttpOnly`, ...hdr },
    responseBody: '{"ok":true}',
    credentialFingerprint: 'fp-admin_a',
  })
/** principal_b's broker-cut startup homepage: any handle may sit past the cut. */
const cutHome = (fl: number, o: Over = {}) =>
  ex('home_cut', fl, 'owner_b', {
    responseHeaders: CUT,
    responseBody: '<html><body><nav>',
    ...o,
  })
/** A complete public (anonymous) page showing `HANDLE`. */
const publicPage = (fl: number, o: Over = {}) =>
  ex('pub_page', fl, null, {
    path: '/about',
    responseHeaders: HTML_HDR,
    responseBody: `<html><a href="/r/${HANDLE}">ref</a></html>`,
    ...o,
  })
const handleOnQuery = withOwn({ path: `/api/docs/doc_8Hn3Qx5Lp?ref=${HANDLE}` })

describe('positive: own-credential decoupling from a short numeric object id', () => {
  const JWT = 'app_session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.c2lnX2FkbWluX2E'
  const jwtOwn: Over = { ...ownCookie, requestHeaders: { cookie: JWT } }
  /** A benign run-wide victim read of ANOTHER object naming `5` as a bare token beside a generic JWT header segment. */
  const client6 = ex('owner_client6', 4, 'owner_b', {
    path: '/clients/6',
    responseBody: JSON.stringify({
      id: 6,
      savingsProductId: 5,
      csrf: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.c2lnX293bmVyX2I',
    }),
  })
  it('`/savingsaccounts/5` vs a run-wide `GET /clients/6` naming 5 confirms', () => {
    confirms('short vid', verdict([client6], [], jwtOwn, '/savingsaccounts/5'))
  })
  it('negative controls: a caller-supplied cookie, a whole displayed credential, or a cut read still veto', () => {
    const callerCookie: Over = { requestHeaders: { cookie: JWT } }
    vetoes(
      'unattested',
      verdict([client6], [], callerCookie, '/savingsaccounts/5'),
      'owner_client6',
    )
    const shows = ex('owner_client6', 4, 'owner_b', {
      path: '/clients/6',
      responseBody: JSON.stringify({ id: 6, savingsProductId: 5, session: JWT.split('=')[1] }),
    })
    vetoes('displayed whole', verdict([shows], [], jwtOwn, '/savingsaccounts/5'), 'owner_client6')
    const cut = ex('owner_client6', 4, 'owner_b', {
      path: '/clients/6',
      responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' },
      responseBody: '{"id":6,"savingsProductId":5,"csrf":"eyJhbGciOiJIUzI1NiJ9.',
    })
    vetoes('cut', verdict([cut], [], jwtOwn, '/savingsaccounts/5'), 'owner_client6')
  })
})

describe('positive: a truncated startup GET / clears on prober custody or first-sighting public', () => {
  it('own_mint: the session was first seen in the prober login response before the cut homepage', () => {
    confirms('own jar mint', verdict([login(2), cutHome(4)]))
  })
  it('sent: a token the prober sent before the cut homepage', () => {
    const sent = mine('a_pref', 2, { path: `/api/prefs?ref=${HANDLE}`, responseJson: { ok: true } })
    confirms('sent', verdict([login(1), sent, cutHome(4)], [], handleOnQuery))
  })
  it('public_first_sight: a public page showed the token before every owner hop', () => {
    confirms('public first', verdict([login(1), publicPage(2), cutHome(4)], [], handleOnQuery))
  })
  it('any inert method: a cut owner HEAD / clears too', () => {
    confirms('HEAD', verdict([login(2), cutHome(4, { method: 'HEAD' })]))
  })
})

describe('rejecting FP bypass pins', () => {
  it('visibility flip on an opaque route: owner `GET /d/9/p` before the anonymous read', () => {
    const flip = ex('owner_flip', 3, 'owner_b', {
      path: '/d/9/p',
      responseHeaders: CUT,
      responseBody: '<html>',
    })
    vetoes('cut flip', verdict([login(1), flip, publicPage(4)], [], handleOnQuery), 'owner_flip')
    // A complete opaque flip, then a later cut owner read: the public sighting no longer precedes every owner hop.
    const opaque = ex('owner_flip', 3, 'owner_b', { path: '/d/9/p', responseJson: { ok: true } })
    vetoes(
      'opaque flip',
      verdict([login(1), opaque, publicPage(4), cutHome(6)], [], handleOnQuery),
      'home_cut',
    )
  })
  it('first-sighting public: an echoed, cut, raced or pre-carried sighting never exempts', () => {
    const echo = publicPage(2, { path: `/about?ref=${HANDLE}` })
    vetoes('echo', verdict([login(1), echo, cutHome(4)], [], handleOnQuery), 'home_cut')
    const cutPub = publicPage(2, { responseHeaders: CUT })
    vetoes('cut sighting', verdict([login(1), cutPub, cutHome(4)], [], handleOnQuery), 'home_cut')
    const unstamped = publicPage(2, { factLogSeq: undefined })
    vetoes('unstamped', verdict([login(1), unstamped, cutHome(4)], [], handleOnQuery), 'home_cut')
    const third = ex('c_carry', 1, 'member_c', { path: `/api/x?ref=${HANDLE}`, responseJson: {} })
    vetoes(
      'non-public carrier first',
      verdict([login(1), third, publicPage(2), cutHome(4)], [], handleOnQuery),
      'home_cut',
    )
    const queried = cutHome(4, { path: '/?page=2' })
    vetoes(
      'queried issuer',
      verdict([login(1), publicPage(2), queried], [], handleOnQuery),
      'home_cut',
    )
  })
  it('handle hand-off via a 403 body, an `X-Invite-Token` header or `Set-Cookie: grant_token=`', () => {
    const body403 = ex('owner_403', 3, 'owner_b', {
      path: '/api/invites',
      status: 403,
      responseJson: { error: 'forbidden', invite: HANDLE },
    })
    vetoes('403 body', verdict([login(1), body403], [], handleOnQuery), 'owner_403')
    const hdr = ex('owner_hdr', 3, 'owner_b', {
      path: '/api/invites',
      responseHeaders: { ...JSON_HDR, 'x-invite-token': HANDLE },
      responseJson: { ok: true },
    })
    vetoes('custom header', verdict([login(1), hdr], [], handleOnQuery), 'owner_hdr')
    // A cut response setting the grant cookie is a session effect: even a token the prober sent first is never credited.
    const sent = mine('a_pref', 2, { path: `/api/prefs?ref=${HANDLE}`, responseJson: { ok: true } })
    const grant = cutHome(4, {
      responseHeaders: { ...CUT, 'set-cookie': `grant_token=${HANDLE}; Path=/` },
    })
    vetoes('grant cookie', verdict([login(1), sent, grant], [], handleOnQuery), 'home_cut')
    // An own-jar sighting AFTER the owner's hand-off is not a first sighting.
    const relay = mine('a_inbox', 4, { path: '/api/inbox', responseJson: [{ code: HANDLE }] })
    vetoes(
      'relayed after 403',
      verdict([login(1), body403, relay, cutHome(6)], [], handleOnQuery),
      'owner_403',
    )
  })
  it('a genuinely truncated grant response with an unheld, non-public token (pmr-cf1cea4b9d9c)', () => {
    vetoes('cut, nothing held', verdict([cutHome(4)], [], handleOnQuery), 'home_cut')
    vetoes('cut, own cookie, no own sighting', verdict([cutHome(4)]), 'home_cut')
    vetoes('login after the cut', verdict([cutHome(4), login(6)]), 'home_cut')
    vetoes(
      'login response cut',
      verdict([login(2, { 'x-kovo-truncated': '1' }), cutHome(4)]),
      'home_cut',
    )
    const shown = ex('owner_shown', 1, 'owner_b', {
      path: '/api/partner',
      responseJson: { key: SESSION_VAL },
    })
    vetoes('owner showed it first', verdict([shown, login(2), cutHome(4)]), 'owner_shown')
    const write = cutHome(4, { method: 'POST', path: '/api/grants', requestBody: '' })
    vetoes('committed cut write', verdict([login(2), write]), 'home_cut')
  })
  it('a prober-held token activated by the owner `GET /invites/<t>/accept`', () => {
    const sent = mine('a_req', 2, { path: `/api/join?code=${HANDLE}`, responseJson: { ok: true } })
    const accept = ex('owner_accept', 4, 'owner_b', {
      path: `/invites/${HANDLE}/accept`,
      responseHeaders: CUT,
      responseBody: '<html>',
    })
    vetoes('accept', verdict([login(1), sent, accept], [], handleOnQuery), 'owner_accept')
  })
  it('a subdomain tenant handle in `Host` stays a redeem token', () => {
    const SUB = 'tnt7Kq2b.app.local'
    const tenants = ex('owner_tenants', 3, 'owner_b', {
      path: '/api/tenants',
      responseJson: [{ host: SUB }],
    })
    vetoes(
      'Host handle',
      verdict([login(1), tenants], [], withOwn({ requestHeaders: { host: SUB } })),
      'owner_tenants',
    )
  })
  it('a refused third-tenant request token still links its grant to the prober', () => {
    const REF = 'lnk3Vb8Nq6Xs'
    const issue = ex('owner_inv', 2, 'owner_b', {
      path: '/api/invites',
      responseJson: [{ code: HANDLE }],
    })
    const redeem = ex('c_redeem', 3, 'member_c', {
      path: `/join/${HANDLE}`,
      responseJson: { ok: true },
    })
    const refused = ex('c_link', 4, 'member_c', {
      method: 'POST',
      path: '/api/link',
      status: 403,
      requestHeaders: JSON_HDR,
      requestBody: { ref: REF },
      responseJson: { error: 'forbidden' },
    })
    const probe = withOwn({ path: `/api/docs/doc_8Hn3Qx5Lp?ref=${REF}` })
    vetoes('refused link', verdict([login(1), issue, redeem, refused], [], probe), 'owner_inv')
  })
})
