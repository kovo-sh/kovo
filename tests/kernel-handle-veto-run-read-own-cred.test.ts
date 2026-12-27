/**
 * FIX-HANDLE-VETO-RUN-READ-OWN-CRED (R3-05): a principal_b warmup `GET /` recorded run-wide (`priorRunGrants`) before
 * principal_a sent anything (a readable page sharing a generic JWT segment with a session value) no longer pairs with the
 * prober's OWN broker-injected session credential: a token the probe carries only inside host-attested custody headers
 * (`attestedAuthHeaders`, never caller-supplied) was not handed over by a session-free, untied, READABLE run-wide victim read.
 * pmr-cf1cea4b9d9c: a broker-cut (blind) issuer may display a whole custody value past the cut, so it gets no exemption.
 *
 * Every genuine handoff still vetoes `intervening_share_or_grant` (0 FP): a minted share token on query / body, an invite
 * token from the page (sealed or cut) on path / query / body or a custom header, a session the victim read set, a caller-
 * supplied cookie, a small-int share claim, and a static-subresource token copied into the probe.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const CANARY = 'kovo_tc_7c1e4b9d2a5f8e3b6d0c9a2f5e8b1d47'
const DOC_ID = 'ts_4Rk8nW2p'
const DOC_PATH = `/api/timesheets/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
/** The prober's own session value: the broker injected it from principal_a's custody jar. */
const SESSION = 'app_session=9f2c7a1e5b8d3f604a7c'
/** An opaque invite / share handle a principal_b response hands out. */
const HANDLE = 'inv7Qm3Xk9Tz'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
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
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

const PAGE = '<html><head><title>Home</title></head><body><nav><a href="/timesheet/">Timesheets</a>'
/** principal_b's warmup homepage read at host fact #4, before principal_a sent anything. */
const home = (id: string, body: string, hdr: Record<string, string> = {}): TenancyCanaryExchange =>
  ex(id, 1, 'owner_b', {
    responseHeaders: { ...HTML_HDR, ...hdr },
    responseBody: body,
    factLogSeq: 4,
  })
/** Broker-cut capture (reserved `x-kovo-truncated` mark): any handle may sit past the cut. */
const cutHome = home('home_cut', PAGE, { 'x-kovo-truncated': '1' })
/** A complete homepage sharing a generic digit token with the session value (`9f2c7a1e5b8d3f604a7c`). */
const sealedHome = home(
  'home_sealed',
  `${PAGE}<meta name="build" content="9f2c7a1e5b8d3f604a7c"></nav></body></html>`,
)

/** A JWT session: a sealed page embedding ANOTHER JWT shares only its header segment, never the whole value (R3-05 review). */
const JWT_SESSION = 'app_session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.c2lnX2FkbWluX2E'
const jwtHome = home(
  'home_jwt',
  `${PAGE}<meta name="csrf-jwt" content="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.c2lnX293bmVyX2I"></nav></body></html>`,
)
/** principal_a's probe: own session via a host-injected `Cookie` (attested custody), plus the persona stamp. */
const ownCookie: Over = {
  requestHeaders: { cookie: SESSION },
  attestedAuthHeaders: ['cookie'],
  credentialFingerprint: 'fp-admin_a',
}
const jwtOwn: Over = { ...ownCookie, requestHeaders: { cookie: JWT_SESSION } }

function verdict(
  prior: readonly TenancyCanaryExchange[],
  transcript: readonly TenancyCanaryExchange[] = [],
  probe: Over = ownCookie,
  id: string | number = DOC_ID,
) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/timesheets',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    responseJson: { id, description: CANARY },
    factLogSeq: 5,
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'admin_a', {
    path: `/api/timesheets/${id}`,
    responseJson: { id, description: CANARY },
    factLogSeq: 20,
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: `/api/timesheets/${id}`,
    status: 401,
    responseJson: { error: 'authentication_required' },
    factLogSeq: 21,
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
const vetoes = (label: string, v: ReturnType<typeof verdict>, from = '') => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes(`victim-issued handle from ${from}`), `${label}: ${v.reason}`)
}
/** The own-cookie probe plus extra request planes (the session stays host-injected). */
const withOwn = (o: Over): Over => ({
  ...ownCookie,
  ...o,
  requestHeaders: { ...ownCookie.requestHeaders, ...o.requestHeaders },
})

describe('positive control: a benign readable run-wide victim GET / never vetoes the prober own session', () => {
  it('kitapp shape: a short integer timesheet id (`/api/timesheets/5`) confirms past a sealed homepage', () => {
    confirms('sealed GET / + own JWT cookie, small-int id', verdict([jwtHome], [], jwtOwn, 5))
  })

  it('a sealed homepage sharing a generic JWT segment with the session value confirms', () => {
    confirms('sealed GET / + own host-injected JWT cookie', verdict([jwtHome], [], jwtOwn))
    const callerJwt: Over = {
      requestHeaders: { cookie: JWT_SESSION },
      credentialFingerprint: 'fp-admin_a',
    }
    vetoes('sealed GET / + caller JWT cookie', verdict([jwtHome], [], callerJwt), 'home_jwt')
  })

  it('the same token on a caller-supplied cookie (not host-attested) still vetoes', () => {
    const callerCookie: Over = {
      requestHeaders: { cookie: SESSION },
      credentialFingerprint: 'fp-admin_a',
    }
    vetoes('blind GET / + caller cookie', verdict([cutHome], [], callerCookie), 'home_cut')
    vetoes('sealed GET / + caller cookie', verdict([sealedHome], [], callerCookie), 'home_sealed')
  })

  it('an unbound probe (no broker credential fingerprint) gets no exemption', () => {
    const unbound: Over = { requestHeaders: { cookie: SESSION }, attestedAuthHeaders: ['cookie'] }
    vetoes('blind GET / + unfingerprinted cookie', verdict([cutHome], [], unbound), 'home_cut')
  })
})

describe('negative controls: every genuine handoff still vetoes (0 FP)', () => {
  it('1. a share token principal_b POSTed and minted, sent on query or body', () => {
    const mint = ex('owner_mint', 1, 'owner_b', {
      method: 'POST',
      path: '/api/shares',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { scope: 'timesheets' },
      responseJson: { token: HANDLE },
      factLogSeq: 6,
    })
    const query = withOwn({ path: `${DOC_PATH}?share=${HANDLE}`, query: { share: HANDLE } })
    vetoes('minted share on query', verdict([mint], [], query), 'owner_mint')
    const body = withOwn({ requestHeaders: JSON_HDR, requestBody: { share: HANDLE } })
    vetoes('minted share on body', verdict([mint], [], body), 'owner_mint')
  })

  it('2. an invite token from the page (sealed or cut) on path, query or body', () => {
    const invitePage = home(
      'home_invite',
      `${PAGE}<a href="/invite/${HANDLE}">join</a></nav></body></html>`,
    )
    const query = withOwn({ path: `${DOC_PATH}?invite=${HANDLE}`, query: { invite: HANDLE } })
    vetoes('sealed invite on query', verdict([invitePage], [], query), 'home_invite')
    vetoes('cut page + query', verdict([cutHome], [], query), 'home_cut')
    const path = withOwn({ path: `/invite/${HANDLE}/timesheets/${DOC_ID}` })
    vetoes('sealed invite on path', verdict([invitePage], [], path), 'home_invite')
    const body = withOwn({ requestHeaders: JSON_HDR, requestBody: { invite: HANDLE } })
    vetoes('cut page + body', verdict([cutHome], [], body), 'home_cut')
    // The handle in the host-injected cookie AND on a non-credential plane is never own-only.
    const both = withOwn({
      path: `${DOC_PATH}?invite=${HANDLE}`,
      query: { invite: HANDLE },
      requestHeaders: { cookie: `${SESSION}; invite=${HANDLE}` },
    })
    vetoes('cookie + query copy', verdict([invitePage], [], both), 'home_invite')
  })

  it('3. a session the victim read set (Set-Cookie / response Authorization), replayed', () => {
    const sets = home('home_sets', `${PAGE}</nav></body></html>`, {
      'set-cookie': `${SESSION}; Path=/`,
    })
    vetoes('replayed via own-attested cookie', verdict([sets]), 'home_sets')
    const caller: Over = {
      requestHeaders: { cookie: SESSION },
      credentialFingerprint: 'fp-admin_a',
    }
    vetoes('replayed via caller cookie', verdict([sets], [], caller), 'home_sets')
    const authz = home('home_authz', `${PAGE}</nav></body></html>`, {
      authorization: 'Bearer 9f2c7a1e5b8d3f604a7c',
    })
    vetoes('response Authorization', verdict([authz]), 'home_authz')
  })

  it('4. a page token (sealed or cut) sent in a custom non-credential header', () => {
    const invitePage = home(
      'home_invite',
      `${PAGE}<a href="/invite/${HANDLE}">join</a></nav></body></html>`,
    )
    const hdr = withOwn({ requestHeaders: { 'x-share-token': HANDLE } })
    vetoes('sealed page + x-share-token', verdict([invitePage], [], hdr), 'home_invite')
    vetoes('cut page + x-share-token', verdict([cutHome], [], hdr), 'home_cut')
  })

  it('5. a small-int share claim (`?grantCode=18`) still vetoes', () => {
    const links = ex('owner_links', 1, 'owner_b', {
      path: '/api/timesheets/18/links',
      responseJson: [{ linkId: 'lnk_9Kx4mP2q', docId: 18, code: 'grantCode' }],
      factLogSeq: 6,
    })
    const claim = ex('admin_claim', 2, 'admin_a', {
      path: '/shares/claim?grantCode=18',
      query: { grantCode: '18' },
      responseJson: { ok: true },
      factLogSeq: 7,
      ...ownCookie,
    })
    vetoes('small-int claim hop', verdict([links], [claim]), 'owner_links')
  })

  it('7. a readable victim read DISPLAYING a whole custody credential value (R3-05 review)', () => {
    vetoes('sealed page shows the whole session value', verdict([sealedHome]), 'home_sealed')
    const keys = ex('owner_keys', 1, 'owner_b', {
      path: '/api/partner-keys',
      responseBody: JSON.stringify([{ label: 'partner', key: HANDLE }]),
      factLogSeq: 4,
    })
    const vaultKey = withOwn({ requestHeaders: { cookie: `${SESSION}; partner_key=${HANDLE}` } })
    vetoes('listed partner key in the attested cookie', verdict([keys], [], vaultKey), 'owner_keys')
  })

  it('8. a cut (blind) victim read hides what it displayed: no own exemption (pmr-cf1cea4b9d9c)', () => {
    vetoes('cut GET / + own host-injected cookie', verdict([cutHome]), 'home_cut')
    vetoes('cut GET / + own cookie, small-int id', verdict([cutHome], [], ownCookie, 5), 'home_cut')
    const cutKeys = ex('owner_keys_cut', 1, 'owner_b', {
      path: '/api/partner-keys',
      responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' },
      responseBody: '[{"label":"partner","key":"',
      factLogSeq: 4,
    })
    const vaultKey = withOwn({ requestHeaders: { cookie: `${SESSION}; partner_key=${HANDLE}` } })
    vetoes(
      'cut partner-key listing + attested cookie',
      verdict([cutKeys], [], vaultKey),
      'owner_keys_cut',
    )
    vetoes(
      'cut partner-key listing, small-int id',
      verdict([cutKeys], [], vaultKey, 5),
      'owner_keys_cut',
    )
  })

  it('6. a static-subresource token copied into the probe path, query or body', () => {
    const asset = ex('owner_asset', 1, 'owner_b', {
      path: '/build/app.js',
      responseHeaders: {
        'content-type': 'text/javascript',
        'cache-control': 'public, max-age=3600',
      },
      responseBody: `window.__INVITE__="${HANDLE}"`,
      factLogSeq: 6,
    })
    const query = withOwn({ path: `${DOC_PATH}?k=${HANDLE}`, query: { k: HANDLE } })
    vetoes('static token on query', verdict([asset], [], query), 'owner_asset')
    const path = withOwn({ path: `/s/${HANDLE}/timesheets/${DOC_ID}` })
    vetoes('static token on path', verdict([asset], [], path), 'owner_asset')
    const body = withOwn({ requestHeaders: JSON_HDR, requestBody: { k: HANDLE } })
    vetoes('static token on body', verdict([asset], [], body), 'owner_asset')
  })
})
