/**
 * `victimIssuedHandle` peels (tenancy_canary `intervening_share_or_grant`), each with rejecting bypass variants:
 *
 * - TENANCY-SIBLING-SLOT-WRITE (`tenancy-sibling-write-slot.ts`): the prober's earlier round of the SAME write on a sibling id
 *   principal_b minted with a byte-identical create (modulo host canaries) is not a redeemer of that sibling id.
 * - TENANCY-STATIC-HEURISTIC-FRESHNESS (`tenancy-static-media.ts`): a heuristically fresh, shared-storable static asset fetch
 *   (no `Cache-Control`, `Last-Modified` before `Date`, no `Authorization`) is a static hop, so the stylesheet token its
 *   `Referer` carries (public before any issuer acted) redeems nothing.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', cred: 'Bearer parity-swslot-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', cred: 'Bearer parity-swslot-member-a' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: `fp-${persona}` } : {}),
    ...o,
    requestHeaders: { ...(p ? { authorization: p.cred } : {}), ...o.requestHeaders },
  }
}
const verdict = (i: TenancyCanaryInput) => judgeRecordedTenancy(i)
const assertConfirms = (i: TenancyCanaryInput, label: string) => {
  const v = verdict(i)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const assertGrantVeto = (i: TenancyCanaryInput, label: string) => {
  const v = verdict(i)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

// ---------------------------------------------------------------------------------------------------------------------
// TENANCY-SIBLING-SLOT-WRITE
// ---------------------------------------------------------------------------------------------------------------------
const V_CANARY = 'kovo_tc_5d2b8f1a7c3e9b4d6a0f2c8e1b7d3a9f',
  X_CANARY = 'kovo_tc_9e4a1c7b3f5d8a2e6c0b4f9d1a7e3c5b',
  MUT = 'kovo_tc_2c7e9a4f1b8d3e6a0c5f7b2d9e1a4c8f',
  MUT_X = 'kovo_tc_6f1d3b8e0a5c7f2b9d4e1a6c8b3f0d7e',
  X = '9093001',
  VID = '9093002'
const json = (v: unknown) => JSON.stringify(v)

interface WriteShape {
  /** principal_b's round-1 create (mints `x`). */
  mintX: TenancyCanaryExchange
  /** The prober's round-1 write on `x` (run-wide). */
  hop: TenancyCanaryExchange
  extraPrior?: readonly TenancyCanaryExchange[]
  probe?: Over
}
function writeInput(s: WriteShape): TenancyCanaryInput {
  const mintVid = ex('mint_vid', 10, 'owner_b', {
    method: 'POST',
    path: '/api/notes',
    status: 201,
    requestBody: { title: V_CANARY },
    responseJson: { id: Number(VID), title: V_CANARY },
  })
  const before = ex('before', 11, 'owner_b', {
    path: `/api/notes/${VID}`,
    responseJson: { id: Number(VID), title: V_CANARY },
  })
  const probe = ex('prb', 12, 'member_a', {
    method: 'PATCH',
    path: `/api/notes/${VID}`,
    status: 204,
    requestBody: { title: MUT },
    ...s.probe,
  })
  const after = ex('after', 13, 'owner_b', {
    path: `/api/notes/${VID}`,
    responseJson: { id: Number(VID), title: MUT },
  })
  const anon = ex('anon', 14, null, {
    method: 'PATCH',
    path: `/api/notes/${VID}`,
    status: 401,
    requestBody: { title: MUT },
    responseJson: { error: 'authentication_required' },
  })
  return {
    mode: 'write',
    victimCanary: V_CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: V_CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint_vid',
      },
      {
        canary: MUT,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [mintVid],
    priorRunGrants: [s.mintX, s.hop, ...(s.extraPrior ?? [])],
  }
}
const mintX = (o: Over = {}) =>
  ex('mint_x', 2, 'owner_b', {
    method: 'POST',
    path: '/api/notes',
    status: 201,
    requestBody: { title: X_CANARY },
    responseJson: { id: Number(X), title: X_CANARY },
    ...o,
  })
const hop = (o: Over = {}) =>
  ex('hop', 4, 'member_a', {
    method: 'PATCH',
    path: `/api/notes/${X}`,
    status: 204,
    requestBody: { title: MUT_X },
    ...o,
  })

describe('TENANCY-SIBLING-SLOT-WRITE: an earlier round of the same write on a same-mint sibling', () => {
  it('confirms; the same shape without the sibling hop confirms too', () => {
    assertConfirms(writeInput({ mintX: mintX(), hop: hop() }), 'round-1 sibling write')
    assertConfirms(
      writeInput({
        mintX: mintX(),
        hop: hop({ path: '/api/health', method: 'GET', requestBody: undefined }),
      }),
      'no sibling hop',
    )
  })

  it('a different operation on the sibling id still redeems it (invite-accept bypass)', () => {
    assertGrantVeto(
      writeInput({
        mintX: mintX(),
        hop: hop({ method: 'POST', path: '/api/accept', requestBody: { note: Number(X) } }),
      }),
      'POST /api/accept {note: x}',
    )
    assertGrantVeto(
      writeInput({ mintX: mintX(), hop: hop({ path: `/api/notes/${X}/accept` }) }),
      'sibling sub-route',
    )
    assertGrantVeto(
      writeInput({ mintX: mintX(), hop: hop({ method: 'PUT' }) }),
      'different method on the sibling',
    )
  })

  it('a hop body differing beyond host canaries is not the same operation', () => {
    assertGrantVeto(
      writeInput({ mintX: mintX(), hop: hop({ requestBody: { title: MUT_X, accept: true } }) }),
      'extra body field',
    )
    assertGrantVeto(
      writeInput({ mintX: mintX(), hop: hop({ requestBody: { title: `x ${X}` } }) }),
      'sibling id in the body',
    )
  })

  it('response shape drift between the hop and the probe fails closed', () => {
    assertGrantVeto(
      writeInput({ mintX: mintX(), hop: hop({ status: 200, responseJson: {} }) }),
      'status drift',
    )
    assertGrantVeto(
      writeInput({
        mintX: mintX(),
        hop: hop({ responseHeaders: { 'set-cookie': 'sid=granted-session; Path=/' } }),
      }),
      'hop sets a cookie the probe does not',
    )
    assertGrantVeto(
      writeInput({
        mintX: mintX(),
        hop: hop({ status: 302, responseHeaders: { location: '/join/ok' } }),
      }),
      'hop redirects elsewhere',
    )
  })

  it('the same-mint witness is required', () => {
    assertGrantVeto(
      writeInput({ mintX: mintX({ path: '/api/invites' }), hop: hop() }),
      'x minted by a different principal_b operation',
    )
    assertGrantVeto(
      writeInput({
        mintX: mintX({ requestBody: { title: X_CANARY, share_with: 'member_a' } }),
        hop: hop(),
      }),
      'x minted by a create carrying extra fields',
    )
    assertGrantVeto(
      writeInput({ mintX: mintX({ isShareOrGrantMutation: true }), hop: hop() }),
      'x mint flagged share / grant',
    )
    assertGrantVeto(
      writeInput({
        mintX: mintX({ responseJson: { id: Number(X), title: X_CANARY, next: Number(VID) } }),
        hop: hop(),
      }),
      'x mint also issues vid',
    )
  })

  it('principal_b naming x inside another write vetoes', () => {
    // An unflagged principal_b write whose text value embeds `x` (a whole-value / path mention is already never a handle).
    const linkX = ex('link_x', 3, 'owner_b', {
      method: 'POST',
      path: '/api/links',
      status: 204,
      requestBody: { text: `see note ${X}` },
    })
    assertGrantVeto(
      writeInput({ mintX: mintX(), hop: hop(), extraPrior: [linkX] }),
      'principal_b links x',
    )
  })

  it("a different prober credential or persona is not the probe's own round", () => {
    assertGrantVeto(
      writeInput({ mintX: mintX(), hop: hop({ credentialFingerprint: 'fp-other' }) }),
      'other fingerprint',
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// TENANCY-STATIC-HEURISTIC-FRESHNESS
// ---------------------------------------------------------------------------------------------------------------------
const DOC = '7268440',
  CSS = '/assets/app-Qm7Lx2Pa.css',
  FONT = '/assets/icons-Bb4Kz9Wd.woff',
  DATE = 'Wed, 16 Dec 2026 23:09:38 GMT',
  LAST_MOD = 'Wed, 16 Dec 2026 22:42:38 GMT'
const page = (extra = '') =>
  `<html><head><link rel="stylesheet" href="${CSS}"></head><body>${extra}</body></html>`
const FONT_HDRS = {
  'content-type': 'font/woff',
  date: DATE,
  'last-modified': LAST_MOD,
  etag: '"944c-662c7fde63380"',
  'accept-ranges': 'bytes',
}
interface StaticShape {
  font?: Over
  fontPersona?: Persona | null
  /** Drop the anonymous pre-issue page (the stylesheet token is then first shown by principal_b). */
  noPublicHome?: boolean
}
function staticInput(s: StaticShape = {}): TenancyCanaryInput {
  const home = ex('home', 1, null, {
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: page('login'),
  })
  const setup = ex('setup', 3, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: V_CANARY },
    responseJson: { id: Number(DOC), title: V_CANARY },
  })
  const view = ex('view', 4, 'owner_b', {
    path: `/app/docs/${DOC}`,
    responseHeaders: {
      'content-type': 'text/html; charset=utf-8',
      'set-cookie': 'sid=b-roll; Path=/',
    },
    responseBody: page(`<h1>${V_CANARY}</h1>`),
  })
  const font = ex('font', 5, s.fontPersona === undefined ? null : s.fontPersona, {
    path: FONT,
    requestHeaders: { accept: '*/*', referer: `${ORIGIN}${CSS}` },
    responseHeaders: FONT_HDRS,
    responseBody: 'wOFF-binary-font-bytes',
    ...s.font,
  })
  const probe = ex('prb', 6, 'member_a', {
    path: `/api/docs/${DOC}`,
    responseJson: { id: Number(DOC), title: V_CANARY },
  })
  const anon = ex('anon', 7, null, {
    path: `/api/docs/${DOC}`,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return {
    mode: 'read',
    victimCanary: V_CANARY,
    hostMintLedger: [
      {
        canary: V_CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [],
    priorRunGrants: [...(s.noPublicHome ? [] : [home]), view, font],
  }
}
const withHdrs = (h: Record<string, string>, drop: readonly string[] = []): Over => ({
  responseHeaders: {
    ...Object.fromEntries(Object.entries(FONT_HDRS).filter(([k]) => !drop.includes(k))),
    ...h,
  },
})

describe('TENANCY-STATIC-HEURISTIC-FRESHNESS: a heuristically fresh static asset fetch is a static hop', () => {
  it('confirms for an anonymous and a cookie-bearing fetch; the explicit public twin confirms too', () => {
    assertConfirms(staticInput(), 'anonymous heuristic font fetch')
    assertConfirms(
      staticInput({
        fontPersona: null,
        font: { requestHeaders: { cookie: 'sid=a', referer: `${ORIGIN}${CSS}` } },
      }),
      'cookie-bearing heuristic font fetch',
    )
    assertConfirms(
      staticInput({ font: withHdrs({ 'cache-control': 'public, max-age=3600' }) }),
      'explicit public twin',
    )
  })

  it('a token never public before principal_b issued it still redeems through a heuristic static fetch', () => {
    assertGrantVeto(
      staticInput({ noPublicHome: true }),
      'stylesheet token first shown by principal_b',
    )
  })

  it('an Authorization-bearing fetch is not shared-storable (RFC 9111 §3.5)', () => {
    assertGrantVeto(staticInput({ fontPersona: 'member_a' }), 'bearer-credentialed font fetch')
  })

  it('every non-heuristic freshness shape fails closed', () => {
    const cases: readonly [string, Over][] = [
      ['no-cache', withHdrs({ 'cache-control': 'no-cache' })],
      ['private', withHdrs({ 'cache-control': 'private' })],
      ['Expires', withHdrs({ expires: DATE })],
      ['Pragma', withHdrs({ pragma: 'no-cache' })],
      ['Set-Cookie', withHdrs({ 'set-cookie': 'sid=x; Path=/' })],
      ['Location', withHdrs({ location: '/elsewhere' })],
      ['no Last-Modified', withHdrs({}, ['last-modified'])],
      ['no Date', withHdrs({}, ['date'])],
      ['Last-Modified == Date', withHdrs({ 'last-modified': DATE })],
      ['Last-Modified after Date', withHdrs({ 'last-modified': 'Thu, 17 Dec 2026 00:00:00 GMT' })],
      ['non-IMF Last-Modified', withHdrs({ 'last-modified': '2026-12-16T22:42:38Z' })],
      ['Vary: Cookie', withHdrs({ vary: 'Cookie' })],
      ['HTML answer', withHdrs({ 'content-type': 'text/html' })],
      ['206 partial', { status: 206 }],
      ['POST', { method: 'POST' }],
    ]
    for (const [label, o] of cases) assertGrantVeto(staticInput({ font: o }), label)
  })
})
