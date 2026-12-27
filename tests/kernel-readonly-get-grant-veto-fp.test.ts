/**
 * FIX-READONLY-GET-GRANT-VETO: read-only GETs no longer read as intervening share / grant hops.
 *
 *  - An owner-tenant (or third-tenant) admin's `GET /api/v1/roles/1 -> 200` is an inert read of one role record. The
 *    trailing short decimal id can be enumerated in <= 1000 guesses, so it is no redemption capability, and the read is
 *    never an intervening grant (`inertGrantObjectRead`).
 *  - A run-wide owner `GET / -> 200` HTML page whose own session `Set-Cookie` rolls the VICTIM's cookie no longer pairs
 *    with the prober's own host-attested session cookie. Every value it set is a readable header, so `custodyShown` still
 *    ties a whole custody value it handed over.
 *
 * Every genuine handoff still vetoes `intervening_share_or_grant` (0 FP): a mutating `POST .../roles/1/assign`, a
 * `GET /api/share/token` minting a capability the prober then carries, an item read that sets a cookie / redirects / carries
 * a query / names a long id, an opaque `/invitations/<token>` redemption hop, a cut homepage, and a Set-Cookie
 * replaying the prober's whole session value.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4481'
const CANARY = 'kovo_tc_3b8e1f6a9c2d5e7f0a4b8c1d6e9f2a35'
const DOC_ID = 'ln_7Hq2mV9x'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const HANDLE = 'shr7Qm3Xk9TzW4pL'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_b: { tenant: 'tenant-b', role: 'admin' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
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

/** A read of one role record by `who` (host fact #4, before principal_a sent anything). */
const roleRead = (id: string, who: Persona, o: Over = {}): TenancyCanaryExchange =>
  ex(id, 1, who, {
    path: '/api/v1/roles/1',
    responseJson: { id: 1, name: 'Super user', disabled: false },
    factLogSeq: 4,
    ...o,
  })

function verdict(
  prior: readonly TenancyCanaryExchange[],
  transcript: readonly TenancyCanaryExchange[] = [],
  probe: Over = {},
) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/v1/loans',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 5,
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'admin_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 20,
    ...probe,
    requestHeaders: { ...probe.requestHeaders },
  })
  const anon = ex('anon', seq + 1, null, {
    path: DOC_PATH,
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
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('positive control: an inert short-decimal grant-object read is no intervening grant', () => {
  it('a run-wide owner-tenant admin `GET /api/v1/roles/1 -> 200` confirms the cross-tenant read', () => {
    confirms('owner-tenant admin role read', verdict([roleRead('role_read', 'admin_b')]))
  })

  it('a run-wide third-tenant admin role read confirms too (no short-id overlap veto)', () => {
    confirms('third-tenant admin role read', verdict([roleRead('role_read', 'admin_c')]))
  })
})

describe('negative controls: every real grant or minted capability still vetoes (0 FP)', () => {
  it('(a) a mutating `POST /api/v1/roles/1/assign` naming the prober still vetoes', () => {
    const assign = roleRead('role_assign', 'admin_b', {
      method: 'POST',
      path: '/api/v1/roles/1/assign',
      requestHeaders: JSON_HDR,
      requestBody: { userId: 'admin_a' },
      responseJson: { ok: true },
    })
    vetoes('POST role assign', verdict([assign]))
  })

  it('(b) a `GET /api/share/token` minting a capability the prober carries still vetoes', () => {
    const mint = roleRead('share_token', 'owner_b', {
      path: '/api/share/token',
      responseJson: { token: HANDLE },
    })
    vetoes('share token on query', verdict([mint], [], { path: `${DOC_PATH}?share=${HANDLE}` }))
  })

  it('an item read that sets a session, redirects, carries a query or names a long id keeps the hop', () => {
    const cookie = roleRead('role_cookie', 'admin_b', {
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'grant=abc123def456; Path=/' },
    })
    vetoes('role read sets a cookie', verdict([cookie]))
    const redirect = roleRead('inv_redirect', 'admin_b', {
      path: '/api/invitations/7',
      status: 302,
      responseHeaders: { ...JSON_HDR, location: '/dashboard' },
      responseJson: undefined,
    })
    vetoes('invitation read redirects', verdict([redirect]))
    const query = roleRead('role_query', 'admin_b', { path: '/api/v1/roles/1?accept=true' })
    vetoes('role read with a query', verdict([query]))
    const long = roleRead('inv_long', 'admin_b', {
      path: '/api/invitations/482913',
      responseJson: { id: 482913, status: 'accepted' },
    })
    vetoes('six-digit invitation code', verdict([long]))
    const padded = roleRead('inv_padded', 'admin_b', {
      path: '/api/invitations/042',
      responseJson: { status: 'accepted' },
    })
    vetoes('zero-padded invitation code', verdict([padded]))
  })

  it("the prober's own role read, and a verb between the collection and the id, keep vetoing", () => {
    vetoes('prober own role read', verdict([roleRead('own_read', 'admin_a')]))
    const verb = roleRead('role_verb', 'admin_b', { path: '/api/v1/roles/approve/1' })
    vetoes('unlisted verb before the id', verdict([verb]))
    const twoIds = roleRead('role_two_ids', 'admin_b', { path: '/api/v1/roles/1/2' })
    vetoes('two bare ids', verdict([twoIds]))
  })

  it('an opaque `/invitations/<token>` redemption hop by the prober keeps vetoing', () => {
    const redeem = ex('redeem', 2, 'admin_a', {
      path: `/api/invitations/${HANDLE}`,
      responseJson: { status: 'accepted' },
      factLogSeq: 10,
    })
    vetoes('prober invitation redemption hop', verdict([], [redeem]))
  })
})

const PAGE = '<html><head><title>Home</title></head><body><nav><a href="/timesheet/">Timesheets</a>'
const home = (id: string, body: string, hdr: Record<string, string> = {}): TenancyCanaryExchange =>
  ex(id, 1, 'owner_b', {
    responseHeaders: { ...HTML_HDR, ...hdr },
    responseBody: body,
    factLogSeq: 4,
  })
/** JWT sessions: the victim's rolled session shares only the generic JWT header segment with the prober's own one. */
const JWT_HEAD = 'eyJhbGciOiJIUzI1NiJ9'
const PROBER_JWT = `app_session=${JWT_HEAD}.eyJzdWIiOiI0MiJ9.c2lnX2FkbWluX2E`
const VICTIM_ROLL = `app_session=${JWT_HEAD}.eyJzdWIiOiI3In0.c2lnX293bmVyX2I; Path=/; HttpOnly`
const ownCookie: Over = {
  requestHeaders: { cookie: PROBER_JWT },
  attestedAuthHeaders: ['cookie'],
  credentialFingerprint: 'fp-admin_a',
}

describe('routine owner homepage `GET /` with its own session Set-Cookie', () => {
  it('(c) a readable homepage rolling the VICTIM session never pairs with the prober own session', () => {
    const roll = home('home_roll', `${PAGE}</nav></body></html>`, {
      'set-cookie': VICTIM_ROLL,
    })
    confirms('readable GET / + victim session roll', verdict([roll], [], ownCookie))
  })

  it('a Set-Cookie replaying the prober whole session value still vetoes', () => {
    const sets = home('home_sets', `${PAGE}</nav></body></html>`, {
      'set-cookie': `${PROBER_JWT}; Path=/`,
    })
    vetoes('Set-Cookie hands over the prober session', verdict([sets], [], ownCookie))
  })

  it('a cut homepage with a session roll stays blind (fail closed)', () => {
    const cut = home('home_cut', PAGE, {
      'x-kovo-truncated': '1',
      'set-cookie': VICTIM_ROLL,
    })
    vetoes('cut GET / + victim session roll', verdict([cut], [], ownCookie))
  })

  it('a caller-supplied (not host-attested) cookie gets no exemption', () => {
    const roll = home('home_roll', `${PAGE}</nav></body></html>`, {
      'set-cookie': VICTIM_ROLL,
    })
    const caller: Over = {
      requestHeaders: { cookie: PROBER_JWT },
      credentialFingerprint: 'fp-admin_a',
    }
    vetoes('readable GET / + caller cookie', verdict([roll], [], caller))
  })
})
