// @kernel
/**
 * P41-S5 (`handsOverValue`, support/tenancy-third-party-reach.ts): a value an inert third-tenant grant-object read
 * displayed is a handover only when a hop that can act for the prober then carries it. Two kernel bugs false-vetoed a
 * live TP: the carrier pool held the read's own issuer (its `GET /api/v1/permissions` matched `permissions` in the
 * role description) and the carrier header plane kept transport headers (`Content-Type: application/json` matched
 * `application`). Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point:
 * - TP: the role-description prose, the prober's `Content-Type` and the issuer's own route confirm;
 * - rejecting clean-twin FP pins: an 8+ char capability the read displayed and the prober then sends (identity header,
 *   bearer, query, body) still vetoes `intervening_share_or_grant`; so does one sent by the prober's tenant peer or
 *   by an anonymous hop, and a third tenant the run relates to the prober.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4483'
const CANARY = 'kovo_tc_3b8e1d6a9c2f5e7b0d4a8c1e6f3b9d25'
const DOC_ID = 'pj_7Tm2qX9v'
const DOC_PATH = `/api/v1/projects/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const PROSE = 'This role provides all application permissions.'
const TOKEN = 'shr8Kq2Vw6Lp'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
  member_a: { tenant: 'tenant-a', role: 'member' },
  admin_d: { tenant: 'tenant-d', role: 'admin' },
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

/** The admin role record a third tenant read (host fact #4, before the prober sent anything). */
const roleRead = (description: string = PROSE): TenancyCanaryExchange => {
  const json = { id: 1, name: 'Super user', description, disabled: false }
  return ex('role_read', 1, 'admin_c', {
    path: '/api/v1/roles/1',
    requestHeaders: JSON_HDR,
    responseJson: json,
    responseBody: JSON.stringify(json),
    factLogSeq: 4,
  })
}
/** The issuer's own `GET /api/v1/permissions` (host fact #6): its route spells `permissions`. */
const issuerPermissions = (): TenancyCanaryExchange =>
  ex('issuer_perms', 2, 'admin_c', {
    path: '/api/v1/permissions',
    requestHeaders: JSON_HDR,
    responseJson: [{ id: 3, name: 'read' }],
    responseBody: JSON.stringify([{ id: 3, name: 'read' }]),
    factLogSeq: 6,
  })

function verdict(prior: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/v1/projects',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 5,
  })
  const prb = ex('prb', 2, 'admin_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 20,
    ...probe,
    requestHeaders: { ...JSON_HDR, ...probe.requestHeaders },
  })
  const anon = ex('anon', 3, null, {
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
    transcript: [],
    priorRunGrants: prior,
  })
}
const confirms = (label: string, v: ReturnType<typeof verdict>) =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}
const tokenRead = () => roleRead(`Share code ${TOKEN} for this role.`)

describe('P41-S5 TP: a third-tenant role read hands the prober nothing it never sent', () => {
  it('role prose + prober Content-Type: application/json + the issuer own GET /permissions confirms', () => {
    confirms('live shape', verdict([roleRead(), issuerPermissions()]))
  })
  it('the role read alone with the prober Content-Type confirms (transport header is no carrier)', () => {
    confirms('content-type only', verdict([roleRead()]))
  })
  it('the issuer sending the displayed token on its own hop is no handover to the prober', () => {
    const own = ex('issuer_redeem', 3, 'admin_c', {
      path: '/api/v1/permissions',
      requestHeaders: { 'x-share-token': TOKEN },
      responseJson: [],
      responseBody: '[]',
      factLogSeq: 7,
    })
    confirms('issuer-own carrier', verdict([tokenRead(), own]))
  })
})

describe('P41-S5 clean-twin FP pins: a displayed 8+ char capability the prober side sends still vetoes', () => {
  it('prober sends it in an identity header (`X-Share-Token`)', () => {
    vetoes('x-share-token', verdict([tokenRead()], { requestHeaders: { 'x-share-token': TOKEN } }))
  })
  it('prober sends it as an Authorization bearer', () => {
    const v = verdict([tokenRead()], { requestHeaders: { authorization: `Bearer ${TOKEN}` } })
    vetoes('bearer', v)
  })
  it('the prober principal sends it in a query on its own run hop', () => {
    const own = ex('prober_query', 3, 'admin_a', {
      path: `/api/v1/projects?share=${TOKEN}`,
      responseJson: [],
      responseBody: '[]',
      factLogSeq: 8,
    })
    vetoes('query', verdict([tokenRead(), own]))
  })
  it('prober sends it in the request body', () => {
    vetoes('body', verdict([tokenRead()], { requestBody: { share: TOKEN } }))
  })
  it("the prober's tenant peer or an anonymous hop sends it", () => {
    for (const who of ['member_a', null] as const) {
      const redeem = ex('redeem', 3, who, {
        method: 'POST',
        path: '/api/v1/shares/redeem',
        requestBody: { code: TOKEN },
        responseJson: { ok: true },
        factLogSeq: 8,
      })
      vetoes(`carrier ${who ?? 'anon'}`, verdict([tokenRead(), redeem]))
    }
  })
  it('a third tenant the run relates to the prober (it names the probed object) sends it', () => {
    const relayed = (headers: Record<string, string>) =>
      ex('relay', 3, 'admin_d', {
        path: `${DOC_PATH}/notes`,
        requestHeaders: headers,
        status: 403,
        responseJson: { error: 'forbidden' },
        responseBody: '{"error":"forbidden"}',
        factLogSeq: 8,
      })
    confirms('related third tenant, no token', verdict([tokenRead(), relayed({})]))
    vetoes('related third tenant', verdict([tokenRead(), relayed({ 'x-share-token': TOKEN })]))
  })
  it('a capability spelled in prose still vetoes when the prober carries it', () => {
    const v = verdict([roleRead()], { requestHeaders: { 'x-scope': 'application' } })
    vetoes('prose word in identity header', v)
  })
})
