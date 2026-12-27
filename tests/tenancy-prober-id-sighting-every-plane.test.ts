// @kernel
/**
 * c60-0a3c5e5a90 (QA 9263c4c18 proofs 2 + 4, one class): the prober-side id linkage of the run-wide grant exemptions read
 * only WHOLE parsed leaves, so (1) `nestedReadLinked` missed a route id inside a JSON string leaf (`role_url`
 * `/api/v1/roles/4`, a HAL `_links` `href`) and lifted the nested grant-object read veto, and (2) `freshSeat` missed a
 * prober id seen only in an HTML page or as a JSON object key and exempted the seat. Both now read one shared
 * `proberIdSighting` over every plane. Paired TPs keep confirming (JSON prose / timestamp digits, ids never carried).
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4492'
const CANARY = 'kovo_tc_3b7d1f5a9c2e4d6b8a0f1c3e5d7b9a46'
const DOC_ID = 'ln_8Rt3Wq6Z'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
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
const body = (json: unknown): Over => ({ responseJson: json, responseBody: JSON.stringify(json) })

function verdict(prior: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/v1/loans',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    ...body({ id: DOC_ID, description: CANARY }),
    factLogSeq: 5,
  })
  const prb = ex('prb', 2, 'admin_a', {
    path: DOC_PATH,
    ...body({ id: DOC_ID, description: CANARY }),
    factLogSeq: 20,
    ...probe,
  })
  const anon = ex('anon', 3, null, {
    path: DOC_PATH,
    status: 401,
    ...body({ error: 'authentication_required' }),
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

/** (1) An owner-tenant admin (not the prober) reads the nested permissions of role `4`. */
const permsRead = ex('perms', 1, 'admin_b', {
  path: '/api/v1/roles/4/permissions',
  ...body({ role: 'auditor', permissions: ['read', 'export'] }),
  factLogSeq: 4,
})
const probeWith = (extra: Record<string, unknown>): Over =>
  body({ id: DOC_ID, description: CANARY, ...extra })

describe('c60 (1): nested grant-object read links a route id inside a JSON string leaf', () => {
  it('paired TPs: no carrier, or the digit only in JSON prose / a timestamp, still confirms', () => {
    confirms('no carrier', verdict([permsRead]))
    confirms(
      'prose + timestamp',
      verdict([permsRead], probeWith({ note: 'edited 4 days ago', at: '2026-04-14T09:41:00Z' })),
    )
    confirms('other role url', verdict([permsRead], probeWith({ role_url: '/api/v1/roles/14' })))
  })
  it('clean twin: a role_url naming the read route id keeps the veto', () => {
    vetoes('role_url', verdict([permsRead], probeWith({ role_url: '/api/v1/roles/4' })))
  })
  it('clean twin: a HAL _links href naming the read route id keeps the veto', () => {
    const hal = { _links: { role: { href: `${ORIGIN}/api/v1/roles/4?embed=permissions` } } }
    vetoes('hal href', verdict([permsRead], probeWith(hal)))
  })
  it('clean twin: a percent-encoded path run naming the route id keeps the veto', () => {
    vetoes('encoded', verdict([permsRead], probeWith({ next: '/api/v1/roles%2F4' })))
  })
})

/** (2) An owner- / third-tenant admin provisions a fresh login whose body carries numeric `delegate_id: 731`. */
const seat = (persona: Persona) =>
  ex('seat', 1, persona, {
    method: 'POST',
    path: '/api/users',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { username: 'carol', email: 'carol@b.example', role: 'viewer', delegate_id: 731 },
    ...body({ id: 'usr_9Xk2Lm', username: 'carol', role: 'viewer' }),
    factLogSeq: 7,
  })
const proberMe = (o: Over) =>
  ex('me', 1, 'admin_a', {
    path: '/api/me',
    ...body({ username: 'alice', email: 'admin_a@a.example' }),
    factLogSeq: 3,
    ...o,
  })
const proberHtml = proberMe({
  path: '/account',
  responseHeaders: HTML_HDR,
  responseJson: undefined,
  responseBody: '<p>admin_a@a.example</p><span class="uid">User #731</span>',
})
const proberKey = proberMe(
  body({ username: 'alice', email: 'admin_a@a.example', memberships: { '731': 'self' } }),
)

describe('c60 (2): freshSeat vetoes a prober id seen in an HTML page or as a JSON key', () => {
  it('paired TPs: the id never on the prober side still confirms', () => {
    confirms('owner seat', verdict([proberMe({}), seat('admin_b')]))
    confirms('third seat', verdict([proberMe({}), seat('admin_c')]))
  })
  it('clean twins: the prober id only as a JSON object key keeps the veto', () => {
    vetoes('owner seat, json key', verdict([proberKey, seat('admin_b')]))
    vetoes('third seat, json key', verdict([proberKey, seat('admin_c')]))
  })
  it('clean twins: the prober id only in an HTML page keeps the veto', () => {
    vetoes('owner seat, html', verdict([proberMe({}), proberHtml, seat('admin_b')]))
    vetoes('third seat, html', verdict([proberMe({}), proberHtml, seat('admin_c')]))
  })
})
