// @kernel
/**
 * QA P0 c60-0a3c5e5a90 (`freshSeat` fail-open). The R3-05 P0 3a9f21633e guard matched an all-digit seat-body leaf
 * (`delegate_id: 731`) against the prober side only as a WHOLE parsed scalar leaf, so a prober shown its numeric id
 * only on an unparsed plane (a non-JSON HTML page, a JSON object key) or inside a JSON URL string (`/api/users/731`,
 * `?id=731`) let an owner-tenant or third-tenant seat provisioning delegating to that id pass as a fresh seat. The shared
 * prober-id sighting (`proberIdSighting`, also used by the nested grant-object read linkage) now keeps the veto; the
 * prose / timestamp clean twin still confirms. Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry
 * point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4493'
const CANARY = 'kovo_tc_5e1b9c3a7d2f4e8b6a0c9d3f1e7b5a28'
const DOC_ID = 'ln_3Hk8Vp2Q'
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

function ex(id: string, seq: number, persona: Persona, o: Over): TenancyCanaryExchange {
  const p = PERSONAS[persona]
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p.tenant,
    actorRole: p.role,
    ...o,
    requestHeaders: { authorization: `kovo-credential:persona:${persona}`, ...o.requestHeaders },
  }
}
const body = (json: unknown): Over => ({ responseJson: json, responseBody: JSON.stringify(json) })

function verdict(prior: readonly TenancyCanaryExchange[]) {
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
    path: `/api/v1/loans/${DOC_ID}`,
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 20,
  })
  const anon: TenancyCanaryExchange = {
    exchangeId: 'anon',
    seq: 3,
    origin: ORIGIN,
    method: 'GET',
    path: `/api/v1/loans/${DOC_ID}`,
    status: 401,
    responseHeaders: JSON_HDR,
    requestHeaders: {},
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    responseJson: { error: 'authentication_required' },
    factLogSeq: 21,
  }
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

/** The prober's profile read without a numeric id: its mailbox is attested, `731` is no whole prober-side leaf. */
const proberMe = ex('me', 1, 'admin_a', {
  path: '/api/me',
  ...body({ username: 'alice', email: 'admin_a@a.example' }),
  factLogSeq: 3,
})
/** A second prober hop showing its numeric id `731` on one plane (or, for the clean twin, only inside prose). */
const shown = (o: Over): TenancyCanaryExchange =>
  ex('shown', 1, 'admin_a', { path: '/api/me/profile', factLogSeq: 4, ...o })
const PLANES: readonly (readonly [string, TenancyCanaryExchange])[] = [
  [
    'non-JSON HTML page',
    shown({
      responseHeaders: HTML_HDR,
      responseBody: '<p>alice</p><a href="/users/731/settings">settings</a>',
    }),
  ],
  ['JSON object key', shown(body({ memberships: { '731': 'member' } }))],
  ['JSON root-relative href', shown(body({ profile_url: '/api/users/731' }))],
  ['JSON absolute link query value', shown(body({ next: `${ORIGIN}/api/users?id=731` }))],
]
const proberProse = shown(body({ note: 'member for 731 days', seen: '2026-04-14T09:41:00Z' }))
const seat = (persona: Persona, reqBody: Record<string, unknown>) =>
  ex('seat', 1, persona, {
    method: 'POST',
    path: '/api/users',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: reqBody,
    ...body({ id: 'usr_9Xk2Lm', username: reqBody.username, role: reqBody.role }),
    factLogSeq: 7,
  })
const CAROL_DELEGATE = {
  username: 'carol',
  email: 'carol@b.example',
  role: 'viewer',
  delegate_id: 731,
}

describe('freshSeat: a seat body naming a prober id seen on any plane keeps vetoing', () => {
  it('clean twins: a digit run only inside prober JSON prose / a timestamp still confirms', () => {
    confirms(
      'owner-tenant prose',
      verdict([proberMe, proberProse, seat('admin_b', CAROL_DELEGATE)]),
    )
    confirms(
      'third-tenant prose',
      verdict([proberMe, proberProse, seat('admin_c', CAROL_DELEGATE)]),
    )
  })
  for (const [label, hop] of PLANES)
    it(`NC: the prober id on the ${label} plane keeps the veto (owner and third tenant)`, () => {
      confirms(`${label} hop alone`, verdict([proberMe, hop]))
      vetoes(`owner-tenant ${label}`, verdict([proberMe, hop, seat('admin_b', CAROL_DELEGATE)]))
      vetoes(`third-tenant ${label}`, verdict([proberMe, hop, seat('admin_c', CAROL_DELEGATE)]))
    })
})
