// @kernel
/**
 * QA P0 c60-0a3c5e5a90 (`nestedReadLinked` fail-open). DJ-RG S1 linked a nested grant-object read's short decimal route
 * id (`GET /api/v1/roles/4/permissions`) only as a WHOLE parsed scalar plus unparsed raw text, so a prober shown the
 * route id inside a JSON string href (`{"role_url":"/api/v1/roles/4"}`) no longer linked the read and the prior-grant
 * veto lifted. The shared prober-id sighting (`proberIdSighting`) now reads whole path segments / query parts of JSON
 * URL strings: the href hop keeps the veto; the prose / timestamp clean twin still confirms. Rung-1 (<1s, zero LLM)
 * through the real `evaluateTenancyCanary` entry point, plus the rejecting corpus pin
 * `r305-c60-0a3c5e5a90-prober-id-href-html-key-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4491'
const CANARY = 'kovo_tc_5e2a9c7d1b4f8e3a6c0d2b9f7a1e4c58'
const DOC_ID = 'ln_8Rt3Xq5M'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_b: { tenant: 'tenant-b', role: 'admin' },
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
    path: DOC_PATH,
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 20,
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
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
}

/** An owner-tenant admin (not the prober) reads the nested permissions of role `4`. */
const permsRead = ex('perms', 1, 'admin_b', {
  path: '/api/v1/roles/4/permissions',
  ...body({ role: 'auditor', permissions: ['read', 'export'] }),
  factLogSeq: 4,
})
/** Prober `/me` hops: the route id `4` only inside prose (clean twin) or as an href / link path segment (NC). */
const me = (id: string, o: Over): TenancyCanaryExchange =>
  ex(id, 1, 'admin_a', { path: '/api/v1/me', factLogSeq: 3, ...o })
const proberProse = me(
  'me_prose',
  body({ note: 'joined 4 days ago', seen: '2026-04-14T09:41:00Z' }),
)
const proberHref = me('me_href', body({ name: 'auditor-a', role_url: '/api/v1/roles/4' }))
const proberLink = me(
  'me_link',
  body({ name: 'auditor-a', _links: { role: { href: `${ORIGIN}/api/v1/roles/4` } } }),
)
const proberLeaf = me('me_leaf', body({ name: 'auditor-a', role_id: 4 }))

describe('nestedReadLinked: a route id shown inside a prober JSON href still links the nested grant read', () => {
  it('clean twin: a digit 4 only inside prober JSON prose / a timestamp still confirms', () => {
    confirms('prober prose', verdict([proberProse, permsRead]))
  })
  it('control: the route id as a whole JSON scalar leaf keeps the veto (harness reaches nestedReadLinked)', () => {
    confirms('leaf hop alone', verdict([proberLeaf]))
    vetoes('json scalar leaf', verdict([proberLeaf, permsRead]))
  })
  it('NC: the route id as a path segment of a prober JSON href string keeps the prior-grant veto', () => {
    confirms('href hop alone', verdict([proberHref]))
    vetoes('json href string', verdict([proberHref, permsRead]))
  })
  it('NC: the route id inside an absolute HAL-style link href keeps the prior-grant veto', () => {
    confirms('link hop alone', verdict([proberLink]))
    vetoes('json link href', verdict([proberLink, permsRead]))
  })
})

describe('corpus pin', () => {
  it('pins the rejecting prober-id href FP with its signature', () => {
    const id = 'r305-c60-0a3c5e5a90-prober-id-href-html-key-fp'
    const read = (dir: string) =>
      JSON.parse(readFileSync(join(import.meta.dirname, 'parity', dir, `${id}.json`), 'utf8')) as {
        readonly side?: string
        readonly expected?: { readonly confirmed: boolean }
        readonly signature?: string
      }
    const fp = read('corpus'),
      sig = read('pin-signatures')
    assert.deepEqual([fp.side, fp.expected?.confirmed], ['fp', false])
    assert.equal(sig.signature, 'tenancy_canary/intervening_share_or_grant')
  })
})
