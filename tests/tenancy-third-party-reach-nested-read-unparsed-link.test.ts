// @kernel
/**
 * pmr-8f2580029e5e (R3-05 P0 fix-forward): DJ-RG S1 links a nested grant-object read's short decimal route id
 * (`GET /api/v1/roles/4/permissions`) to the prober side only as a WHOLE parsed scalar, so a digit inside a JSON
 * string's prose or timestamp no longer vetoes. Evidence the sides never parse into scalars must still link by bounded
 * text: a query KEY (`grants[4]=on`), a JSON object KEY (`{"4": ...}`), a non-JSON request body and a non-JSON response.
 * Each negative control here confirmed (dropped the prior-grant veto) before the fix. Rung-1 (<1s, zero LLM) through
 * the real `evaluateTenancyCanary` entry point, plus the rejecting corpus pin
 * `r305-nested-grant-read-unparsed-link-8f2580029e5e-fp`.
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
const TEXT_HDR = { 'content-type': 'text/plain' }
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
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

/** An owner-tenant admin (not the prober) reads the nested permissions of role `4`. */
const permsRead = ex('perms', 1, 'admin_b', {
  path: '/api/v1/roles/4/permissions',
  ...body({ role: 'auditor', permissions: ['read', 'export'] }),
  factLogSeq: 4,
})
/** Prober `/me` hops: the route id `4` only inside JSON prose / a timestamp (paired TP) or on an unparsed plane (NCs). */
const me = (id: string, o: Over): TenancyCanaryExchange =>
  ex(id, 1, 'admin_a', { path: '/api/v1/me', factLogSeq: 3, ...o })
const proberProse = me(
  'me_prose',
  body({ note: 'joined 4 days ago', seen: '2026-04-14T09:41:00Z' }),
)
const proberQueryKey = me('me_qkey', {
  path: '/api/v1/me?grants[4]=on',
  ...body({ name: 'auditor-a' }),
})
const proberJsonKey = me('me_jkey', body({ name: 'auditor-a', roles: { '4': 'auditor' } }))
const proberTextResponse = me('me_text', {
  responseHeaders: TEXT_HDR,
  responseBody: 'auditor-a holds role [4]',
})
const proberTextRequest = me('me_body', {
  method: 'POST',
  path: '/api/v1/me/preview',
  requestHeaders: TEXT_HDR,
  requestBody: 'preview role [4]',
  ...body({ ok: true }),
})
/** R3-05 review: a duplicate-key response whose shadowed value carries the id (parsed `responseJson` keeps the other). */
const proberDupKeyResponse = me('me_dup', {
  responseJson: { name: 'auditor-a', role: 9 },
  responseBody: '{"name":"auditor-a","role":4,"role":9}',
})

describe('pmr-8f2580029e5e: a nested grant-object read still links its id through unparsed evidence', () => {
  it('paired TP: a digit 4 only inside prober JSON prose / a timestamp still confirms (DJ-RG S1)', () => {
    confirms('prober prose', verdict([proberProse, permsRead]))
  })
  it('NC: the route id in a prober query key keeps the prior-grant veto', () => {
    confirms('query-key hop alone', verdict([proberQueryKey]))
    vetoes('query key', verdict([proberQueryKey, permsRead]))
  })
  it('NC: the route id as a prober JSON object key keeps the prior-grant veto', () => {
    confirms('json-key hop alone', verdict([proberJsonKey]))
    vetoes('json object key', verdict([proberJsonKey, permsRead]))
  })
  it('NC: the route id in a prober non-JSON response keeps the prior-grant veto', () => {
    confirms('text-response hop alone', verdict([proberTextResponse]))
    vetoes('non-JSON response', verdict([proberTextResponse, permsRead]))
  })
  it('NC: the route id in a prober non-JSON request body keeps the prior-grant veto', () => {
    confirms('text-body hop alone', verdict([proberTextRequest]))
    vetoes('non-JSON request body', verdict([proberTextRequest, permsRead]))
  })
  it('NC: the route id shadowed by a duplicate key in a prober JSON response keeps the prior-grant veto', () => {
    confirms('duplicate-key hop alone', verdict([proberDupKeyResponse]))
    vetoes('duplicate-key response', verdict([proberDupKeyResponse, permsRead]))
  })
})
