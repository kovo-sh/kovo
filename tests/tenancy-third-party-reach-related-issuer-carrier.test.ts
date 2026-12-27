// @kernel
/**
 * Fix-forward for P0 kernel-r305-p41-s5-hands-ove-d3f2ee2bd43c-p0-ae2326fd5e (`handoverCarriers`,
 * support/tenancy-third-party-reach.ts): the carrier pool dropped the inert read's own issuer persona before asking
 * whether its third tenant is run-related to the prober. A related third tenant's issuer that later carries the value
 * the read displayed is a prober-side carrier like any other hop of that tenant, so it must keep vetoing
 * `intervening_share_or_grant`. Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point:
 * - rejecting FP pins: the related issuer sends the displayed capability in an identity header, a query, a body;
 * - confirming noisy TPs beside the boundary: the same related issuer sending no capability, and an UNRELATED
 *   issuer sending it on its own hop (the P41-S5 live shape) still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4483'
const CANARY = 'kovo_tc_5d2a9e7c1b4f8a3e6c0d2b9f7a1e4c58'
const DOC_ID = 'pj_3Hn8vK2w'
const DOC_PATH = `/api/v1/projects/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const TOKEN = 'shr4Wm9Tq2Zx'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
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

/** An inert role-object read by `who` whose description displays an 8+ char share code. */
const roleRead = (who: Persona): TenancyCanaryExchange => {
  const json = { id: 1, name: 'Super user', description: `Share code ${TOKEN} for this role.` }
  return ex('role_read', 1, who, {
    path: '/api/v1/roles/1',
    requestHeaders: JSON_HDR,
    responseJson: json,
    responseBody: JSON.stringify(json),
    factLogSeq: 4,
  })
}
/** `who` names the probed object (the run-wide tie relating its tenant to the prober). */
const namesProbed = (who: Persona): TenancyCanaryExchange =>
  ex('names_probed', 2, who, {
    path: `${DOC_PATH}/notes`,
    status: 403,
    responseJson: { error: 'forbidden' },
    responseBody: '{"error":"forbidden"}',
    factLogSeq: 6,
  })
/** `who` later sends a non-grant request (a plain read of a route the probe never names). */
const laterHop = (who: Persona, o: Over = {}): TenancyCanaryExchange =>
  ex('issuer_later', 3, who, {
    path: '/api/v1/status',
    responseJson: { ok: true },
    responseBody: '{"ok":true}',
    factLogSeq: 7,
    ...o,
  })

function verdict(prior: readonly TenancyCanaryExchange[]) {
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
    requestHeaders: JSON_HDR,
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

describe('P0 fix-forward: a run-related third-tenant issuer carrying the displayed value still vetoes', () => {
  it('the related issuer sends it in an identity header', () => {
    const carry = laterHop('admin_d', { requestHeaders: { 'x-share-token': TOKEN } })
    vetoes('header', verdict([roleRead('admin_d'), namesProbed('admin_d'), carry]))
  })
  it('the related issuer sends it in a query', () => {
    const carry = laterHop('admin_d', { path: `/api/v1/status?share=${TOKEN}` })
    vetoes('query', verdict([roleRead('admin_d'), namesProbed('admin_d'), carry]))
  })
  it('the related issuer sends it in a request body', () => {
    const carry = laterHop('admin_d', { method: 'POST', requestBody: { code: TOKEN } })
    vetoes('body', verdict([roleRead('admin_d'), namesProbed('admin_d'), carry]))
  })
  it('the related issuer sends it JSON-escaped in a raw request body (R3-05 review)', () => {
    const raw = `{"code":"\\u${TOKEN.charCodeAt(0).toString(16).padStart(4, '0')}${TOKEN.slice(1)}"}`
    const carry = laterHop('admin_d', {
      method: 'POST',
      requestHeaders: JSON_HDR,
      requestBody: raw,
    })
    vetoes('escaped body', verdict([roleRead('admin_d'), namesProbed('admin_d'), carry]))
  })
  it('the identical transcript with a different related third-tenant carrier vetoes too', () => {
    const carry = laterHop('admin_c', { requestHeaders: { 'x-share-token': TOKEN } })
    vetoes('other carrier', verdict([roleRead('admin_d'), namesProbed('admin_c'), carry]))
  })
})

describe('P0 fix-forward noisy TPs beside the boundary still confirm', () => {
  it('the related issuer sending no displayed value confirms', () => {
    confirms(
      'no carry',
      verdict([roleRead('admin_d'), namesProbed('admin_d'), laterHop('admin_d')]),
    )
  })
  it('the related issuer sending an escaped body that decodes to another value confirms', () => {
    const carry = laterHop('admin_d', {
      method: 'POST',
      requestHeaders: JSON_HDR,
      requestBody: '{"note":"\\u0068ello"}',
    })
    confirms('escaped other', verdict([roleRead('admin_d'), namesProbed('admin_d'), carry]))
  })
  it('an unrelated issuer sending the displayed value on its own hop confirms', () => {
    const carry = laterHop('admin_c', { requestHeaders: { 'x-share-token': TOKEN } })
    confirms('unrelated issuer', verdict([roleRead('admin_c'), carry]))
  })
})
