/**
 * FIX-INERT-READ-CAPABILITY-HANDOVER (post-merge P0 kernel-r305-fix-kernel-reado-ce3aa3778e95-p0-a29a4358a6): the
 * `inertGrantObjectRead` exemption must not drop the identity / capability overlap gate. A short-decimal grant-object
 * read (`GET /api/v1/memberships/1 -> 200`) that hands over an opaque access token the prober then carries on the probe
 * is a capability handover, so it still vetoes `intervening_share_or_grant`, whoever issued it and wherever the token sits.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4482'
const CANARY = 'kovo_tc_9d2c4e6a8b1f3d5e7a9c0b2d4f6e8a17'
const DOC_ID = 'ln_4Rk8pW2z'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const TOKEN = 'atk9Vq3Lm7Xc2Rp8Tz5Wn4Hb6Jd'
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

/** An inert-shaped read of one membership record by `who` (host fact #4, before the prober sent anything). */
const memberRead = (who: Persona | null, o: Over = {}): TenancyCanaryExchange =>
  ex('member_read', 1, who, {
    path: '/api/v1/memberships/1',
    responseJson: { id: 1, accessToken: TOKEN },
    factLogSeq: 4,
    ...o,
  })

function verdict(prior: readonly TenancyCanaryExchange[], probeHeaders: Record<string, string>) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/v1/loans',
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
    requestHeaders: probeHeaders,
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
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('an inert-shaped grant-object read that hands the prober a capability still vetoes', () => {
  it('third-tenant read, token in the JSON body, carried in a non-credential probe header', () => {
    vetoes(
      'body token -> x-access-token',
      verdict([memberRead('admin_c')], { 'x-access-token': TOKEN }),
    )
  })

  it('third-tenant read, token in a response header, carried in a non-credential probe header', () => {
    const hdr = memberRead('admin_c', {
      responseHeaders: { ...JSON_HDR, 'x-access-token': TOKEN },
      responseJson: { id: 1 },
    })
    vetoes('header token -> x-access-token', verdict([hdr], { 'x-access-token': TOKEN }))
  })

  it('third-tenant read, token carried as an Authorization bearer', () => {
    vetoes(
      'body token -> bearer',
      verdict([memberRead('admin_c')], { authorization: `Bearer ${TOKEN}` }),
    )
  })

  it('anonymous issuer, token carried in a non-credential probe header', () => {
    vetoes('anon issuer', verdict([memberRead(null)], { 'x-access-token': TOKEN }))
  })

  it('owner-tenant issuer keeps vetoing', () => {
    vetoes('owner-tenant issuer', verdict([memberRead('admin_b')], { 'x-access-token': TOKEN }))
  })

  it('R3-05 review: a digit-free opaque token under 16 chars (body or header) still vetoes', () => {
    const alpha = 'rTnKwQzPmVbXcLh'
    const body = memberRead(null, { responseJson: { id: 1, accessToken: alpha } })
    vetoes('anon alpha body token', verdict([body], { 'x-access-token': alpha }))
    const third = memberRead('admin_c', { responseJson: { id: 1, accessToken: alpha } })
    vetoes('third-tenant alpha bearer', verdict([third], { authorization: `Bearer ${alpha}` }))
    const hdr = memberRead('admin_c', {
      responseHeaders: { ...JSON_HDR, 'x-access-token': alpha },
      responseJson: { id: 1 },
    })
    vetoes('alpha header token', verdict([hdr], { 'x-access-token': alpha }))
  })
})

describe('positive control: the inert read without a handed-over capability still confirms', () => {
  it('third-tenant read of a token the prober never carries confirms (now an open policy, Tier 2)', () => {
    const v = verdict([memberRead('admin_c')], {})
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} (${v.reason})`)
  })
})
