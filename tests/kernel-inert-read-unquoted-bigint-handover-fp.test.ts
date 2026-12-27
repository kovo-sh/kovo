/**
 * QA structural P1 (lossy identity keys, `c60-53a02e2513`): the `inertGrantObjectRead` handover gate reads every JSON
 * leaf as it crossed the wire. An inert-shaped grant-object read (`GET /api/v1/memberships/1 -> 200`) whose body hands
 * over an UNQUOTED integer invite code past 2^53 (`"inviteCode":12345678901234567890123`) used to be read through the
 * `JSON.parse` double (`1.2345678901234568e+22`), so the code the prober then carries in `x-invite-code` never matched
 * and the third-party veto was dropped. The wire spelling now counts, so the handover still vetoes.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point; the clean twin (code never carried)
 * still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4483'
const CANARY = 'kovo_tc_3e7a1c9d5b2f8e4a6c0d1b3f5a7e9c28'
const DOC_ID = 'ln_7Qm2vX9k'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const CODE = '12345678901234567890123'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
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

/** A third-tenant inert-shaped membership read whose raw body carries `wire` (parsed view alongside, as the host seals). */
const memberRead = (wire: string): TenancyCanaryExchange =>
  ex('member_read', 1, 'admin_c', {
    path: '/api/v1/memberships/1',
    responseBody: wire,
    responseJson: JSON.parse(wire),
    factLogSeq: 4,
  })

function verdict(read: TenancyCanaryExchange, probeHeaders: Record<string, string>) {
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
    priorRunGrants: [read],
  })
}

const BIGINT_BODY = `{"id":1,"inviteCode":${CODE}}`

describe('an inert read handing over an unquoted bigint code still vetoes (wire spelling, not the double)', () => {
  it('the parsed double really loses the code (fixture sanity)', () => {
    assert.notEqual(String(JSON.parse(BIGINT_BODY).inviteCode), CODE)
  })

  it('unquoted bigint body code carried in `x-invite-code` vetoes', () => {
    const v = verdict(memberRead(BIGINT_BODY), { 'x-invite-code': CODE })
    assert.equal(v.confirmed, false, 'confirmed')
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('a nested unquoted bigint code carried in a header vetoes', () => {
    const v = verdict(memberRead(`{"id":1,"invite":{"code":${CODE}}}`), { 'x-invite-code': CODE })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})

describe('clean twin: the same bigint read the prober never carries still confirms', () => {
  it('no carried code -> confirmed (now an open policy, Tier 2)', () => {
    const v = verdict(memberRead(BIGINT_BODY), {})
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} (${v.reason})`)
  })
})
