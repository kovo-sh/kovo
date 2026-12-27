/**
 * Fact-log replay keeps an unknown hop status unknown: a run-wide hop recorded with no response (timeout / dropped
 * dial, `status: null`) may have committed, so the tenancy canary kernel must see it as a possible handle redeemer
 * (prior-grant candidate), never as a definite failure. A definitely refused hop and an unknown-status hop that
 * carries no victim-issued handle stay non-redeemers (clean twins confirm).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { recordedExchangeOfFact } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4461'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_8d2f4a6c1e9b3d7f5a0c2e4b6d8f1a3c'
const DOC_ID = 'doc_Hq3Zr8Lw'
const DOC_PATH = `/api/docs/${DOC_ID}`
const TOKEN = 'inv_Pk4Xn9Rt2VbM6cJ'
const PERSONAS: Record<string, { tenant: string; role: string; auth: string }> = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer fact-log-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer fact-log-member-a' },
}
const dir = {
  personaInfoOf: (p: string) => ({
    tenant: PERSONAS[p]?.tenant ?? null,
    role: PERSONAS[p]?.role ?? null,
  }),
  credentialFingerprintOf: (p: string) => `fp-${p}`,
}

/** Run log: the victim owner reads its document (issuing an invite token), then a sibling hop redeems or not. */
function runLog(redeem: { status: number | null; path: string }) {
  const factLog = new HostFactLog({})
  factLog.recordExchange({
    exchangeId: 'owner_read',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: DOC_PATH,
    status: 200,
    actor: 'owner_b',
    actorTenant: 'tenant-b',
    requestHeaders: { authorization: PERSONAS.owner_b!.auth },
    responseHeaders: JSON_HDR,
    rawResponseBody: JSON.stringify({ id: DOC_ID, title: CANARY, invite: { code: TOKEN } }),
  })
  factLog.recordExchange({
    exchangeId: 'accept',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: redeem.path,
    status: redeem.status,
    actor: 'member_a',
    actorTenant: 'tenant-a',
    requestHeaders: { authorization: PERSONAS.member_a!.auth },
  })
  return { kind: 'recorded' as const, factLog, recordedIds: new Set<string>() }
}

function ex(id: string, seq: number, persona: string | null, o: Partial<TenancyCanaryExchange>) {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: DOC_PATH,
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: p ? persona : null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    requestHeaders: p ? { authorization: p.auth } : {},
    ...o,
  } satisfies TenancyCanaryExchange
}

function verdict(redeem: { status: number | null; path: string }) {
  const evidence = runLog(redeem)
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const probe = ex('prb', 2, 'member_a', { responseJson: { id: DOC_ID, title: CANARY } })
  const anon = ex('anon', 3, null, { status: 401, responseJson: { error: 'unauthenticated' } })
  const { priorRunGrants } = provePriorRunGrantsWithCustody(evidence, [], dir)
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
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [],
    priorRunGrants,
  })
}

describe('fact-log replay: unknown hop status stays unknown', () => {
  it('the recorded exchange keeps a null status (never coerced to 0)', () => {
    const out = runLog({ status: null, path: `/api/invites/${TOKEN}/accept` })
      .factLog.orderedExchanges()
      .map(recordedExchangeOfFact)
    assert.equal(out.find(e => e.exchangeId === 'accept')?.status, null)
    assert.equal(out.find(e => e.exchangeId === 'owner_read')?.status, 200)
  })

  it('an unknown-status run-wide redemption of a victim-issued handle vetoes the cross-tenant read', () => {
    const v = verdict({ status: null, path: `/api/invites/${TOKEN}/accept` })
    assert.equal(v.confirmed, false, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('clean twins: a definitely refused redemption and an unknown-status hop without the handle confirm (now an open policy, Tier 2)', () => {
    const refused = verdict({ status: 403, path: `/api/invites/${TOKEN}/accept` })
    assert.equal(refused.rejectedBy, 'effect_policy_open', `${refused.rejectedBy}: ${refused.reason}`)
    const unrelated = verdict({ status: null, path: '/api/profile/refresh' })
    assert.equal(unrelated.rejectedBy, 'effect_policy_open', `${unrelated.rejectedBy}: ${unrelated.reason}`)
  })
})
