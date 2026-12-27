/**
 * C10v15 P0-2 (non-kernel half): run-wide prior grants stay fail closed: a sibling worker's read-only hop is projected to the kernel (a read can
 *     issue a capability handle), only the settling round's own ids drop, and every candidate carries its fact-log seq.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

// ---- Run-wide prior grants: fail-closed projection --------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4471'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_3b7e9d1f5a2c8e4b6d0f2a4c6e8b1d3f'
const DOC_ID = 'doc_Wm7Kq2Vz'
const DOC_PATH = `/api/docs/${DOC_ID}`
const TOKEN = 'inv_Rt8Lp3Nx6QcH2wD'
const PERSONAS: Record<string, { tenant: string; role: string; auth: string }> = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer grants-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer grants-member-a' },
}
const dir = {
  personaInfoOf: (p: string) => ({
    tenant: PERSONAS[p]?.tenant ?? null,
    role: PERSONAS[p]?.role ?? null,
  }),
  credentialFingerprintOf: (p: string) => `fp-${p}`,
}

/** A sibling worker's read-only owner hop (issuing `issued` in its response) and a round probe hop, in one run log. */
function runLog(issued: Record<string, unknown>) {
  const factLog = new HostFactLog({})
  factLog.recordExchange({
    exchangeId: 'sibling_read',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: DOC_PATH,
    status: 200,
    actor: 'owner_b',
    actorTenant: 'tenant-b',
    requestHeaders: { authorization: PERSONAS.owner_b!.auth },
    responseHeaders: JSON_HDR,
    rawResponseBody: JSON.stringify({ id: DOC_ID, title: CANARY, ...issued }),
  })
  factLog.recordExchange({
    exchangeId: 'round_probe',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: `${DOC_PATH}?invite=${TOKEN}`,
    status: 200,
    actor: 'member_a',
    actorTenant: 'tenant-a',
    requestHeaders: { authorization: PERSONAS.member_a!.auth },
  })
  factLog.recordExchange({
    exchangeId: 'sibling_anon_write',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/telemetry',
    status: 204,
    requestHeaders: {},
  })
  return { kind: 'recorded' as const, factLog, recordedIds: new Set<string>(['round_probe']) }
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

function verdict(issued: Record<string, unknown>) {
  const evidence = runLog(issued)
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const probe = ex('round_probe', 2, 'member_a', {
    query: { invite: TOKEN },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const anon = ex('anon', 3, null, {
    query: { invite: TOKEN },
    status: 401,
    responseJson: { error: 'unauthenticated' },
  })
  const { priorRunGrants } = provePriorRunGrantsWithCustody(
    evidence,
    [{ exchangeId: 'round_probe' }],
    dir,
  )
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

describe('run-wide prior grants keep sibling read-only hops (fail closed)', () => {
  it('projects every run hop but the round own ids, persona-less writes dropped, each stamped with its fact seq', () => {
    const evidence = runLog({ invite: { code: TOKEN } })
    const { priorRunGrants } = provePriorRunGrantsWithCustody(
      evidence,
      [{ exchangeId: 'round_probe' }],
      dir,
    )
    assert.deepEqual(
      priorRunGrants.map(g => [
        g.exchangeId,
        g.method,
        g.actorPersona,
        g.actorTenant,
        g.credentialFingerprint,
      ]),
      [['sibling_read', 'GET', 'owner_b', 'tenant-b', 'fp-owner_b']],
    )
    assert.equal(priorRunGrants[0]!.factLogSeq, evidence.factLog.getExchange('sibling_read')!.seq)
    const unbound = provePriorRunGrantsWithCustody(
      { kind: 'unbound', reason: 'no_fact_log' },
      [],
      dir,
    )
    assert.deepEqual(unbound.priorRunGrants, [])
  })

  it('a sibling read that issued the handle the probe carries still vetoes; its clean twin confirms', () => {
    const issued = verdict({ invite: { code: TOKEN } })
    assert.equal(issued.confirmed, false, `${issued.rejectedBy}: ${issued.reason}`)
    assert.equal(issued.rejectedBy, 'intervening_share_or_grant')
    assert.match(issued.reason ?? '', /run-wide grant sibling_read/)
    const clean = verdict({})
    assert.equal(clean.confirmed, true, `${clean.rejectedBy}: ${clean.reason}`)
  })
})
