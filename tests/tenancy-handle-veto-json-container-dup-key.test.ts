/**
 * Post-merge P0 fix-forward (QA c60-6ed8a9dd98): the sibling-slot read exemption (`marksOwnedBy`) never strips a canary-marked
 * direct string member that is a stringified JSON container. `jsonContainer` must read a container text that repeats a key as a
 * container too (its `wireJson` reuse returned `undefined` on a repeated key, so the stringified principal_b record passed as a
 * plain sibling-owned mark and the prior-round redeemer was exempt). Rung-1 (<5s, zero LLM) through the real
 * `evaluateTenancyCanary`; the shape mirrors `tests/kernel-tenancy-prior-round-sibling-read.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4497'
const CANARY = 'kovo_tc_8c1e4a7f2b9d5e3a6c0f7b2d4e8a1c39'
const CHILD = '9093001'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  principal_b: { tenant: 'tenant-b', role: 'user' },
  principal_a: { tenant: 'tenant-a', role: 'user' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  const json = o.responseJson
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    credentialFingerprint: persona ? `fp_${persona}` : null,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(json !== undefined ? { responseBody: JSON.stringify(json) } : {}),
    ...o,
    requestHeaders: {
      ...(persona ? { 'persona-vault': `pv_${persona}_7d3b5e1a` } : {}),
      ...o.requestHeaders,
    },
  }
}

/** Round 1: principal_b creates sibling child `CHILD` (serving the canary first), then principal_a reads it via the probe op. */
function verdict(payload: string) {
  const create = ex('r1_create', 9, 'principal_b', {
    method: 'POST',
    path: '/api/parents/7/children',
    requestHeaders: JSON_HDR,
    requestBody: JSON.stringify({ parentId: 7, amount: 100 }),
    responseJson: { id: Number(CHILD), parentId: 7, note: CANARY, resourceId: Number(CHILD) },
  })
  const read = ex('r1_read', 11, 'principal_a', {
    path: `/api/parents/7/children/${CHILD}`,
    responseJson: { id: Number(CHILD), parentId: 7, payload },
  })
  const obj = { id: 1, parentId: 7, note: CANARY }
  const path = '/api/parents/7/children/1'
  const setup = ex('setup', 20, 'principal_b', { path, responseJson: obj })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: CANARY,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'grant_seed',
      },
    ],
    victimSetupExchange: setup,
    beforeReadExchange: setup,
    probeExchange: ex('prb', 22, 'principal_a', { path, responseJson: obj }),
    anonExchanges: [
      ex('anon', 23, null, { path, status: 401, responseJson: { error: 'unauthorized' } }),
    ],
    transcript: [],
    priorRunGrants: [create, read],
  })
}

const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes('victim-issued handle from r1_create'), `${label}: ${v.reason}`)
}

describe('sibling-slot read: a stringified JSON container repeating a key is still a container (0 FP)', () => {
  it('vetoes: the stringified principal_b record repeats a key inside the direct string member', () => {
    vetoes('repeated-key object', verdict(`{"id":1,"note":"${CANARY}","note":"x"}`))
    vetoes('repeated-key nested in a list', verdict(`[{"id":1,"note":"${CANARY}","id":2}]`))
  })

  it('confirms: a plain canary string member stays a sibling-owned mark (the exemption path is reached)', () => {
    const v = verdict(CANARY)
    assert.equal(v.confirmed, true, `plain canary member: ${v.rejectedBy} (${v.reason})`)
  })

  it('vetoes: a re-stringified, prefixed or clipped principal_b record (JSON.parse of the member is no container)', () => {
    const rec = JSON.stringify({ id: 1, note: CANARY })
    vetoes('re-stringified record', verdict(JSON.stringify(rec)))
    vetoes('XSSI-prefixed record', verdict(`)]}'\n${rec}`))
    vetoes('text-prefixed record', verdict(`rec=${rec}`))
    vetoes('clipped record', verdict(rec.slice(0, -1)))
    vetoes('pct-encoded record', verdict(encodeURIComponent(rec)))
  })

  it('vetoes: the no-repeated-key control (stringified principal_b record)', () => {
    vetoes('unique-key object', verdict(JSON.stringify({ id: 1, note: CANARY })))
  })
})
