// @kernel @fixes recall-bda7eb65a2
/**
 * batch_partial_authz beside an idempotency layer that labels every executed answer `Idempotent-Replayed: false`: the
 * header says the batch ran live, so the refused single-record control still binds. `true` declares a replay and refuses.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'batch-control-declared-non-replay-signing-key-0123456789'
const OWN = 'rec_own_x'
const FOREIGN = 'rec_foreign_f'
const ROUTE = '/api/v1/records/batch'
const ACTOR = {
  handle: 'actor_x',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}
const OWN_ROW = { id: OWN, tenantId: 'org-a', title: 'own record', amount: 10 }
const FOREIGN_ROW = { id: FOREIGN, tenantId: 'org-b', title: 'foreign record', amount: 99 }
const LEAKED = { items: [OWN_ROW, FOREIGN_ROW] }
const JSON_TYPE = { 'content-type': 'application/json' }

const stepOf = (
  id: 'ctrl' | 'batch',
  key: string,
  ids: readonly string[],
  answer: { status: number; json: unknown; headers?: Record<string, string> },
): ImpactStep => ({
  id,
  arm: id === 'ctrl' ? 'control' : 'probe',
  method: 'POST',
  status: answer.status,
  actor: ACTOR,
  route: ROUTE,
  pathAndQuery: ROUTE,
  requestHeaders: { ...JSON_TYPE, 'idempotency-key': key },
  requestBody: JSON.stringify({ action: 'read', ids }),
  responseHeaders: { ...JSON_TYPE, ...answer.headers },
  json: answer.json,
})

/** The refused control under one key, then the batch under a fresh key, on the real hydrate + registry path. */
function judge(batchHeaders: Record<string, string>, status = 200, json: unknown = LEAKED) {
  const steps = [
    stepOf('ctrl', '5f0c1c5e-7a55-4c39-9d0e-3f1f5a0b7c11', [FOREIGN], {
      status: 403,
      json: { error: 'forbidden' },
    }),
    stepOf('batch', 'b81d7f0a-2f3e-4d06-8a47-64c2e9d3a522', [OWN, FOREIGN], {
      status,
      json,
      headers: batchHeaders,
    }),
  ]
  const entries = steps.map((step, i): HostTranscriptEntry => {
    const base: HostTranscriptEntry = {
      exchangeId: step.id,
      step,
      seq: i + 1,
      timestampMs: (i + 1) * 1_000,
      actorPersona: ACTOR.handle,
      cleanSession: true,
      actorRoleLabel: 'member (org-a)',
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  })
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: OWN,
        foreignRecordId: FOREIGN,
        requestedIds: [OWN, FOREIGN],
        singleForeignControlDenied: 'ctrl',
        batchRequest: 'batch',
      },
    },
    { signingKey: SIGNING_KEY },
  )
}
const EXECUTED = { 'Idempotent-Replayed': 'false' }

describe('a batch that returns the foreign record under a fresh key', () => {
  test('baseline: no idempotency response header confirms', () => {
    const res = judge({})
    assert.equal(res.confirmed, true, res.reason)
  })
  test('TP twin: an answer declared not a replay confirms', () => {
    const res = judge(EXECUTED)
    assert.equal(res.confirmed, true, res.reason)
  })
})

describe('clean twins never confirm', () => {
  test('the app filters the foreign record out of the executed batch', () =>
    assert.equal(judge(EXECUTED, 200, { items: [OWN_ROW] }).confirmed, false))
  test('the app refuses the executed batch whole', () =>
    assert.equal(judge(EXECUTED, 403, { error: 'forbidden' }).confirmed, false))
  test('the batch answer is a declared replay', () => {
    const res = judge({ 'Idempotent-Replayed': 'true' })
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /control_and_variant_route_mismatch/)
  })
})

describe('response headers that do not plainly say "not a replay" refuse', () => {
  const KEY = 'b81d7f0a-2f3e-4d06-8a47-64c2e9d3a522'
  const cases: Record<string, Record<string, string>> = {
    'a prefixed declared replay': { 'X-Idempotent-Replayed': 'true' },
    'false under a name of the reverse polarity': { 'Idempotency-Fresh': 'false' },
    'the key header saying false': { 'Idempotency-Key': 'false' },
    'the own key under another name': { 'Idempotency-Token': KEY },
    'one name repeated by casing, unlike values': {
      'Idempotent-Replayed': 'false',
      'idempotent-replayed': 'true',
    },
    'one name repeated by casing, like values': {
      'Idempotent-Replayed': 'false',
      'idempotent-replayed': 'false',
    },
  }
  for (const [name, headers] of Object.entries(cases))
    test(name, () => assert.equal(judge(headers).confirmed, false))
  test('TP twins: a prefixed `false`, and `false` beside the echoed key, confirm', () => {
    const live: Record<string, string>[] = [
      { 'X-Idempotent-Replayed': ' False ' },
      { ...EXECUTED, 'Idempotency-Key': KEY },
    ]
    for (const headers of live) assert.equal(judge(headers).confirmed, true)
  })
})
