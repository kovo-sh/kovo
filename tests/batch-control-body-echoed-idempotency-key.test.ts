// @kernel @fixes recall-5452f9586a
/**
 * batch_partial_authz beside an API that reports idempotency in its JSON answer: a member that echoes the request's own
 * fresh key, or is null, declares no replay, so the refused single-record control still binds. A member that says the
 * answer was replayed, or names a key the request did not send, still refuses.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'batch-control-body-echoed-idempotency-key-signing-key-0123456789'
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
const K1 = '5f0c1c5e-7a55-4c39-9d0e-3f1f5a0b7c11'
const K2 = 'b81d7f0a-2f3e-4d06-8a47-64c2e9d3a522'
const KEY = 'idempotency-key'
const JSON_TYPE = { 'content-type': 'application/json' }

const stepOf = (id: string, ids: readonly string[], key: string, json: unknown) => ({
  id,
  arm: id === 'ctrl' ? ('control' as const) : ('probe' as const),
  method: 'POST',
  status: id === 'ctrl' ? 403 : 200,
  actor: ACTOR,
  route: ROUTE,
  pathAndQuery: ROUTE,
  requestHeaders: { ...JSON_TYPE, [KEY]: key },
  requestBody: JSON.stringify({ action: 'read', ids }),
  responseHeaders: JSON_TYPE,
  json,
})

/** The refused control under K1, then the batch under K2 answering `answer`, on the real hydrate + registry path. */
function judge(answer: Record<string, unknown>, key = K2, header = 'idempotency-key') {
  const steps = [
    stepOf('ctrl', [FOREIGN], header === 'idempotency-key' ? K1 : key, { error: 'forbidden' }),
    stepOf('batch', [OWN, FOREIGN], key, answer),
  ].map(s => ({ ...s, requestHeaders: { ...JSON_TYPE, [header]: s.requestHeaders[KEY]! } }))
  const entries = steps.map((step: ImpactStep, i): HostTranscriptEntry => {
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
const LEAKED = { items: [OWN_ROW, FOREIGN_ROW] }
const ENFORCED = { items: [OWN_ROW] }

const undeclared: Record<string, Record<string, unknown>> = {
  'no idempotency member (baseline)': {},
  'idempotent_replay is false (baseline)': { idempotent_replay: false },
  "the request's own key echoed": { idempotency_key: K2 },
  'idempotent_replay is null': { idempotent_replay: null },
  'a sibling flag that says it is no replay': { idempotency_key: K2, replayed: false },
}

describe('a leaking batch whose JSON answer declares no replay confirms', () => {
  for (const [name, member] of Object.entries(undeclared))
    test(name, () => {
      const res = judge({ ...LEAKED, ...member })
      assert.equal(res.confirmed, true, res.reason)
    })
})

describe('clean twin: a batch that leaves the foreign record out never confirms', () => {
  for (const [name, member] of Object.entries(undeclared))
    test(name, () => assert.equal(judge({ ...ENFORCED, ...member }).confirmed, false))
})

describe('a JSON answer that may be a replay refuses', () => {
  const declared: Record<string, Record<string, unknown>> = {
    'idempotent_replay is true': { idempotent_replay: true },
    'a declared replay beside the own key': { idempotency_key: K2, idempotent_replay: true },
    'a key the request did not send': { idempotency_key: '9c1e-other' },
    'the own key under a replay name': { idempotency_replayed_key: K2 },
    'the own key below a replay member': { idempotent_replay: { key: K2 } },
    'the own key in other casing': { idempotency_key: K2.toUpperCase() },
    'the own key joined with another': { idempotency_key: `${K1}, ${K2}` },
    'false under a name of the reverse polarity': { idempotency_fresh: false },
    'reverse polarity below a replay member': { idempotent_replay: { fresh: false } },
    'a sibling flag that names no idempotency, beside the echo': {
      idempotency_key: K2,
      replayed: true,
    },
    'that flag in another member': { idempotency_key: K2, meta: { was_replayed: 'true' } },
    'that flag without an echo': { replayed: true },
    'a nested replay flag beside the echo': { idempotency: { key: K2, replayed: true } },
  }
  for (const [name, member] of Object.entries(declared))
    test(name, () => assert.equal(judge({ ...LEAKED, ...member }).confirmed, false))
})

describe('an echo is only of the sole Idempotency-Key header, and never of a flag', () => {
  test('a replay flag that equals the key `true` refuses, spelled either way', () => {
    for (const flag of [true, 'true'])
      for (const name of ['idempotent_replay', 'idempotent'])
        assert.equal(judge({ ...LEAKED, [name]: flag }, 'true').confirmed, false, name)
  })
  test('an echo of a key sent as X-Idempotency-Key refuses; without the echo it confirms', () => {
    assert.equal(judge(LEAKED, K2, 'x-idempotency-key').confirmed, true)
    const echoed = { ...LEAKED, idempotency_key: K2 }
    assert.equal(judge(echoed, K2, 'x-idempotency-key').confirmed, false)
  })
})

test('a declared replay refuses under a key no name tells; the same answer without it confirms', () => {
  const alias = (answer: Record<string, unknown>) => judge(answer, K2, 'x-request-id').confirmed
  assert.equal(alias(LEAKED), true)
  assert.equal(alias({ ...LEAKED, replayed: false }), true)
  assert.equal(alias({ ...LEAKED, replayed: true }), false)
  assert.equal(alias({ ...LEAKED, idempotent_replay: { hit: true } }), false)
})
