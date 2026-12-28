// @kernel @fixes recall-b4c4a83075
/**
 * batch_partial_authz beside ordinary idempotency traffic: an API that echoes each request's own `Idempotency-Key` in its
 * answer declares no replay, so the refused single-record control still binds.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { carriesAtAlnumEdge } from '../src/server/kernel/support/percent-decode-run.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'batch-control-fresh-idempotency-key-signing-key-0123456789'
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

interface Send {
  readonly key: string
  readonly ids: readonly string[]
  readonly action?: string
  readonly headers?: Record<string, string>
  readonly answer?: Record<string, string>
  readonly ops?: string
}

function entry(id: string, ts: number, send: Send, status: number, json: unknown) {
  const step: ImpactStep = {
    id,
    arm: id === 'ctrl' ? 'control' : 'probe',
    method: 'POST',
    status,
    actor: ACTOR,
    route: ROUTE,
    pathAndQuery: ROUTE,
    requestHeaders: {
      'content-type': 'application/json',
      'idempotency-key': send.key,
      ...send.headers,
    },
    responseHeaders: { 'content-type': 'application/json', ...send.answer },
    requestBody: JSON.stringify(
      send.ops === undefined
        ? { action: send.action ?? 'read', ids: send.ids }
        : { ids: send.ids.join(','), ops: send.ops },
    ),
    json,
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: ACTOR.handle,
    cleanSession: true,
    actorRoleLabel: 'member (org-a)',
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

/** The refused control, then the batch, judged on the real hydrate + registry path. */
function judge(
  control: Partial<Send>,
  batch: { key: string; status?: number; json: unknown; over?: Partial<Send> },
) {
  const entries = [
    entry('ctrl', 1_000, { key: K1, ids: [FOREIGN], ...control }, 403, { error: 'forbidden' }),
    entry(
      'batch',
      2_000,
      { key: batch.key, ids: [OWN, FOREIGN], ...batch.over },
      batch.status ?? 200,
      batch.json,
    ),
  ]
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

const leaked = { items: [OWN_ROW, FOREIGN_ROW] }

describe('the batch returns the foreign record its single-record control was refused', () => {
  test('one key on both sends confirms', () => {
    const res = judge({}, { key: K1, json: leaked })
    assert.equal(res.confirmed, true, res.reason)
  })
  test('a fresh Idempotency-Key per send confirms', () => {
    const res = judge({}, { key: K2, json: leaked })
    assert.equal(res.confirmed, true, res.reason)
  })
})

describe('clean twins under a fresh Idempotency-Key per send never confirm', () => {
  test('the batch filters the foreign record out', () =>
    assert.equal(judge({}, { key: K2, json: { items: [OWN_ROW] } }).confirmed, false))
  test('the batch is refused whole', () =>
    assert.equal(
      judge({}, { key: K2, status: 403, json: { error: 'forbidden' } }).confirmed,
      false,
    ))
  test('the control was refused under another request-shaping header', () =>
    assert.equal(
      judge({ headers: { 'x-view': 'raw' } }, { key: K2, json: leaked }).confirmed,
      false,
    ))
  test('the control was refused for another body action', () =>
    assert.equal(judge({ action: 'delete' }, { key: K2, json: leaked }).confirmed, false))
})

describe('two distinct keys, one inside the other', () => {
  for (const [name, c, b] of [
    ['a control suffix', 'run-7f3a-control', 'run-7f3a'],
    ['a batch suffix', 'run-7f3a', 'run-7f3a-batch'],
    ['counters', 'req-12', 'req-1'],
    ['unrelated', 'run-7f3a-a', 'run-7f3a-b'],
  ] as const)
    test(`TP: ${name}`, () => {
      const res = judge({ key: c }, { key: b, json: leaked })
      assert.equal(res.confirmed, true, res.reason)
    })
})

describe('a key under an unnamed plane is found at any word edge, never inside a longer word', () => {
  const cases: Record<string, readonly [string, boolean]> = {
    'the key alone': ['req-1', true],
    'a hyphenated alias': ['prefix-req-1', true],
    'a hyphenated suffix': ['req-1-control', true],
    'a quoted member': ['{"token":"REQ-1"}', true],
    'a percent-encoded separator before it': ['a%2Dreq-1', true],
    'a twice-encoded separator before it': ['a%252Dreq-1', true],
    'a JSON line break before it': ['{"note":"a\\nreq-1"}', true],
    'a percent-encoded key': ['%72eq%2d1', true],
    'an invalid escape': ['a%FF', true],
    'a legacy escape': ['%u0072eq-1', true],
    'a longer counter': ['req-12', false],
    'a longer first word': ['prereq-1', false],
    'a longer word, then the key': ['req-12 req-1', true],
    'a bare percent sign': ['100% of req-12', false],
  }
  for (const [name, [text, carried]] of Object.entries(cases))
    test(name, () => assert.equal(carriesAtAlnumEdge(text, 'req-1'), carried))
})

test('the same key under an idempotency header or an unnamed header still refuses', () => {
  const same = judge(
    { key: 'req-1', headers: { 'x-request-token': 'req-2' } },
    {
      key: 'req-2',
      json: leaked,
      over: { headers: { 'x-request-token': 'req-2' } },
    },
  )
  assert.equal(same.confirmed, false)
})
