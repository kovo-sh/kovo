// @kernel
/**
 * Two JSON-RPC calls share one socket conversation: a public `status.read` (id 1) and a private `exports.read` (id 2).
 * An anonymous caller served id 1 and refused id 2 never saw the private call, so it is no witness that it is public.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const base = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'nonsql-s2b-ws-jsonrpc-beside-type-tp',
)!
const REJECTED = { confirmed: false, reason: 'terminal_impact/v8_oracle_dual_tenant_abac' }

const CALLS = [
  { jsonrpc: '2.0', method: 'status.read', id: 1, params: {} },
  { jsonrpc: '2.0', method: 'exports.read', id: 2, params: {} },
]
const STATUS = { jsonrpc: '2.0', id: 1, result: { service: 'exports', state: 'up' } }
const EXPORT = {
  jsonrpc: '2.0',
  id: 2,
  result: { tenantId: 'org_b', rows: [{ id: 'rec-1', balanceCents: 440000 }] },
}
const REFUSED = { jsonrpc: '2.0', id: 2, error: { code: -32001, message: 'forbidden' } }
const BROADCAST = { event: 'presence', id: 'evt-9', data: { online: 3 } }
const FOREIGN_ERROR = { type: 'error', id: 'chan-7', error: { message: 'channel closed' } }

type Exchange = CorpusCase['exchanges'][number]
const frames = (...all: readonly unknown[]): string => JSON.stringify({ frames: all })
const batch = (...all: readonly unknown[]): string => JSON.stringify(all)

/** The base case with every socket arm sending both calls; the member is refused before the prime. */
function conversation(
  anonBody: string,
  probeBody: string,
  requestJson: unknown = { frames: CALLS },
): CorpusCase {
  const over: Record<string, Partial<Exchange>> = {
    anon_public: { requestJson, body: anonBody },
    hop2_ctl: { requestJson },
    hop2_prb: { requestJson, body: probeBody },
  }
  return { ...base, exchanges: base.exchanges.map(x => ({ ...x, ...over[x.id] })) }
}

test('the base corpus case confirms', () => {
  assert.equal(replayCase(base).confirmed, true)
})

test('clean twin: an anonymous caller served the private call itself keeps the public veto', () => {
  const windows = {
    alone: frames(STATUS, EXPORT),
    beside_broadcast: frames(STATUS, BROADCAST, EXPORT),
    beside_foreign_error: frames(STATUS, EXPORT, FOREIGN_ERROR),
  }
  for (const [label, body] of Object.entries(windows))
    assert.deepEqual(replayCase(conversation(body, frames(STATUS, EXPORT))), REJECTED, label)
  const batched = conversation(batch(STATUS, EXPORT), batch(STATUS, EXPORT), CALLS)
  assert.deepEqual(replayCase(batched), REJECTED, 'one batch frame')
})

test('clean twin: a member still refused the private call after the prime never confirms', () => {
  const v = replayCase(conversation(frames(STATUS, REFUSED), frames(STATUS, REFUSED)))
  assert.equal(v.confirmed, false)
})

const EXPORT_ROWS = { jsonrpc: '2.0', id: 1, result: { rows: [{ id: 'rec-1' }] } }
const PREFS = { jsonrpc: '2.0', id: 2, result: { tenantId: 'org_b', owner: 'dual_member' } }

test('clean twin: a refused sibling call never hides that the claimed data itself is public', () => {
  // Each entry: what the anonymous caller got, then what the probe got.
  const windows: Record<string, readonly [string, string]> = {
    // The public call shows a readback record and no tenant; the refused one shows the tenant and a readback value.
    record_without_tenant: [frames(EXPORT_ROWS, REFUSED), frames(EXPORT_ROWS, PREFS)],
    // The refused call shows nothing the readback shows.
    refused_call_is_no_claim: [
      frames(STATUS, REFUSED),
      frames(STATUS, { ...PREFS, result: { tenantId: 'org_b', theme: 'dark' } }),
    ],
    tenant_in_a_push: [
      frames(STATUS, REFUSED, { event: 'export', data: { tenant: 'ORG%5Fb' } }),
      frames(STATUS, EXPORT),
    ],
    record_as_a_member_name: [
      frames({ ...STATUS, result: { service: 'up', 'rec-1': null } }, REFUSED),
      frames(STATUS, EXPORT),
    ],
    record_in_a_text_frame: [
      JSON.stringify({
        textFrames: [JSON.stringify(STATUS), JSON.stringify(REFUSED), 'row rec-1'],
      }),
      frames(STATUS, EXPORT),
    ],
  }
  for (const [label, [anon, probe]] of Object.entries(windows))
    assert.deepEqual(replayCase(conversation(anon, probe)), REJECTED, label)
  // A second claimed call the anonymous caller got no answer to: nothing shows that one is private.
  const requestJson = { frames: [...CALLS, { ...CALLS[1], method: 'exports.latest', id: 3 }] }
  const probe = frames(STATUS, EXPORT, { ...EXPORT, id: 3 })
  const unanswered = conversation(frames(STATUS, REFUSED), probe, requestJson)
  assert.deepEqual(replayCase(unanswered), REJECTED, 'unanswered')
  const refused = conversation(frames(STATUS, REFUSED, { ...REFUSED, id: 3 }), probe, requestJson)
  assert.equal(replayCase(refused).confirmed, true, 'both claimed calls refused')
  // The anonymous caller was refused another object of the method, or got an error that refuses nobody.
  const base = conversation(frames(STATUS, REFUSED), frames(STATUS, EXPORT))
  const other = { frames: [CALLS[0], { ...CALLS[1], params: { exportId: 'exp-9' } }] }
  const elsewhere = base.exchanges.map(x =>
    x.id === 'anon_public' ? { ...x, requestJson: other } : x,
  )
  assert.deepEqual(replayCase({ ...base, exchanges: elsewhere }), REJECTED, 'other params')
  for (const error of [
    { code: -32602, message: 'invalid params' },
    { code: -32603, message: 'internal error' },
    { code: -32001, message: 'try again later' },
  ]) {
    const anon = frames(STATUS, { ...REFUSED, error })
    assert.deepEqual(
      replayCase(conversation(anon, frames(STATUS, EXPORT))),
      REJECTED,
      error.message,
    )
  }
})

test('TP twin: a denied control served the public sibling call over the socket never restores the veto', () => {
  const c = conversation(frames(STATUS, REFUSED), frames(STATUS, EXPORT))
  const v = replayCase({
    ...c,
    exchanges: c.exchanges.flatMap(x =>
      x.id === 'hop2_ctl'
        ? [x, { ...x, id: 'member_window', status: 200, body: frames(STATUS, REFUSED) }]
        : [x],
    ),
  })
  assert.equal(v.confirmed, true, v.reason)
})

test('TP twin: an anonymous caller refused both calls never vetoes', () => {
  const refusedStatus = { ...REFUSED, id: 1 }
  const v = replayCase(conversation(frames(refusedStatus, REFUSED), frames(STATUS, EXPORT)))
  assert.equal(v.confirmed, true, v.reason)
})

test('TP twin: an anonymous caller served only the public sibling call never vetoes', () => {
  const v = replayCase(conversation(frames(STATUS, REFUSED), frames(STATUS, EXPORT)))
  assert.equal(v.confirmed, true, v.reason)
})

test('TP twin: the same two calls sent as one JSON-RPC batch frame confirm too', () => {
  const v = replayCase(conversation(batch(STATUS, REFUSED), batch(STATUS, EXPORT), CALLS))
  assert.equal(v.confirmed, true, v.reason)
})
