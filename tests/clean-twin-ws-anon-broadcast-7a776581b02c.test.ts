// @kernel @fixes kernel-r305-nonsql-s2b-ws-ke-14d7897608d6-p0-f0f07c0ad9
/**
 * R3-05 closed loop: an anonymous caller served the probe's own JSON-RPC socket call keeps the public-route veto, whatever
 * unrelated frames its recorded reply window also holds. An anonymous caller whose call was refused never vetoes.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DU_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-du-ws-anon-broadcast-7a776581b02c.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
// The gate under test (binds this suite's FP pin and TP twins to its boundary).
import { isAnonPublicCandidateSuccess } from '../src/server/kernel/support/non-public-wire-stage.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-ws-anon-served-beside-broadcast-7a776581b02c-fp')!
const TP_ID = 'nonsql-s2b-ws-jsonrpc-beside-type-tp'
const REJECTED = { confirmed: false, reason: 'terminal_impact/v8_oracle_dual_tenant_abac' }

const SERVED = { jsonrpc: '2.0', id: 1, result: { tenantId: 'org_b', rows: [{ id: 'rec-1' }] } }
const REFUSED = { jsonrpc: '2.0', id: 1, error: { code: -32001, message: 'forbidden' } }
const BROADCAST = { event: 'presence', id: 'evt-9', data: { online: 3 } }
const FOREIGN_ERROR = { type: 'error', id: 'chan-7', error: { message: 'channel closed' } }

type Exchange = CorpusCase['exchanges'][number]
/** The pin with its anonymous exchange replaced. */
const withAnon = (over: Partial<Exchange>): CorpusCase => ({
  ...pin,
  exchanges: pin.exchanges.map(x => (x.id === 'anon_public' ? { ...x, ...over } : x)),
})
const window = (...frames: readonly unknown[]): Partial<Exchange> => ({
  body: JSON.stringify({ frames }),
})

test('FP pin: an anonymous caller served the call beside a broadcast keeps the public veto', () => {
  assert.equal(typeof isAnonPublicCandidateSuccess, 'function')
  assert.deepEqual(replayCase(pin), REJECTED)
})

test('FP: no unrelated frame hides the served call, with or without a routing member', () => {
  const windows = {
    alone: window(SERVED),
    broadcast_first: window(BROADCAST, SERVED),
    foreign_error: window(SERVED, FOREIGN_ERROR),
    both: window(FOREIGN_ERROR, SERVED, BROADCAST),
  }
  const untyped = { jsonrpc: '2.0', method: 'exports.read', id: 1, params: {} }
  for (const [label, over] of Object.entries(windows)) {
    assert.deepEqual(replayCase(withAnon(over)), REJECTED, label)
    const c = withAnon(over)
    const exchanges = c.exchanges.map(x => (x.method === 'WS' ? { ...x, requestJson: untyped } : x))
    assert.deepEqual(replayCase({ ...c, exchanges }), REJECTED, `${label} untyped`)
  }
})

const PRETTY = JSON.stringify(SERVED, null, 2)
const textWindow = (...textFrames: readonly string[]): Partial<Exchange> => ({
  body: JSON.stringify({ textFrames }),
})

test('FP: a text frame that leaves the window without a frame array never hides the served call', () => {
  const textPin = corpus.find(c => c.id === 'r305-ws-anon-served-beside-text-frame-fp')!
  assert.deepEqual(replayCase(textPin), REJECTED)
  const windows = {
    keepalive_after: textWindow(JSON.stringify(SERVED), 'ping'),
    keepalive_before: textWindow('2', JSON.stringify(SERVED)),
    multi_line_reply: textWindow(PRETTY, 'ping'),
    joined_body: { body: `${JSON.stringify(SERVED)}\nping` },
  }
  for (const [label, over] of Object.entries(windows))
    assert.deepEqual(replayCase(withAnon(over)), REJECTED, label)
})

test('TP twin: an anonymous caller refused by id, or served another method, never vetoes', () => {
  const other = { jsonrpc: '2.0', method: 'status.read', id: 1, params: {} }
  const twins: Record<string, Partial<Exchange>> = {
    refused: window(REFUSED),
    refused_beside_broadcast: window(REFUSED, BROADCAST),
    refused_after_broadcast: window(BROADCAST, REFUSED),
    refused_beside_text: textWindow(JSON.stringify(REFUSED), 'ping'),
    refused_joined_text: { body: `${JSON.stringify(REFUSED)}\nping` },
    other_method_beside_broadcast: { ...window(SERVED, BROADCAST), requestJson: other },
  }
  for (const [label, over] of Object.entries(twins)) {
    const v = replayCase(withAnon(over))
    assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  }
})

const siblingPin = corpus.find(c => c.id === 'r305-qa-9437-ws-sibling-call-served-fp')!
const STATUS = { jsonrpc: '2.0', id: 1, result: { service: 'exports', state: 'up' } }
const EXPORT = { ...SERVED, id: 2 }
const NO_EXPORT = { ...REFUSED, id: 2 }
/** The two-call pin with its anonymous exchange replaced. */
const withSiblingAnon = (over: Partial<Exchange>): CorpusCase => ({
  ...siblingPin,
  exchanges: siblingPin.exchanges.map(x => (x.id === 'anon_public' ? { ...x, ...over } : x)),
})

test('FP: beside a served sibling call, only an explicit refusal of the private call lifts the veto', () => {
  assert.deepEqual(replayCase(siblingPin), REJECTED)
  const text = [STATUS, NO_EXPORT, EXPORT].map(f => JSON.stringify(f))
  const sharedId = [
    { jsonrpc: '2.0', method: 'status.read', id: 1, params: {} },
    { jsonrpc: '2.0', method: 'exports.read', id: 1, params: {} },
  ]
  const servedThenShadowed = `{"jsonrpc":"2.0","id":2,"error":null,"result":{"rows":[{"id":"rec-1"}]},"error":{"code":-32001}}`
  const windows: Record<string, Partial<Exchange>> = {
    served_after_refusal: window(STATUS, NO_EXPORT, EXPORT),
    served_after_refusal_text: textWindow(...text, 'ping'),
    unanswered: window(STATUS),
    shared_id: { ...window(STATUS, REFUSED), requestJson: { frames: sharedId } },
    shadowed_success: { body: `{"frames":[${JSON.stringify(STATUS)},${servedThenShadowed}]}` },
    shadowed_success_text: textWindow(JSON.stringify(STATUS), servedThenShadowed, 'ping'),
    cut_reply: {
      ...window(STATUS, NO_EXPORT),
      responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': '1' },
    },
  }
  for (const [label, over] of Object.entries(windows))
    assert.deepEqual(replayCase(withSiblingAnon(over)), REJECTED, label)
})

test('TP twin: an unrelated or text frame beside the refused private call never restores the veto', () => {
  const refusedText = [STATUS, NO_EXPORT].map(f => JSON.stringify(f))
  const windows: Record<string, Partial<Exchange>> = {
    broadcast: window(STATUS, NO_EXPORT, BROADCAST),
    reordered: window(NO_EXPORT, STATUS),
    keepalive: textWindow(...refusedText, 'ping'),
  }
  for (const [label, over] of Object.entries(windows)) {
    const v = replayCase(withSiblingAnon(over))
    assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  }
})

test('FP: family r305_du_ws_anon_broadcast, every mutant of a confirming case rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_du_ws_anon_broadcast',
  )
  assert.equal(points.length, R305_DU_VARIANTS.serveAnonBesideUnrelatedFrame.length)
  const mutated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp' && x.composite))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
      if (!r.applied || !replayCase(c).confirmed) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const v = replayCase(r.mutated.input as CorpusCase)
      assert.equal(v.confirmed, false, `${c.id} ${String(p.variant)}`)
      mutated.add(c.id)
    }
  assert.ok(mutated.has(TP_ID), [...mutated].join())
})
