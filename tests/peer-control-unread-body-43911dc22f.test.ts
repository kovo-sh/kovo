// @kernel @fixes kernel-r305-harden-w4-k-json-f1a5c171729e-p0-43911dc22f
/**
 * R3-05 review: a control body with no single reading (a repeated key, or a declared-length cut) proves no value absent,
 * exactly like a leaf walk past its budget. A value it may hold is neither victim-only nor fresh, so it never binds a
 * cross-tenant read; the same transcript with a readable peer that lacks the value still confirms (the TP twin).
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const PIN = 'r305-peer-control-unread-body-shared-value-43911dc22f-fp'
const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const pin = corpus.find(c => c.id === PIN)!
const CUT = { 'content-type': 'application/json', 'content-length': '900' }
type Exchange = CorpusCase['exchanges'][number]

const withPeer = (c: CorpusCase, over: Partial<Exchange>): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e => (e.id === 'peer' ? { ...e, ...over } : e)),
})
const confirmed = (c: CorpusCase): boolean => replayCase(c).confirmed

test('object read: a peer body with no single reading leaves no value victim-only', () => {
  assert.equal(confirmed(pin), false)
  const cut = '{"id":42,"title":"Quarterly billing plan","x":'
  assert.equal(confirmed(withPeer(pin, { body: cut, responseHeaders: CUT })), false)
  assert.equal(confirmed(withPeer(pin, { body: '{"id":42,"title":"Untitled"}' })), true)
})

test('object-ID-free read: a peer body with no single reading leaves no written value fresh', () => {
  const record = { title: 'Zephyr rollout 7731', note: 'Kestrel budget 5512' }
  const at = (id: string): Exchange => pin.exchanges.find(e => e.id === id)!
  const path = '/api/dashboard'
  const base: CorpusCase = {
    ...pin,
    proofReceipt: { ...pin.proofReceipt, targetPathAndQuery: path },
    exchanges: [
      { ...at('peer'), pathAndQuery: '/api/templates' },
      {
        ...at('entitled'),
        id: 'write',
        method: 'POST',
        pathAndQuery: '/api/notes',
        status: 201,
        requestJson: record,
        requestHeaders: { 'content-type': 'application/json' },
        body: '{"ok":true}',
      },
      {
        ...at('entitled'),
        pathAndQuery: path,
        body: JSON.stringify({ ...record, tenant_id: 'tenant-a' }),
      },
      { ...at('denied'), pathAndQuery: path },
      { ...at('prb'), pathAndQuery: path, body: JSON.stringify(record) },
    ],
  }
  const whole = JSON.stringify(record)
  const repeated = whole.slice(0, -1) + ',"title":"x","note":"y"}'
  const cut = whole.slice(0, -1) + ',"x":'
  assert.equal(confirmed(withPeer(base, { body: whole })), false)
  assert.equal(confirmed(withPeer(base, { body: repeated })), false)
  assert.equal(confirmed(withPeer(base, { body: cut, responseHeaders: CUT })), false)
  assert.equal(confirmed(withPeer(base, { body: '{"title":"q"}' })), true)
})
