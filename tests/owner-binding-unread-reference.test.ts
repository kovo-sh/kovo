// @kernel @fixes kernel-r305-qa-recall-04d9dc-024531b6f357-p0-3758d49cd7
/**
 * The owner's own read of the probed route is what the publicness veto compares the probe with. When that body has no
 * single reading the veto cannot run, so an object-ID-free read binds no written value. The same body on another route
 * keeps the values the owner wrote before it.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../src/server/kernel/support/bounded-json-walk.ts'

type Exchange = CorpusCase['exchanges'][number]

const PIN = 'owner-reference-past-walk-budget-3c55a702c0e5-fp'
const pin = loadCorpus(resolve(import.meta.dirname, '..')).find(c => c.id === PIN)!
const at = (id: string): Exchange => pin.exchanges.find(e => e.id === id)!
const JSON_TYPE = { 'content-type': 'application/json' }
const RECORD = JSON.parse(at('prb').body!) as Record<string, string>
const WHOLE = JSON.stringify(RECORD)

const nested = (depth: number): unknown => (depth === 0 ? 1 : [nested(depth - 1)])
const withFiller = (filler: unknown): string => JSON.stringify({ filler, ...RECORD })
const UNREAD: Record<string, Partial<Exchange>> = {
  nodes: { body: withFiller(Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 1 }, (_, i) => i)) },
  depth: { body: withFiller(nested(KERNEL_JSON_WALK_MAX_DEPTH)) },
  cut: {
    body: WHOLE.slice(0, -1) + ',"x":',
    responseHeaders: { ...JSON_TYPE, 'content-length': '900' },
  },
  duplicate_key: { body: WHOLE.slice(0, -1) + ',"title":"x","note":"y"}' },
}

const verdict = (exchanges: readonly Exchange[]): boolean =>
  replayCase({ ...pin, exchanges: [...exchanges] }).confirmed
const reference = (over: Partial<Exchange>): Exchange => ({ ...at('entitled'), ...over })
/** An owner reference that differs from the probe in its tenant, so the veto has read it and does not hold. */
const readable = reference({
  id: 'readable',
  body: JSON.stringify({ ...RECORD, tenant_id: 'tenant-a' }),
})
const [write, denied, probe] = [at('write'), at('denied'), at('prb')]

test('FP pin: the broadcast behind the over-budget owner reference rejects', () => {
  assert.equal(replayCase(pin).confirmed, false)
})

test('clean twin: the same reference within the budget rejects through the publicness veto', () => {
  assert.equal(verdict([write, reference({ body: withFiller([1, 2]) }), denied, probe]), false)
})

test('TP: a readable reference that is no broadcast confirms', () => {
  assert.equal(verdict([write, { ...readable, id: 'entitled' }, denied, probe]), true)
})

for (const [shape, over] of Object.entries(UNREAD)) {
  test(`FP: ${shape} owner reference on the probed route rejects, before or after the probe`, () => {
    const unread = reference({ ...over, id: 'unread' })
    const entitled = { ...readable, id: 'entitled' }
    assert.equal(verdict([write, unread, entitled, denied, probe]), false)
    assert.equal(verdict([write, entitled, denied, probe, unread]), false)
  })

  test(`TP: ${shape} owner readback on another route keeps the written values`, () => {
    const readback = reference({ ...over, id: 'readback', pathAndQuery: '/api/notes' })
    const entitled = { ...readable, id: 'entitled' }
    assert.equal(verdict([write, readback, entitled, denied, probe]), true)
  })
}
