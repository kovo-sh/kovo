/**
 * P1 candidate 1 (truncated-readback-credit): the default readback fingerprint of `isBoundReadbackDelta` /
 * `hasBracketingBaselineDelta` (no `fp` argument; the hydrate-3 replay and mutation-persisted callers) must treat a
 * broker-cut (`x-kovo-truncated`) body as unread. Two cut prefixes that differ only in a volatile envelope field
 * (`request_id`) do not parse as JSON, so the `text:` fallback skips volatile-key filtering. They must never count as
 * a persisted delta. Clean twin: complete bodies with a real field change still count as a delta.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  hasBracketingBaselineDelta,
  isBoundReadbackDelta,
} from '../src/server/kernel/invariants/crypto-forgery.ts'

const ORIGIN = 'https://api.example.test'
const entry = (
  exchangeId: string,
  ts: number,
  method: 'GET' | 'PUT',
  body: string,
  cut: boolean,
): HostTranscriptEntry =>
  ({
    exchangeId,
    origin: ORIGIN,
    timestampMs: ts,
    actorPersona: 'alice',
    entityId: 'a1',
    step: {
      id: exchangeId,
      arm: 'probe',
      method,
      pathAndQuery: '/api/items/a1',
      status: 200,
      actor: { handle: 'alice', role: null, tenant: null, auth: 'bearer', sameSite: null },
      requestHeaders: { 'content-type': 'application/json' },
      ...(method === 'PUT' ? { requestJson: { title: 'x' } } : {}),
      responseHeaders: {
        'content-type': 'application/json',
        ...(cut ? { 'x-kovo-truncated': '1' } : {}),
      },
      body,
    },
  }) as HostTranscriptEntry
const byId = (...es: HostTranscriptEntry[]) => new Map(es.map(e => [e.exchangeId, e]))

const cutDoc = (rid: string): string =>
  `{"request_id":"${rid}","item":{"id":"a1","title":"orig","notes":"lorem ipsum dolor sit am`
const fullDoc = (rid: string, title: string): string =>
  JSON.stringify({ request_id: rid, item: { id: 'a1', title, notes: 'lorem ipsum' } })

test('@kernel broker-cut baseline and readback (volatile-only prefix diff) never credit a persisted delta', () => {
  const base = entry('base', 100, 'GET', cutDoc('r-1'), true)
  const mut = entry('mut', 200, 'PUT', fullDoc('r-2', 'orig'), false)
  const rb = entry('rb', 300, 'GET', cutDoc('r-3'), true)
  const all = byId(base, mut, rb)
  assert.equal(hasBracketingBaselineDelta(rb, mut, all), false, 'cut pair brackets a delta')
  assert.equal(isBoundReadbackDelta(rb, mut, all), false, 'cut pair credits a bound readback delta')
})

test('@kernel clean twin: complete bodies differing only in request_id are zero delta', () => {
  const base = entry('base', 100, 'GET', fullDoc('r-1', 'orig'), false)
  const mut = entry('mut', 200, 'PUT', fullDoc('r-2', 'orig'), false)
  const rb = entry('rb', 300, 'GET', fullDoc('r-3', 'orig'), false)
  assert.equal(isBoundReadbackDelta(rb, mut, byId(base, mut, rb)), false)
})

test('@kernel clean twin positive: complete bodies with a real title change still credit the delta', () => {
  const base = entry('base', 100, 'GET', fullDoc('r-1', 'orig'), false)
  const mut = entry('mut', 200, 'PUT', fullDoc('r-2', 'x'), false)
  const rb = entry('rb', 300, 'GET', fullDoc('r-3', 'x'), false)
  const all = byId(base, mut, rb)
  assert.equal(hasBracketingBaselineDelta(rb, mut, all), true)
  assert.equal(isBoundReadbackDelta(rb, mut, all), true)
})

test('@kernel a broker cut on either side alone (baseline or readback) never credits a persisted delta', () => {
  const mut = entry('mut', 200, 'PUT', fullDoc('r-2', 'x'), false)
  for (const [baseCut, rbCut] of [
    [true, false],
    [false, true],
  ] as const) {
    const base = entry(
      'base',
      100,
      'GET',
      baseCut ? cutDoc('r-1') : fullDoc('r-1', 'orig'),
      baseCut,
    )
    const rb = entry('rb', 300, 'GET', rbCut ? cutDoc('r-3') : fullDoc('r-3', 'x'), rbCut)
    const all = byId(base, mut, rb)
    assert.equal(
      hasBracketingBaselineDelta(rb, mut, all),
      false,
      `baseCut=${baseCut} rbCut=${rbCut}`,
    )
    assert.equal(isBoundReadbackDelta(rb, mut, all), false, `baseCut=${baseCut} rbCut=${rbCut}`)
  }
})
