/**
 * R305-ITR-MARKER-ONE-BINDING (`@kernel`): a marker readback whose after-read only fails to decode (no decoded JSON)
 * while the before-read decoded is `markup_unbound` (inconclusive), never `json_marker_absent` (a refutation). The
 * kernel never read the after state, so it cannot count it as counter-evidence that the write did not commit.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { markerReadbackOutcome } from '../src/server/kernel/support/rbac-markup-readback.ts'

const fact = (responseJson: unknown): FactExchange => ({ responseJson }) as unknown as FactExchange
const MARKER = 'kovo_rb_0nebind1ng0a1b2c3d4e5f6'

test('an undecoded after-read beside a decoded before-read is markup_unbound', () => {
  assert.equal(
    markerReadbackOutcome(fact({ title: 'old' }), fact(undefined), 'title', MARKER),
    'markup_unbound',
  )
  assert.equal(
    markerReadbackOutcome(fact({ title: MARKER }), fact(undefined), 'title', MARKER),
    'markup_unbound',
  )
})

test('a decoded after-read keeps its outcome whatever the before-read decoded to', () => {
  assert.equal(
    markerReadbackOutcome(fact(undefined), fact({ title: 'old' }), 'title', MARKER),
    'json_marker_absent',
  )
  assert.equal(
    markerReadbackOutcome(fact(undefined), fact({ title: MARKER }), 'title', MARKER),
    'observed',
  )
})
