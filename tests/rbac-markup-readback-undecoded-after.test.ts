/**
 * R305-ITR-MARKER-ONE-BINDING (`@kernel`): a marker readback whose after-read only fails to decode (no decoded JSON)
 * while the before-read decoded is `markup_unbound` (inconclusive), never `json_marker_absent` (a refutation). The
 * kernel never read the after state, so it cannot count it as counter-evidence that the write did not commit.
 * DJ7-S3 (`MarkerReading`): the outcome is judged only over one codec on both sides, so an unbound before-read beside a
 * native after-read is `markup_unbound` too (never observed, never refuted), and a mixed native / embedded or embedded
 * pair binds nothing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  markerReadbackOutcome,
  type MarkerReading,
} from '../src/server/kernel/support/rbac-markup-readback.ts'

const native = (json: unknown): MarkerReading => ({ kind: 'native', json })
const UNBOUND: MarkerReading = { kind: 'unbound' }
const MARKER = 'kovo_rb_0nebind1ng0a1b2c3d4e5f6'

test('an undecoded after-read beside a decoded before-read is markup_unbound', () => {
  assert.equal(
    markerReadbackOutcome(native({ title: 'old' }), UNBOUND, 'title', MARKER),
    'markup_unbound',
  )
  assert.equal(
    markerReadbackOutcome(native({ title: MARKER }), UNBOUND, 'title', MARKER),
    'markup_unbound',
  )
})

test('an undecoded before-read beside a decoded after-read is markup_unbound (one codec on both sides)', () => {
  assert.equal(
    markerReadbackOutcome(UNBOUND, native({ title: 'old' }), 'title', MARKER),
    'markup_unbound',
  )
  assert.equal(
    markerReadbackOutcome(UNBOUND, native({ title: MARKER }), 'title', MARKER),
    'markup_unbound',
  )
})

test('a mixed native / embedded or an embedded pair binds nothing, whichever side carries the marker', () => {
  const page = (json: unknown): MarkerReading => ({
    kind: 'embedded',
    json: { '#0': json },
  })
  assert.equal(
    markerReadbackOutcome(native({ title: 'old' }), page({ title: MARKER }), 'title', MARKER),
    'markup_unbound',
  )
  assert.equal(
    markerReadbackOutcome(page({ title: 'old' }), native({ title: MARKER }), 'title', MARKER),
    'markup_unbound',
  )
  assert.equal(
    markerReadbackOutcome(page({ title: 'old' }), page({ title: 'old' }), 'title', MARKER),
    'markup_unbound',
  )
  // R3-05 (kernel-r305-dj7-s3-html-json-0690627f2884-p0-cc9f7c284c): an embedded document is never shown to be the
  // page's record (a last-submission notice is shaped like one), so even an in-place overwrite binds nothing.
  assert.equal(
    markerReadbackOutcome(page({ title: 'old' }), page({ title: MARKER }), 'title', MARKER),
    'markup_unbound',
  )
})
