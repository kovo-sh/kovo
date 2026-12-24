/**
 * `--certify` cohort gate (scripts/lib/matrix-certify-cohort.ts `stampCertifyCohort`): a cell whose effective config
 * was never observed (`effectiveConfigObserved: false`, ledgered INVALID) is no certified evidence, so a cohort with
 * one never stamps `certifying: true`, even when every planned cell is present and ok.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { stampCertifyCohort } from '../scripts/lib/matrix-certify-cohort.ts'

const expected = [{ label: 'app-a:s1:agentic' }, { label: 'app-b:s1:agentic' }]

test('an ok cell with an unobserved effective config blocks certification, named as invalid', () => {
  const stamp = stampCertifyCohort({
    certifyRequested: true,
    nonCertifyingReason: null,
    expected,
    results: [
      { label: 'app-a:s1:agentic', ok: true, cellState: 'ok', effectiveConfigObserved: true },
      { label: 'app-b:s1:agentic', ok: true, cellState: 'ok', effectiveConfigObserved: false },
    ],
  })
  assert.equal(stamp.certifying, false)
  assert.equal(stamp.kind, 'incomplete')
  if (stamp.kind !== 'incomplete') return
  assert.deepEqual(
    [stamp.missingCells, stamp.failedCells, stamp.invalidCells],
    [[], [], ['app-b:s1:agentic']],
  )
  assert.equal(stamp.nonCertifyingReason, 'incomplete-certify-cohort (invalid=app-b:s1:agentic)')
})

test('a cohort of ok cells whose effective config was observed still certifies', () => {
  const stamp = stampCertifyCohort({
    certifyRequested: true,
    nonCertifyingReason: null,
    expected,
    results: expected.map(c => ({ label: c.label, ok: true, effectiveConfigObserved: true })),
  })
  assert.deepEqual(stamp, { kind: 'complete', certifying: true, nonCertifyingReason: null })
})
