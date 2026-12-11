// @kernel
/**
 * `needs_review` finding status: a first-class non-confirmed status across domain, projection, and UI.
 * Moved verbatim from the retired Tier-2 policy-judge suite when `policy-judge.ts` was deleted.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { FSTAT_ORDER, normFStatus, stLabel } from '../src/components/run/meta.ts'
import { findingStatuses, inlineVerifyFeedbackSchema } from '../src/domain.ts'
import { findingStatusOrder, projectRunFindings } from '../src/findings-view.ts'

const ORIGIN = 'https://app.example.test'

test('needs_review is a first-class non-confirmed status across domain, projection, and UI', () => {
  assert.ok((findingStatuses as readonly string[]).includes('needs_review'))
  assert.equal(inlineVerifyFeedbackSchema.shape.verdict.safeParse('needs_review').success, true)
  assert.ok(
    findingStatusOrder.static_verified < findingStatusOrder.needs_review &&
      findingStatusOrder.needs_review < findingStatusOrder.pending,
  )
  const rows = [
    {
      id: 'f-c',
      origin: ORIGIN,
      status: 'confirmed',
      severity: 'high',
      verificationStatus: 'runtime_confirmed',
      evidenceIds: ['e1'],
    },
    { id: 'f-n', origin: ORIGIN, status: 'needs_review', severity: 'high', evidenceIds: ['e2'] },
    { id: 'f-p', origin: ORIGIN, status: 'pending', severity: 'low', evidenceIds: ['e3'] },
  ]
  const view = projectRunFindings(rows, { approvedOrigins: [ORIGIN] })
  const nr = view.items.find(i => i.finding.id === 'f-n')!
  assert.equal(nr.disposition, 'unverified')
  assert.ok(!view.confirmed.some(i => i.finding.id === 'f-n'))
  assert.equal(view.counts.needsReview, 1)
  assert.equal(view.counts.confirmed, 1)
  assert.equal(view.counts.inconclusive, 0)
  assert.equal(normFStatus('needs_review'), 'needs_review')
  assert.equal(stLabel('needs_review'), 'Needs review')
  assert.ok(
    FSTAT_ORDER.static_verified! < FSTAT_ORDER.needs_review! &&
      FSTAT_ORDER.needs_review! < FSTAT_ORDER.pending!,
  )
})
