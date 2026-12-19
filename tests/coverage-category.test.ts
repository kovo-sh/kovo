/**
 * The coverage-entry metadata trailer is the durable per-route gap ledger: `appendCoverageEvidenceMetadata`
 * writes it and `extractCoverageEvidenceMetadata` re-parses it on every merge. No route or open gap may be
 * evicted (route-count or length clamp), and a status-less route must never shift a gap onto its neighbour.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CoverageClosureStatus } from '../src/domain.ts'
import {
  appendCoverageEvidenceMetadata,
  extractCoverageEvidenceMetadata,
  mergeRouteCoverageStatuses,
} from '../src/server/coverage-category.ts'

function roundTrip(
  summary: string,
  routeStatuses: Record<string, CoverageClosureStatus>,
  routes: string[] = [],
) {
  const written = appendCoverageEvidenceMetadata(summary, { routes, routeStatuses })
  return { written, meta: extractCoverageEvidenceMetadata({ summary: written }) }
}

test('more than six open gaps all survive the trailer round-trip', () => {
  const statuses: Record<string, CoverageClosureStatus> = {}
  for (let i = 0; i < 9; i += 1) statuses[`GET /api/gap/${i}/items`] = 'needs_follow_up'
  for (let i = 0; i < 4; i += 1) statuses[`GET /api/clean/${i}/items`] = 'no_issue_found'
  const { meta } = roundTrip('Mixed category sweep', statuses)
  assert.equal(meta.routes.length, 13)
  assert.deepEqual(meta.routeStatuses, statuses)
})

test('a trailer longer than the summary budget is never truncated', () => {
  const statuses: Record<string, CoverageClosureStatus> = {}
  for (let i = 0; i < 40; i += 1)
    statuses[`POST /api/very/long/resource/path/segment/${i}/action`] = 'needs_follow_up'
  const { written, meta } = roundTrip('x'.repeat(500), statuses)
  assert.ok(written.length > 600, 'the gap ledger outranks the free-text length budget')
  assert.ok(!written.includes('xxxx'), 'only the free-text summary yields to the trailer')
  assert.equal(Object.keys(meta.routeStatuses).length, 40)
  assert.ok(Object.values(meta.routeStatuses).every(s => s === 'needs_follow_up'))
})

test('a status-less route never shifts an open gap onto its neighbour', () => {
  const { meta } = roundTrip('Legacy route without status', { 'GET /api/b': 'needs_follow_up' }, [
    'GET /api/a',
    'GET /api/b',
  ])
  assert.deepEqual(meta.routeStatuses, { 'GET /api/b': 'needs_follow_up' })
  assert.deepEqual(meta.routes, ['GET /api/a', 'GET /api/b'])
})

test('closing many routes after the round-trip keeps the category open while any gap remains', () => {
  let statuses: Record<string, CoverageClosureStatus> = {}
  for (let i = 0; i < 8; i += 1) statuses[`GET /api/gap/${i}/items`] = 'needs_follow_up'
  let summary = appendCoverageEvidenceMetadata('Open gaps', { routeStatuses: statuses })
  for (let i = 0; i < 7; i += 1) {
    const existing = extractCoverageEvidenceMetadata({ summary })
    const merged = mergeRouteCoverageStatuses({
      existingStatus: 'needs_follow_up',
      existingRoutes: existing.routes,
      existingRouteStatuses: existing.routeStatuses,
      incomingRoute: `GET /api/gap/${i}/items`,
      incomingStatus: 'no_issue_found',
      allowDemotionFromReported: false,
    })
    assert.equal(
      merged.derivedStatus,
      'needs_follow_up',
      `gap 7 still open after closing route ${i}`,
    )
    statuses = merged.routeStatuses
    summary = appendCoverageEvidenceMetadata('Closing routes', {
      routes: existing.routes,
      routeStatuses: statuses,
    })
  }
  assert.equal(
    extractCoverageEvidenceMetadata({ summary }).routeStatuses['GET /api/gap/7/items'],
    'needs_follow_up',
  )
})
