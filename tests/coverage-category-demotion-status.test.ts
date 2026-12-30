/**
 * Demoting a `reported` coverage cell must not leave a status-less route behind: the next merge would give that
 * route the cell-wide status, and the coverage export would count it as covered.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { CoverageClosureStatus, Finding } from '../src/domain.ts'
import {
  appendCoverageEvidenceMetadata,
  extractCoverageEvidenceMetadata,
  mergeRouteCoverageStatuses,
} from '../src/server/coverage-category.ts'
import { Store } from '../src/server/store.ts'

const A = 'GET /a'
const B = 'GET /b'
const C = 'GET /c'
const ORIGIN = 'https://app-a.example'

/** Persist one merge into a summary trailer and read it back, as the store does between merges. */
function persisted(merged: ReturnType<typeof mergeRouteCoverageStatuses>) {
  const meta = extractCoverageEvidenceMetadata({
    summary: appendCoverageEvidenceMetadata('note', merged),
  })
  return { existingRoutes: meta.routes, existingRouteStatuses: meta.routeStatuses }
}

for (const existingStatus of [
  'no_issue_found',
  'ruled_out',
  'needs_follow_up',
  'reported',
] as const satisfies CoverageClosureStatus[]) {
  test(`a demoted route never inherits a later cell-wide "${existingStatus}"`, () => {
    for (const incomingRoute of [B, null]) {
      const demoted = mergeRouteCoverageStatuses({
        existingStatus: 'reported',
        existingRoutes: [A],
        existingRouteStatuses: { [A]: 'reported' },
        incomingRoute,
        incomingStatus: 'no_issue_found',
        allowDemotionFromReported: true,
      })
      assert.deepEqual(demoted.routes, incomingRoute ? [B] : [])
      assert.equal(demoted.derivedStatus, 'no_issue_found')

      const next = mergeRouteCoverageStatuses({
        existingStatus,
        ...persisted(demoted),
        incomingRoute: C,
        incomingStatus: 'no_issue_found',
      })
      assert.equal(A in next.routeStatuses, false)
      assert.equal(next.routes.includes(A), false)
    }
  })
}

test('a demoted route that is re-recorded keeps only its new status', () => {
  const merged = mergeRouteCoverageStatuses({
    existingStatus: 'reported',
    existingRoutes: [A, B],
    existingRouteStatuses: { [A]: 'reported', [B]: 'needs_follow_up' },
    incomingRoute: A,
    incomingStatus: 'ruled_out',
    allowDemotionFromReported: true,
  })
  assert.deepEqual(merged.routeStatuses, { [A]: 'ruled_out', [B]: 'needs_follow_up' })
  assert.deepEqual([...merged.routes].sort(), [A, B])
  assert.equal(merged.derivedStatus, 'needs_follow_up')
})

test('closing route A keeps the open gap on route B until B itself is closed', () => {
  const first = mergeRouteCoverageStatuses({
    existingStatus: 'needs_follow_up',
    existingRoutes: [B],
    existingRouteStatuses: { [B]: 'needs_follow_up' },
    incomingRoute: A,
    incomingStatus: 'no_issue_found',
  })
  assert.deepEqual(first.routeStatuses, { [B]: 'needs_follow_up', [A]: 'no_issue_found' })
  assert.equal(first.derivedStatus, 'needs_follow_up')
  assert.equal(first.preservedExistingGap, true)

  const second = mergeRouteCoverageStatuses({
    existingStatus: first.derivedStatus,
    ...persisted(first),
    incomingRoute: B,
    incomingStatus: 'ruled_out',
  })
  assert.deepEqual(second.routeStatuses, { [B]: 'ruled_out', [A]: 'no_issue_found' })
  assert.equal(second.derivedStatus, 'ruled_out')
})

test('an unscoped category-level gap stays open when one route closes', () => {
  const merged = mergeRouteCoverageStatuses({
    existingStatus: 'needs_follow_up',
    incomingRoute: A,
    incomingStatus: 'no_issue_found',
  })
  assert.equal(merged.derivedStatus, 'needs_follow_up')
  assert.equal(merged.preservedExistingGap, true)
})

test('a non-demoting merge keeps "reported" on the route', () => {
  for (const allowDemotionFromReported of [false, undefined]) {
    for (const incomingRoute of [A, B]) {
      const merged = mergeRouteCoverageStatuses({
        existingStatus: 'reported',
        existingRoutes: [A],
        existingRouteStatuses: { [A]: 'reported' },
        incomingRoute,
        incomingStatus: 'no_issue_found',
        allowDemotionFromReported,
      })
      assert.equal(merged.routeStatuses[A], 'reported')
      assert.equal(merged.routes[0], A)
      assert.equal(merged.derivedStatus, 'reported')
    }
  }
})

function reportedCell(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-coverage-demotion-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Coverage demotion',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Check coverage',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 1,
    budgetRequests: 50,
    maxRpsPerOrigin: 5,
    workerConcurrency: 2,
    workerMaxTurns: 10,
  })
  const run = store.run(runId)
  const insertFinding = (status: Finding['status']): string => {
    const id = randomUUID()
    const finding = {
      id,
      origin: ORIGIN,
      title: 'Cross-user read',
      status,
      severity: 'high',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      reason: 'r',
      remediation: 'm',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
    } satisfies Partial<Finding>
    store.client
      .prepare(`
      INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins, finding)
      VALUES (?, ?, ?, ?, ?, ?, 'baseline_check', '[]', ?)
    `)
      .run(
        id,
        runId,
        'asset-1',
        run.goalRevision,
        `check-${id}`,
        `case-${id}`,
        JSON.stringify(finding),
      )
    return id
  }
  const record = (
    route: string | null,
    input:
      | { status: 'reported'; linkedFindingId: string }
      | { status: 'needs_follow_up'; proofGapReason: string },
  ) => {
    const row = store.upsertCoverageEntry(run, 'assign-1', {
      origin: ORIGIN,
      category: 'broken-access-control',
      summary: 'note',
      route,
      ...input,
    })
    return { row, meta: extractCoverageEvidenceMetadata(row) }
  }
  const linkedFindingId = insertFinding('static_verified')
  record(A, { status: 'reported', linkedFindingId })
  store.findingsRepo.triageFinding(linkedFindingId, { status: 'false_positive' })
  return { insertFinding, record }
}

const GAP = {
  status: 'needs_follow_up',
  proofGapReason: 'Needs a second account to compare the responses',
} as const

test('store: the route of a dismissed finding leaves the ledger and stays out', t => {
  const { record } = reportedCell(t)
  const demoted = record(B, GAP)
  assert.equal(demoted.row.status, 'needs_follow_up')
  assert.deepEqual(demoted.meta.routeStatuses, { [B]: 'needs_follow_up' })
  assert.deepEqual(demoted.meta.routes, [B])
  assert.deepEqual(record(C, GAP).meta.routeStatuses, {
    [B]: 'needs_follow_up',
    [C]: 'needs_follow_up',
  })
})

test('store: a demotion blocked by another confirmed finding keeps the reported route', t => {
  const { insertFinding, record } = reportedCell(t)
  const active = insertFinding('confirmed')
  const { row, meta } = record(B, GAP)
  assert.equal(row.status, 'reported')
  assert.equal(row.linkedFindingId, active)
  assert.deepEqual(meta.routeStatuses, { [A]: 'reported', [B]: 'needs_follow_up' })
})
