/**
 * Rung-1 (<5s) invariant: a v9 / `--no-llm` sweep that merely REACHED an origin never closes it as verified clean.
 *
 * `createV9CoverageLedger().closeSweep` writes `no_issue_found` ONLY when the sweep completed, answered on the origin,
 * and >= 1 candidate chain for `(origin, category)` settled on a kernel verdict; a zero-candidate sweep is a
 * `needs_follow_up` proof gap (`v9_sweep_no_candidate_formed` / `v9_sweep_no_verify_attempt`). Sweep cells carry the
 * wildcard route, so the store never infers a fake single probed route (`[route=GET /]`) from the first exchange, and
 * the SARIF coverage projection of a zero-candidate sweep is `open`, never `pass`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { buildCoverageSarifResult } from '../src/server/app/export/sarif-export-coverage.ts'
import {
  categoryToOwaspCoverageCategory,
  extractCoverageEvidenceMetadata,
} from '../src/server/coverage-category.ts'
import {
  createV9CoverageLedger,
  V9_SWEEP_COVERAGE_CATEGORY,
  type V9CoverageEntry,
} from '../src/server/engine/live-seam-helpers.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import { Store, type Run } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://v9-zero-candidate.example.invalid'
const COMPLETED = { completed: true, terminationReason: 'completed' } as const

function exchange(id: string, status = 200, origin = ORIGIN): RecordedRequestExchange {
  return { exchangeId: id, origin, method: 'GET', pathAndQuery: '/', status, timestampMs: 0 }
}

/** Fake host: captures every cell the ledger writes; `rejectRouted` makes the host refuse route-scoped (non-sweep) cells. */
function fakeHost(opts: { rejectRouted?: boolean } = {}) {
  const cells: V9CoverageEntry[] = []
  const events: string[] = []
  const host = {
    storage: { event: (_runId: string, kind: string) => void events.push(kind) },
    recordCoverage: (_run: Run, _assignmentId: string, entry: V9CoverageEntry) => {
      if (opts.rejectRouted && entry.route !== '*') throw new Error('COVERAGE_EVIDENCE_REQUIRED')
      cells.push(entry)
    },
  } as unknown as Parameters<typeof createV9CoverageLedger>[0]
  const run = { id: 'run_v9_zero_candidate' } as Run
  return { ledger: createV9CoverageLedger(host, run, 'asg_1'), cells, events }
}

const sweepCell = (cells: readonly V9CoverageEntry[]) =>
  cells.filter(
    c => c.origin === ORIGIN && c.category === V9_SWEEP_COVERAGE_CATEGORY && c.route === '*',
  )

test('zero-candidate sweep that reached the origin -> needs_follow_up (no_candidate_formed), wildcard route', () => {
  const { ledger, cells } = fakeHost()
  assert.equal(ledger.closeSweep([ORIGIN], [exchange('ex_1'), exchange('ex_2', 404)], COMPLETED), 1)
  const [cell] = sweepCell(cells)
  assert.ok(cell)
  assert.equal(cell.status, 'needs_follow_up')
  assert.equal(cell.proofGapReason, 'v9_sweep_no_candidate_formed')
  assert.equal(cell.route, '*')
  assert.deepEqual(cell.exchangeIds, ['ex_1', 'ex_2'])
  assert.match(cell.summary, /0 candidate chain\(s\) formed, 0 settled/)
})

test('formed but never settled candidates -> needs_follow_up (no_verify_attempt)', () => {
  for (const outcome of ['not_attempted', 'unsettled'] as const) {
    const { ledger, cells } = fakeHost()
    ledger.noteAttempt(ORIGIN, V9_SWEEP_COVERAGE_CATEGORY, outcome)
    ledger.closeSweep([ORIGIN], [exchange('ex_1')], COMPLETED)
    const [cell] = sweepCell(cells)
    assert.equal(cell?.status, 'needs_follow_up', outcome)
    assert.equal(cell?.proofGapReason, 'v9_sweep_no_verify_attempt', outcome)
  }
})

test('>= 1 kernel-settled candidate on a completed, answered sweep -> no_issue_found', () => {
  for (const outcome of ['refuted', 'confirmed'] as const) {
    const { ledger, cells } = fakeHost()
    ledger.noteAttempt(ORIGIN.toUpperCase(), V9_SWEEP_COVERAGE_CATEGORY, outcome)
    ledger.closeSweep([ORIGIN], [exchange('ex_1')], COMPLETED)
    const [cell] = sweepCell(cells)
    assert.equal(cell?.status, 'no_issue_found', outcome)
    assert.equal(cell?.proofGapReason, undefined)
    assert.match(cell?.summary ?? '', /1 candidate chain\(s\) formed, 1 settled/)
  }
})

test('a settled candidate never closes a cut-short or unanswered sweep clean', () => {
  const cut = fakeHost()
  cut.ledger.noteAttempt(ORIGIN, V9_SWEEP_COVERAGE_CATEGORY, 'refuted')
  cut.ledger.closeSweep([ORIGIN], [exchange('ex_1')], {
    completed: false,
    terminationReason: 'timed_out',
  })
  assert.equal(sweepCell(cut.cells)[0]?.proofGapReason, 'v9_sweep_timed_out')
  const unanswered = fakeHost()
  unanswered.ledger.noteAttempt(ORIGIN, V9_SWEEP_COVERAGE_CATEGORY, 'refuted')
  unanswered.ledger.closeSweep([ORIGIN], [exchange('ex_1', 503)], COMPLETED)
  assert.equal(sweepCell(unanswered.cells)[0]?.status, 'needs_follow_up')
  assert.equal(sweepCell(unanswered.cells)[0]?.proofGapReason, 'v9_sweep_no_answered_exchange')
})

test('cells are keyed by (origin, category): another category never suppresses or settles the sweep cell', () => {
  const { ledger, cells } = fakeHost()
  ledger.report({
    origin: ORIGIN,
    category: 'injection',
    status: 'no_issue_found',
    route: 'GET /search',
    summary: 'x',
    exchangeIds: ['ex_1'],
  })
  ledger.closeSweep([ORIGIN], [exchange('ex_1')], COMPLETED)
  const [cell] = sweepCell(cells)
  assert.equal(
    cell?.status,
    'needs_follow_up',
    'an injection refutation says nothing about access control',
  )
  assert.equal(cell?.proofGapReason, 'v9_sweep_no_candidate_formed')

  const own = fakeHost()
  own.ledger.report({
    origin: ORIGIN,
    category: V9_SWEEP_COVERAGE_CATEGORY,
    status: 'needs_follow_up',
    route: 'GET /a',
    summary: 'x',
    proofGapReason: 'gap',
  })
  assert.equal(
    own.ledger.closeSweep([ORIGIN], [exchange('ex_1')], COMPLETED),
    0,
    'a recorded sweep-category cell is never overwritten',
  )
})

test('a routed report the host rejected still counts its settled candidate, but does not suppress the sweep cell', () => {
  const { ledger, cells, events } = fakeHost({ rejectRouted: true })
  ledger.report({
    origin: ORIGIN,
    category: V9_SWEEP_COVERAGE_CATEGORY,
    status: 'no_issue_found',
    route: 'GET /items/1',
    summary: 'x',
    exchangeIds: ['ex_x'],
  })
  assert.deepEqual(events, ['v9.option7.coverage_error'])
  assert.equal(ledger.closeSweep([ORIGIN], [exchange('ex_1')], COMPLETED), 1)
  assert.equal(sweepCell(cells)[0]?.status, 'no_issue_found')
})

test('real store: zero-candidate sweep cell keeps the wildcard route (no inferred GET /) and projects to SARIF open', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v9-zero-candidate-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
  })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const worker = storage.makeWorker(run, 'investigation', asset, 'v9 sweep', 'sweep', {
    sourceOrigins: [ORIGIN],
  })
  const ex = storage.recordExchange({
    runId: run.id,
    assignmentId: worker.id,
    scopeRevision: run.scopeRevision,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [ORIGIN],
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    mediaType: 'text/html',
    reqHeaders: {},
    respHeaders: {},
    body: '<html></html>',
    durationMs: 5,
  })
  const host = {
    storage,
    recordCoverage: (r: Run, assignmentId: string, entry: V9CoverageEntry) =>
      void storage.upsertCoverageEntry(storage.run(r.id), assignmentId, {
        ...entry,
        category: categoryToOwaspCoverageCategory(entry.category)!,
      }),
  } as unknown as Parameters<typeof createV9CoverageLedger>[0]
  const ledger = createV9CoverageLedger(host, run, worker.id)
  ledger.closeSweep([ORIGIN], [exchange(ex.id)], COMPLETED)
  const stored = storage
    .runDetail(run.id)
    .coverageEntries.filter(c => c.origin === ORIGIN && c.category === V9_SWEEP_COVERAGE_CATEGORY)
  assert.equal(stored.length, 1)
  assert.equal(stored[0]!.status, 'needs_follow_up')
  assert.deepEqual(
    extractCoverageEvidenceMetadata(stored[0]!).routes,
    ['*'],
    'never a fake `[route=GET /]`',
  )
  const sarif = buildCoverageSarifResult(stored[0]!, () => 0, [])
  assert.equal(sarif.kind, 'open', 'a zero-candidate sweep is never a SARIF pass')
})
