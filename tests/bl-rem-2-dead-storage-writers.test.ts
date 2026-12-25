/**
 * Guard: zero-caller storage writers and the test-only receipt-bundle verifier stay deleted from the
 * production surface. The verifier lives in `tests/helpers/receipt-bundle-verify.ts`; the storage
 * writers had no production caller, so any reintroduction must come with a live consumer.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import * as receiptComposite from '../src/server/app/export/receipt-export-composite.ts'
import * as receiptExport from '../src/server/receipt-export.ts'
import * as reportExport from '../src/server/report-export.ts'
import {
  openRunDisposableObjects,
  type RunDisposableObjectSeeds,
} from '../src/server/orchestration/run-disposable-objects-seed.ts'
import { FindingsRepository } from '../src/server/storage/repos/findings.ts'
import { RunsRepository } from '../src/server/storage/repos/runs.ts'
import { newRun } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import { verifyProofReceiptBundle } from './helpers/receipt-bundle-verify.ts'

const DELETED_FINDINGS_WRITERS = [
  'recordSastRun',
  'recordSurfaceProbe',
  'insertLabTelemetry',
  'markSecondOrderCanarySurfaced',
  'listSecondOrderCanaries',
  'markApiDependencyTestedBola',
  // Their only production writer (`trackExchangeResources`) was deleted, so these always read empty tables.
  'recordApiDependency',
  'listApiDependencies',
  'recordResourceSample',
  'listResourceSamples',
  'incrementReplaySpecAttempt',
] as const

const DELETED_RUNS_WRITERS = [
  'saveDigest',
  'commitReviewPlan',
  'revokeApprovalLeasesForOrigin',
  'listActiveRunIdsForProject',
] as const

test('deleted zero-caller writers are absent from the repositories and the Store facade', () => {
  for (const name of DELETED_FINDINGS_WRITERS) {
    assert.equal(
      name in FindingsRepository.prototype,
      false,
      `FindingsRepository.${name} resurrected`,
    )
    assert.equal(name in Store.prototype, false, `Store.${name} forwarder resurrected`)
  }
  for (const name of DELETED_RUNS_WRITERS) {
    assert.equal(name in RunsRepository.prototype, false, `RunsRepository.${name} resurrected`)
    assert.equal(name in Store.prototype, false, `Store.${name} forwarder resurrected`)
  }
  // Live neighbours of the deleted writers are still served (the cut stayed surgical).
  for (const name of ['insertSecondOrderCanary']) {
    assert.equal(
      typeof (FindingsRepository.prototype as unknown as Record<string, unknown>)[name],
      'function',
      name,
    )
  }
  assert.equal(typeof Store.prototype.recordReplaySpecVerification, 'function')
})

test('run detail and the disposable-object seed no longer read writer-less tables', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dead-writers-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'dead writers',
    seeds: ['https://app-a.example.test'],
    environment: 'local-lab',
  })
  const run = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'g' }),
  )
  assert.equal(
    'apiDependencies' in store.runDetail(run.id),
    false,
    'runDetail reads api_dependencies again',
  )
  // Compile-time: the seed has no harvested-sample field to fill from an always-empty table.
  const noSampleSeed: 'resourceSamples' extends keyof RunDisposableObjectSeeds ? never : true = true
  assert.equal(noSampleSeed, true)
  const port = openRunDisposableObjects({
    environment: 'local-lab',
    approvedOrigins: [],
    personas: new Map(),
    phase0Frames: [],
  })
  assert.equal(port.kind, 'tracked')
})

test('receipt-bundle verification is test-only: no production module exports it', () => {
  const surfaces: Array<[string, Record<string, unknown>]> = [
    ['receipt-export', receiptExport],
    ['report-export', reportExport],
    ['receipt-export-composite', receiptComposite],
  ]
  for (const [label, mod] of surfaces) {
    for (const name of [
      'verifyProofReceiptBundle',
      'getReceiptSigningPublicKey',
      'VALID_EDGE_KINDS',
      'VALID_REPLAY_MODES',
    ]) {
      assert.equal(name in mod, false, `${label} re-exports test-only ${name}`)
    }
  }
  assert.equal(typeof receiptExport.exportRunReceiptBundle, 'function')
  assert.deepEqual(verifyProofReceiptBundle(null, {}), {
    valid: false,
    reason: 'Receipt bundle must be a JSON object.',
    verifiedRecords: 0,
  })
})
