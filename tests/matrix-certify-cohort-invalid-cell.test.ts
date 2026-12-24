/**
 * `--certify` cohort gate (scripts/lib/matrix-certify-cohort.ts `stampCertifyCohort`) agrees with the matrix ledger
 * (benchmark-agentic-matrix.ts `writeAgenticMatrixLedgerRows`): a cell whose effective config was never observed
 * (`effectiveConfigObserved: false`) is ledgered INVALID, so the same cell blocks the cohort — `matrix.json` never
 * stamps `certifying: true` over it, even when every planned cell is present and ok.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { resolveGitState } from '../scripts/bench-ledger.ts'
import type { EffectiveConfigSnapshot } from '../scripts/bench-ledger-config.ts'
import {
  type MatrixCellResult,
  writeAgenticMatrixLedgerRows,
} from '../scripts/benchmark-agentic-matrix.ts'
import { stampCertifyCohort } from '../scripts/lib/matrix-certify-cohort.ts'

const REPO = join(import.meta.dirname, '..')
/** The run-level observed config `main` hands the ledger writer (a cell without its own config falls back to it). */
const RUN_CONFIG: EffectiveConfigSnapshot = {
  deterministicOnly: false,
  environment: 'local-lab',
  approvalPolicy: 'auto_review',
  wordlistOn: false,
  proofReceiptMode: 'host',
  verifierBackend: 'docker',
  mode: 'white-box',
  kovoEnv: {},
}

function cell(app: 'acme-saas' | 'shopflow', effectiveConfigObserved: boolean): MatrixCellResult {
  return {
    app,
    seed: 1_000_001,
    mode: 'white-box',
    seedSet: 'held-out',
    label: `${app}:1000001:white-box`,
    ok: true,
    exitCode: 0,
    runtimeMs: 10,
    confirmed: 1,
    targets: 1,
    precision: 1,
    decoyFp: 0,
    decoys: 0,
    unmatchedFp: 0,
    costUsd: 0,
    wallMs: 10,
    surface: 1,
    facts: 1,
    assignments: {
      total: 1,
      completed: 1,
      failed: 0,
      canceled: 0,
      investigationTotal: 0,
      investigationCompleted: 0,
      investigationFailed: 0,
    },
    funnel: {
      targetVulns: 1,
      surfaceDiscovered: 1,
      hypothesisFormed: 1,
      signalObserved: 1,
      specSubmitted: 1,
      zeroLlmConfirmed: 1,
    },
    failureBuckets: {},
    inert: false,
    workerSessions: true,
    agenticExpected: true,
    modelMode: 'agentic',
    verifierBackend: 'docker',
    timedOut: false,
    terminalStatus: 'completed',
    jsonPath: '',
    metaPath: '',
    lockError: false,
    configError: false,
    effectiveConfigObserved,
  }
}

test('a cell the ledger writes INVALID (unobserved effective config) blocks certification, named as invalid', t => {
  const runsDir = mkdtempSync(join(tmpdir(), 'kovo-certify-invalid-'))
  t.after(() => rmSync(runsDir, { recursive: true, force: true }))
  const results = [cell('acme-saas', true), cell('shopflow', false)]
  const { rows } = writeAgenticMatrixLedgerRows({
    results,
    recordedAt: '2026-12-24T00:00:00.000Z',
    gitSha: resolveGitState(REPO).gitSha,
    dirty: false,
    benchmarkVersion: 'b'.repeat(16),
    effectiveConfigHash: 'c'.repeat(16),
    effectiveConfig: RUN_CONFIG,
    // INVALID is the ledger's verdict on the cell itself (certifying rows also demand release provenance).
    certifying: false,
    runId: 'certify-invalid',
    runsDir,
    ledgerPath: null,
    repoRoot: REPO,
  })
  assert.deepEqual(
    rows.map(r => [r.app, r.status === 'INVALID']),
    [
      ['acme-saas', false],
      ['shopflow', true],
    ],
    'the ledger writes the unobserved cell INVALID',
  )

  const stamp = stampCertifyCohort({
    certifyRequested: true,
    nonCertifyingReason: null,
    expected: results.map(r => ({ label: r.label })),
    results,
  })
  assert.equal(stamp.certifying, false)
  assert.equal(stamp.kind, 'incomplete')
  if (stamp.kind !== 'incomplete') return
  assert.deepEqual(
    [stamp.missingCells, stamp.failedCells, stamp.invalidCells],
    [[], [], ['shopflow:1000001:white-box']],
  )
  assert.equal(
    stamp.nonCertifyingReason,
    'incomplete-certify-cohort (invalid=shopflow:1000001:white-box)',
  )
})

test('a cohort of ok cells whose effective config was observed still certifies', () => {
  const results = [cell('acme-saas', true), cell('shopflow', true)]
  const stamp = stampCertifyCohort({
    certifyRequested: true,
    nonCertifyingReason: null,
    expected: results.map(r => ({ label: r.label })),
    results,
  })
  assert.deepEqual(stamp, { kind: 'complete', certifying: true, nonCertifyingReason: null })
})
