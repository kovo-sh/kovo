/**
 * The modules behind `scripts/benchmark-agentic-matrix.ts`, each imported directly: arguments, cells (with one real
 * child process), results and ledger rows. No benchmark starts: matrix cells run through the injected executor, and
 * the one spawned child refuses its own arguments.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { EffectiveConfigSnapshot } from '../scripts/bench-ledger-config.ts'
import { resolveGitState } from '../scripts/bench-ledger.ts'
import { MATRIX_USAGE, parseMatrixArgs } from '../scripts/benchmark-agentic-matrix-args.ts'
import {
  buildCells,
  cellArtifactPaths,
  cellChildArgs,
  cellEnv,
  type CellExecutor,
  spawnCell,
} from '../scripts/benchmark-agentic-matrix-cells.ts'
import { writeAgenticMatrixLedgerRows } from '../scripts/benchmark-agentic-matrix-ledger.ts'
import {
  matrixExitCode,
  renderMatrixSummary,
  renderMatrixTable,
  renderParallelStatus,
  summarizeChildFailure,
  summarizeMatrix,
} from '../scripts/benchmark-agentic-matrix-results.ts'
import { runMatrix } from '../scripts/benchmark-agentic-matrix.ts'

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'matrix-modules-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const OBSERVED_CONFIG: EffectiveConfigSnapshot = {
  deterministicOnly: false,
  environment: 'local-lab',
  approvalPolicy: 'auto_review',
  wordlistOn: false,
  proofReceiptMode: 'host',
  verifierBackend: 'docker',
  mode: 'grey-box',
  kovoEnv: {},
}

/** Writes the artifacts a healthy agentic child leaves behind; `shopflow` leaves none and fails. */
const oneAppFails: CellExecutor = async (cell, args) => {
  if (cell.app === 'shopflow') {
    return { exitCode: 1, runtimeMs: 7, output: 'noise\nerror: worker  session lost\n' }
  }
  const { dir, jsonPath, metaPath } = cellArtifactPaths(args.outDir, cell)
  mkdirSync(dir, { recursive: true })
  const card = { confirmed: 3, targets: 4, precision: 1, decoys: 2, totalCostUsd: 0.5 }
  const meta = {
    model: { mode: 'agentic' },
    workerSessions: true,
    durationMs: 2000,
    effectiveConfig: OBSERVED_CONFIG,
  }
  writeFileSync(jsonPath, JSON.stringify(card))
  writeFileSync(metaPath, JSON.stringify(meta))
  return { exitCode: 0, runtimeMs: 7, output: '' }
}

test('args: presets, refusals and usage text', () => {
  const args = parseMatrixArgs([], {})
  assert.deepEqual(args.apps, ['acme-saas', 'shopflow', 'opsportal'])
  assert.deepEqual([args.budgetUsd, args.maxDurationMs, args.concurrency], [5, 900_000, 3])
  assert.deepEqual([args.minFreeMemGb, args.maxActiveWorkers], [6, 16])
  const smoke = parseMatrixArgs(['--smoke'], {})
  assert.deepEqual([smoke.budgetUsd, smoke.maxDurationMs, smoke.certifying], [0.25, 90_000, false])
  assert.throws(() => parseMatrixArgs(['--bogus'], {}), /unknown flag --bogus/)
  assert.throws(
    () => parseMatrixArgs(['--certify', '--seeds', '1'], {}),
    /refuses public dev seeds/,
  )
  assert.throws(() => parseMatrixArgs(['--held-out'], {}), /require KOVO_RB_HELDOUT_SALT/)
  assert.match(MATRIX_USAGE, /per-cell USD budget \(default: 5\)/)
})

test('cells: stable plan, private env and data dir, child CLI', () => {
  const argv = ['--apps', 'shopflow', '--seeds', '1,3', '--out-dir', '/out', '--data-dir', '/data']
  const args = parseMatrixArgs(argv, {})
  const cells = buildCells(args)
  assert.deepEqual(
    cells.map(c => [c.label, c.seedSet]),
    [
      ['shopflow-seed1-grey-box', 'dev'],
      ['shopflow-seed3-grey-box', 'dev'],
    ],
  )
  const env = cellEnv(cells[0]!, args, {})
  assert.equal(env.KOVO_DATA_DIR, '/out/data/shopflow-seed1-grey-box')
  assert.equal(env.KOVO_CREDENTIALS_DIR, '/data/credentials')
  assert.notEqual(env.KOVO_CELL_ID, cellEnv(cells[1]!, args, {}).KOVO_CELL_ID)
  const child = cellChildArgs(cells[0]!, args)
  assert.equal(child[0], 'scripts/benchmark-realistic.ts')
  assert.ok(child.includes('--no-ledger') && child.includes('--isolate-data-dir'))
})

test('spawnCell: runs the real child from the repo root and returns its exit code and output', async t => {
  const args = { ...parseMatrixArgs(['--no-llm', '--out-dir', scratch(t)], {}), budgetUsd: -1 }
  const outcome = await spawnCell(buildCells(args)[0]!, args)
  assert.equal(outcome.exitCode, 1)
  assert.match(outcome.output, /--budget-usd must be a number/)
})

test('results: a failed cell invalidates the matrix and is named in the table', async t => {
  const args = parseMatrixArgs(['--apps', 'acme-saas,shopflow', '--out-dir', scratch(t)], {})
  const results = await runMatrix(args, oneAppFails)
  assert.deepEqual(
    results.map(r => [r.app, r.ok, r.confirmed]),
    [
      ['acme-saas', true, 3],
      ['shopflow', false, 0],
    ],
  )
  const totals = summarizeMatrix(results)
  assert.deepEqual([totals.status, totals.failed, totals.recall], ['INVALID', 1, null])
  assert.equal(matrixExitCode(results), 1)
  assert.equal(matrixExitCode(results.slice(0, 1)), 0)
  assert.equal(summarizeMatrix(results.slice(0, 1)).recall, 0.75)
  assert.match(
    renderMatrixTable(results),
    /! shopflow-seed1-grey-box: scorecard missing \(error: worker session lost\)/,
  )
  assert.match(
    renderMatrixSummary(totals),
    /INVALID \(1\/2 cell\(s\) failed; aggregate recall suppressed\)/,
  )
  assert.deepEqual(summarizeChildFailure('', 3), { error: 'exit 3', lockError: false })
  assert.equal(summarizeChildFailure('error: process-lock held', 1).lockError, true)
  assert.equal(
    renderParallelStatus({ gate: null, gatePort: null, pauses: [], orphans: 0 }),
    'parallel gate=off pauses=0 [none] orphans=0',
  )
})

test('ledger: one row per cell, only valid rows promoted, nothing written with noLedger', async t => {
  const dir = scratch(t)
  const args = parseMatrixArgs(['--apps', 'acme-saas,shopflow', '--out-dir', join(dir, 'out')], {})
  const ledgerPath = join(dir, 'ledger.jsonl')
  const input = {
    results: await runMatrix(args, oneAppFails),
    recordedAt: '2026-01-01T00:00:00.000Z',
    gitSha: resolveGitState().gitSha,
    dirty: false,
    benchmarkVersion: 'b'.repeat(64),
    effectiveConfigHash: 'c'.repeat(64),
    certifying: false,
    runId: 'run',
    runsDir: join(dir, 'runs'),
    ledgerPath,
  }
  assert.deepEqual(writeAgenticMatrixLedgerRows({ ...input, noLedger: true }), {
    perRunPath: '',
    rows: [],
  })
  const { perRunPath, rows } = writeAgenticMatrixLedgerRows(input)
  // The failed cell never observed its effective config, so its row may not count.
  assert.deepEqual(
    rows.map(r => [r.app, r.status, r.reportable]),
    [
      ['acme-saas', 'VALID', true],
      ['shopflow', 'INVALID', false],
    ],
  )
  assert.equal(readFileSync(perRunPath, 'utf8').trim().split('\n').length, 2)
  const promoted = readFileSync(ledgerPath, 'utf8').trim().split('\n')
  assert.deepEqual(
    promoted.map(line => (JSON.parse(line) as { app: string }).app),
    ['acme-saas'],
  )
})
