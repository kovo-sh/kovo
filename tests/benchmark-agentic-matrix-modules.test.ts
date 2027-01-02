/**
 * The modules behind `scripts/benchmark-agentic-matrix.ts`, each imported directly: arguments, cells (with one real
 * child process), results and ledger rows. No benchmark starts: matrix cells run through the injected executor, and
 * the spawned children refuse their own arguments.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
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
  cellRunLabel,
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
import { CellReaper } from '../scripts/benchmark-parallel.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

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
  mode: 'white-box',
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

test('args: a flag given the wrong arity is refused, never silently ignored', () => {
  const booleans = [
    'smoke',
    'held-out',
    'certify',
    'allow-burned-dev',
    'no-ledger',
    'no-llm',
    'keep-data-dirs',
    'no-model-gate',
    'help',
  ]
  for (const flag of booleans) {
    const message = `--${flag} takes no value`
    assert.throws(() => parseMatrixArgs([`--${flag}`, 'true'], {}), { message })
  }
  for (const flag of ['budget-usd', 'seeds', 'exposed-seeds']) {
    const message = `--${flag} requires a value`
    assert.throws(() => parseMatrixArgs([`--${flag}`, '--smoke'], {}), { message })
  }
  assert.equal(parseMatrixArgs(['--ledger', 'rows.jsonl'], {}).ledgerPath, 'rows.jsonl')
  assert.ok(parseMatrixArgs(['--ledger'], {}).ledgerPath)
})

test('cells: stable plan, private env and data dir, child CLI', () => {
  const argv = ['--apps', 'shopflow', '--seeds', '1,3', '--out-dir', '/out', '--data-dir', '/data']
  const args = parseMatrixArgs(argv, {})
  const cells = buildCells(args)
  assert.deepEqual(
    cells.map(c => [c.label, c.seedSet]),
    [
      ['shopflow-seed1-white-box', 'dev'],
      ['shopflow-seed3-white-box', 'dev'],
    ],
  )
  const env = cellEnv(cells[0]!, args, {})
  assert.equal(env.KOVO_DATA_DIR, '/out/data/shopflow-seed1-white-box')
  assert.equal(env.KOVO_CREDENTIALS_DIR, '/data/credentials')
  assert.notEqual(env.KOVO_CELL_ID, cellEnv(cells[1]!, args, {}).KOVO_CELL_ID)
  const child = cellChildArgs(cells[0]!, args)
  assert.equal(child[0], 'scripts/benchmark-realistic.ts')
  assert.ok(child.includes('--no-ledger') && child.includes('--isolate-data-dir'))
})

test('cells: reaping one matrix run never removes the same cell of a concurrent run', async () => {
  const args = parseMatrixArgs(['--apps', 'acme-saas'], {})
  const cell = buildCells(args)[0]!
  const labels = ['run-a', 'run-b'].map(
    runId => cellEnv(cell, { ...args, runId }, {}).KOVO_CELL_ID!,
  )
  assert.notEqual(labels[0], labels[1])
  assert.deepEqual(
    labels,
    ['run-a', 'run-b'].map(runId => cellRunLabel(runId, cell)),
  )
  const live = new Map([
    ['container-a', labels[0]],
    ['container-b', labels[1]],
  ])
  const dockerRunner = async (argv: string[]): Promise<string> => {
    if (argv[0] === 'rm') {
      for (const id of argv.slice(2)) live.delete(id)
      return ''
    }
    const wanted = argv.at(-1)!.replace('label=dev.kovo.cell=', '')
    return [...live].flatMap(([id, label]) => (label === wanted ? [id] : [])).join('\n')
  }
  const reaper = new CellReaper([cellRunLabel('run-a', cell)], { dockerRunner })
  assert.equal(await reaper.reap(cellRunLabel('run-a', cell)), 1)
  await reaper.reapAll()
  assert.deepEqual([...live.keys()], ['container-b'])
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
    /! shopflow-seed1-white-box: scorecard missing \(error: worker session lost\)/,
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

test('runMatrix: a failed capacity check keeps finished cells and fails the unlaunched ones', async t => {
  const args = parseMatrixArgs(
    ['--apps', 'acme-saas', '--seeds', '1,2,3', '--concurrency', '1', '--out-dir', scratch(t)],
    {},
  )
  // Artifacts an earlier run left in the same out-dir must not be read as the unlaunched cell's result.
  await oneAppFails(buildCells(args)[2]!, args)
  const launched: number[] = []
  const execute: CellExecutor = (cell, a) => {
    launched.push(cell.seed)
    return oneAppFails(cell, a)
  }
  const results = await runMatrix(args, execute, {
    beforeCell: async cell => {
      if (cell.seed === 2) throw new Error('docker ps failed')
    },
  })
  assert.deepEqual(launched, [1])
  assert.deepEqual(
    results.map(r => [r.seed, r.ok, r.confirmed, r.costUsd]),
    [
      [1, true, 3, 0.5],
      [2, false, 0, 0],
      [3, false, 0, 0],
    ],
  )
  for (const r of results.slice(1)) assert.match(r.error!, /not launched: docker ps failed/)
})

test('runMatrix: after a failed check a running cell finishes and a waiting one never launches', async t => {
  const args = parseMatrixArgs(
    ['--apps', 'acme-saas', '--seeds', '1,2,3,4', '--concurrency', '2', '--out-dir', scratch(t)],
    {},
  )
  const thirdWaiting = Promise.withResolvers<void>()
  const launched: number[] = []
  const execute: CellExecutor = async (cell, a) => {
    launched.push(cell.seed)
    // Seed 2 keeps its worker busy until seed 3 waits for capacity, then seed 4's check fails.
    if (cell.seed === 2) await thirdWaiting.promise
    return oneAppFails(cell, a)
  }
  const results = await runMatrix(args, execute, {
    beforeCell: async (cell, signal) => {
      if (cell.seed === 3) {
        const aborted = new Promise(done => signal.addEventListener('abort', done))
        thirdWaiting.resolve()
        await aborted // resolves normally: runMatrix itself must refuse the launch
      }
      if (cell.seed === 4) throw new Error('docker ps failed')
    },
  })
  assert.deepEqual(launched, [1, 2])
  assert.deepEqual(
    results.map(r => r.ok),
    [true, true, false, false],
  )
})

test('CLI: docker failing mid-matrix still writes matrix.json and one ledger row per cell', async t => {
  const dir = scratch(t)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  // `docker` on PATH: the first capacity probe answers "no workers", every later docker call fails.
  const shim = `#!/bin/sh
[ -e "${dir}/probed" ] && { echo "daemon unavailable" >&2; exit 1; }
: > "${dir}/probed"
`
  writeFileSync(join(bin, 'docker'), shim, { mode: 0o755 })
  const outDir = join(dir, 'out')
  const repo = resolve(import.meta.dirname, '..')
  const argv = ['--no-llm', '--verifier', 'docker', '--concurrency', '1', '--min-free-gb', '0']
  const run = await spawnAsync(
    t,
    process.execPath,
    [join(repo, 'scripts/benchmark-agentic-matrix.ts'), ...argv, '--out-dir', outDir],
    {
      cwd: repo,
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_LEDGER_ROOT: join(dir, 'ledger'),
      },
      signal: t.signal,
    },
  )
  assert.equal(run.status, 1, run.stderr)
  const matrix = JSON.parse(readFileSync(join(outDir, 'matrix.json'), 'utf8')) as {
    cells: { app: string; error: string }[]
  }
  assert.deepEqual(
    matrix.cells.map(c => [c.app, /not launched: daemon unavailable/.test(c.error)]),
    [
      ['acme-saas', false],
      ['opsportal', true],
      ['shopflow', true],
    ],
  )
  const files = readdirSync(join(dir, 'ledger'), { recursive: true, encoding: 'utf8' })
  const ledger = files.find(f => f.endsWith('.jsonl'))!
  const rows = readFileSync(join(dir, 'ledger', ledger), 'utf8')
    .trim()
    .split('\n')
  assert.equal(rows.length, 3)
})
