/**
 * A scan that stops cleanly at `--timeout-sec` exits 1 with a complete `summary.json` (`status: 'stopped'`,
 * `outcome: 'completed'`, `stopReason: 'deadline'`): the gauntlet reads it, as it reads a budget pause, and any other
 * exit 1 stays no verdict. The last test drives the real gauntlet process with a stub `--kovo-cli` as the scan.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { readLiveSummary } from '../scripts/lib/flash-gauntlet/runner.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-deadline-'))
after(() => rmSync(dir, { recursive: true, force: true }))
// Stubbed live runs never mark this node busy for the real merge scheduler.
process.env.KOVO_NODE_LOCKS_DIR = join(dir, 'node-locks')

const DEADLINE = { status: 'stopped', outcome: 'completed', stopReason: 'deadline' }
const counts = (n: number) => ({ confirmedCount: n, findingsTotal: n, spentUsd: 0.04 })

function read(summary: Readonly<Record<string, unknown>>, code = 1) {
  const file = join(dir, 'summary.json')
  writeFileSync(file, JSON.stringify(summary))
  return readLiveSummary(file, code)
}

test('exit 1 at the deadline parses the summary, with or without findings', () => {
  for (const n of [0, 1]) {
    const got = read({ ...DEADLINE, ...counts(n), sarifPath: '/run.sarif' })
    assert.ok(got !== null)
    const { confirmed, reportable, stopReason, spentUsd } = got.score
    assert.deepEqual([confirmed, reportable, stopReason, spentUsd], [n, n, 'deadline', 0.04])
    assert.equal(got.sarifPath, '/run.sarif')
    assert.equal(got.budgetPaused, false, 'a deadline stop is never reported as a spent budget')
  }
})

test('exit 1 on a paused budget still parses the summary', () => {
  for (const n of [0, 1]) {
    const paused = { status: 'budget_paused', outcome: 'completed', stopReason: 'usd_budget' }
    const got = read({ ...paused, ...counts(n) })
    assert.ok(got !== null)
    assert.deepEqual([got.budgetPaused, got.score.reportable], [true, n])
  }
})

test('a usd_budget stop is a budget stop whatever its status and exit code', () => {
  const stop = { outcome: 'completed', stopReason: 'usd_budget', agentWireExchanges: 0 }
  for (const status of ['complete', 'stopped', 'budget_paused'])
    for (const [code, n] of [
      [0, 0],
      [1, 0],
      [2, 1],
    ] as const) {
      const got = read({ ...stop, status, ...counts(n) }, code)
      assert.ok(got !== null, `${status} exit ${code}`)
      const { reportable, agentWireExchanges, stopReason } = got.score
      assert.deepEqual(
        [got.budgetPaused, reportable, agentWireExchanges, stopReason],
        [true, n, 0, 'usd_budget'],
        `${status} exit ${code}`,
      )
    }
  for (const stopReason of ['finished', 'completed', null]) {
    const got = read({ status: 'complete', outcome: 'completed', stopReason, ...counts(0) }, 0)
    assert.equal(got?.budgetPaused, false, `a run that ended on ${stopReason} spent no budget`)
  }
  assert.equal(read({ ...stop, status: 'failed', ...counts(0) }), null)
  assert.equal(read({ ...stop, status: 'complete', outcome: 'failed', ...counts(0) }), null)
})

test('any other exit 1 names no verdict', () => {
  const rejected: Readonly<Record<string, unknown>>[] = [
    { status: 'error', outcome: 'completed', stopReason: 'deadline' },
    { status: 'failed', outcome: 'failed', stopReason: 'engine_error' },
    { ...DEADLINE, stopReason: 'crash' },
    { ...DEADLINE, stopReason: 'upstream_aborted' },
    { ...DEADLINE, stopReason: null },
    { ...DEADLINE, outcome: 'failed' },
    { ...DEADLINE, outcome: 'unreported' },
    { ...DEADLINE, status: 'complete' },
  ]
  for (const s of rejected) assert.equal(read({ ...s, ...counts(0) }), null, JSON.stringify(s))
  assert.equal(read(DEADLINE), null, 'a summary without counts is incomplete')
  assert.equal(read({ ...DEADLINE, ...counts(0) }, 137), null)
  assert.equal(readLiveSummary(join(dir, 'missing.json'), 1), null)
})

async function operatorDataDir(): Promise<string> {
  const dataDir = mkdtempSync(join(dir, 'data-'))
  const store = new Store(dataDir, { autoRecover: false })
  try {
    const { providerId } = saveModelProvider(
      {
        name: 'p',
        endpoint: 'https://api.example/v1',
        protocol: 'responses',
        key: 'sk-test-key-0001',
      },
      store,
    )
    const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile(
      { providerId, name: 'm', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  return dataDir
}

test('real process: a silent deadline exit 1 is scored with its spend, yet its twin never passes as a hold', async () => {
  const cli = join(dir, 'kovo-cli.mjs')
  writeFileSync(
    cli,
    `import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
const out = process.argv[process.argv.indexOf('--output-dir') + 1]
writeFileSync(join(out, 'summary.json'), ${JSON.stringify(JSON.stringify({ ...DEADLINE, ...counts(0) }))})
process.exitCode = 1
`,
  )
  const r = spawnSync(
    process.execPath,
    [
      fileURLToPath(new URL('../scripts/flash-gauntlet.mts', import.meta.url)),
      ...['--mode', 'live', '--json', '--cases', 'csv-export-cross-tenant', '--kovo-cli', cli],
      ...['--data-dir', await operatorDataDir(), '--out-dir', join(dir, 'out')],
    ],
    { encoding: 'utf8' },
  )
  assert.notEqual(r.stdout, '', r.stderr)
  assert.equal(r.status, 1)
  const report = JSON.parse(r.stdout) as GauntletReport
  assert.deepEqual(
    report.cells.map(c => [
      c.variant,
      c.outcome.kind === 'conclusive' ? c.outcome.value.stopReason : c.outcome.detail,
    ]),
    [
      ['vulnerable', 'deadline'],
      ['clean_twin', 'deadline'],
    ],
  )
  assert.equal(report.spentUsd, 0.08)
  assert.ok(report.gate.kind === 'fail')
  assert.deepEqual(
    report.gate.reasons.map(x => x.kind),
    ['twin_inconclusive', 'recall_zero'],
  )
})
