/** The realistic-bench harness must exit non-zero when a cell's run never measured anything ($0, loopback only). */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { invalidCellErrors } from '../scripts/benchmark-realistic-diagnostics.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const work = mkdtempSync(join(tmpdir(), 'kovo-realistic-exit-'))
after(() => rmSync(work, { recursive: true, force: true }))

function runHarness(t: TestContext, outDir: string, flags: string[]) {
  const argv = ['--app', 'acme-saas', '--verifier', 'local-jq', '--no-ledger', '--out-dir', outDir]
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' }
  delete env.KOVO_DATA_DIR
  delete env.KOVO_CREDENTIALS_DIR
  return spawnAsync(
    t,
    process.execPath,
    [join(REPO, 'scripts/benchmark-realistic.ts'), ...argv, ...flags],
    { cwd: REPO, env, signal: t.signal },
  )
}

test('two cells without a model profile exit 2, name the cause and write no 0% scorecard', async t => {
  const outDir = join(work, 'no-profile')
  const run = await runHarness(t, outDir, ['--data-dir', join(work, 'data'), '--seeds', '1,2'])
  assert.equal(run.status, 2, run.stderr)
  for (const seed of [1, 2])
    assert.match(run.stderr, new RegExp(`acme-saas seed=${seed}: no model profile: .*--data-dir`))
  assert.equal(existsSync(join(outDir, 'summary.json')), false)
})

test('a run the engine ends as failed exits 1 and keeps its scorecard for diagnosis', async t => {
  const outDir = join(work, 'engine-failed')
  const run = await runHarness(t, outDir, ['--no-llm', '--seed', '1'])
  const meta = JSON.parse(
    readFileSync(join(outDir, 'acme-saas-seed1-white-box.meta.json'), 'utf8'),
  ) as { terminalStatus: string }
  assert.equal(meta.terminalStatus, 'failed')
  assert.equal(run.status, 1, run.stderr)
  assert.match(run.stderr, /acme-saas seed=1: the engine ended the run as failed/)
})

test('only failed and inert cells raise the exit code', () => {
  const cell = { app: 'app-a', seed: 1, terminalPhase: 'report', inert: false }
  for (const terminalStatus of ['complete', 'stopped', 'budget_paused'])
    assert.deepEqual(invalidCellErrors([{ ...cell, terminalStatus }]), [])
  const codes = (cells: Parameters<typeof invalidCellErrors>[0]) =>
    invalidCellErrors(cells).map(e => e.exitCode)
  const complete = { ...cell, terminalStatus: 'complete' }
  const failed = { ...cell, terminalStatus: 'failed' }
  assert.deepEqual(codes([complete, failed]), [1])
  assert.deepEqual(codes([{ ...complete, inert: true }]), [2])
  assert.deepEqual(codes([{ ...failed, inert: true }]), [1, 2])
})
