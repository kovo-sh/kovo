/**
 * A finished scan whose browser hangs in `browser.close()` keeps its findings: `finishCliScan` (the end of `kovo scan`)
 * writes all four files before it tears anything down, the hung close ends at its registered deadline with the browser
 * killed, and the run's timeline names the step. Real SQLite, `Execution` and Playwright; the browser is a stub
 * executable that never closes. `tests/ui/export-before-teardown-real-browser.test.ts` hangs a real Chromium.
 *
 * @isolated: Playwright reads PLAYWRIGHT_BROWSERS_PATH once, when it loads
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { finishCliScan } from '../scripts/lib/cli-scan-finish.ts'
import { RESULTS_EVENT } from '../src/server/observability/post-loop-results.ts'
import { TEARDOWN_STEP_EVENT } from '../src/server/orchestration/teardown-steps.ts'
import { Store } from '../src/server/store.ts'
import { advisoryRun, READ_NOTE, SEARCH } from './helpers/advisory-run.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import {
  assertHungCloseCostsNoFile,
  filesIn,
  jsonOf,
  scanOf,
  settle,
  teardownSteps,
  visit,
} from './helpers/hung-browser-scan.ts'
import { admitTestRepos, makeTestRepo } from './helpers/repo-admission.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'

const REPO_ROOT = join(import.meta.dirname, '..')

/** Answers Playwright's connect over the DevTools pipe, refuses every page, and never answers `Browser.close`. */
const STUB_BROWSER = `#!${process.execPath}
const { createReadStream, writeSync } = require('node:fs')
const results = {
  'Browser.getVersion': { product: 'HeadlessChrome/1.0', revision: '1', userAgent: 'HeadlessChrome' },
  'Target.setAutoAttach': {},
}
let pending = ''
createReadStream(null, { fd: 3, encoding: 'utf8' })
  .on('data', chunk => {
    const messages = (pending + chunk).split('\\0')
    pending = messages.pop()
    for (const { id, method } of messages.map(text => JSON.parse(text))) {
      if (method === 'Browser.close') continue
      const result = results[method]
      const reply = result ? { id, result } : { id, error: { code: -32601, message: 'stub browser' } }
      writeSync(4, JSON.stringify(reply) + '\\0')
    }
  })
  .on('close', () => process.exit(0))
`

test('a hung browser.close() costs no file: exported first, killed at the deadline, named', async t => {
  const browsers = mkdtempSync(join(tmpdir(), 'kovo-stub-browser-'))
  t.after(() => rmSync(browsers, { recursive: true, force: true }))
  const env = withEnv({
    PLAYWRIGHT_BROWSERS_PATH: browsers,
    PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS: '1',
  })
  t.after(() => env[Symbol.dispose]())
  await assertHungCloseCostsNoFile(
    t,
    async (engine, signal) => {
      const origin = 'http://127.0.0.1:9'
      const failure = () => visit(engine, origin, signal).then(() => 'none', String)
      // Playwright names the executable it looks for.
      const missing = await failure()
      const executable = /Executable doesn't exist at (.+?)$/m.exec(missing)?.[1] ?? ''
      assert.ok(executable.startsWith(browsers), missing)
      mkdirSync(dirname(executable), { recursive: true })
      writeFileSync(executable, STUB_BROWSER, { mode: 0o755 })
      assert.match(await failure(), /stub browser/)
    },
    () => {}, // it hangs by itself
  )
})

test('what the teardown still changes reaches the files: a late ending, and the seed restore', async t => {
  const fixture = await advisoryRun(t, [READ_NOTE, SEARCH], undefined, 'running')
  const { store, runId, outDir } = fixture
  const finalRun = settle(fixture, 'stopped')
  store.event(runId, 'v9.option7.completed', 'completed', { stopReason: 'finished' })
  t.mock.method(console, 'log', () => {})
  let during: ReturnType<typeof filesIn> | null = null
  const restored = {
    ...{ cloneStrategy: 'copy', cloneMs: 1, manifestDigest: 'd'.repeat(64), files: 1 },
    ...{ oidc: { kind: 'absent' }, ebpfSensors: { kind: 'detached' }, forkSensorCgroups: null },
    ...{ restored: 0, extraEntries: 0 },
  }
  await finishCliScan({
    ...scanOf(fixture, finalRun),
    stopEngine: async () => {
      during = filesIn(outDir)
      store.event(runId, 'v9.option7.failed', 'failed', { stopReason: 'engine_error' })
    },
    labSeed: { kind: 'open', close: async () => restored as never },
  })
  const early = during as ReturnType<typeof filesIn> | null
  assert.ok(early)
  assert.equal(early.summary['stopReason'], 'finished')
  assert.deepEqual(early.summary['fixtureSnapshot'], { kind: 'pending_teardown' })
  const { summary } = filesIn(outDir)
  assert.equal(summary['stopReason'], 'engine_error')
  assert.deepEqual(summary['fixtureSnapshot'], restored)
  assert.ok(!('unfinishedChecks' in summary), 'only a complete run has an account')
  assert.deepEqual(
    teardownSteps(store, runId).map(({ step, state }) => [step, state]),
    [
      ['engine_stop', 'started'],
      ['engine_stop', 'done'],
      ['lab_seed_close', 'started'],
      ['lab_seed_close', 'done'],
    ],
  )
})

test('a real `kovo scan` process exports before it stops its engine', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-export-first-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const out = join(dir, 'out')
  const env = hermeticHostEnv(join(dir, 'host'), { KOVO_DATA_DIR: join(dir, 'operator') })
  admitTestRepos(env)
  // No model profile anywhere: the run fails at its first wake, without a request to the target.
  const cli = await spawnAsync(
    t,
    process.execPath,
    [
      '--disable-proto=delete',
      '--enable-experimental-regexp-engine-on-excessive-backtracks',
      '--regexp-backtracks-before-fallback=10000',
      ...['scripts/cli.ts', 'scan', '--origin', 'http://127.0.0.1:9'],
      ...['--repo', makeTestRepo(t), '--output-dir', out, '--timeout-sec', '60'],
    ],
    {
      cwd: REPO_ROOT,
      env,
      signal: t.signal,
    },
  )
  assert.equal(cli.status, 1, cli.stderr)
  assert.ok(existsSync(join(out, 'summary.json')), cli.stderr)
  const runId = String(jsonOf(join(out, 'summary.json'))['runId'])
  const store = new Store(join(out, 'data'), { autoRecover: false })
  t.after(() => store.close())
  const events = store.eventsAfter(runId, 0)
  const summaryAt = events.findIndex(
    ({ kind, detail }) =>
      kind === RESULTS_EVENT &&
      (detail as { body: { artifact?: string } }).body.artifact === 'summary',
  )
  const stopAt = events.findIndex(({ kind }) => kind === TEARDOWN_STEP_EVENT)
  assert.ok(summaryAt >= 0 && summaryAt < stopAt, `summary at ${summaryAt}, stop at ${stopAt}`)
  assert.deepEqual(
    teardownSteps(store, runId).map(({ step, state }) => [step, state]),
    [
      ['engine_stop', 'started'],
      ['engine_stop', 'done'],
    ],
  )
})
