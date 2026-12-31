/**
 * A finished scan whose Chromium hangs in `browser.close()` keeps its findings: `finishCliScan` (the end of `kovo scan`)
 * writes all four files before it tears anything down, the hung close ends at its registered deadline with Chromium
 * killed, and the run's timeline names the step. Real SQLite, `Execution` and Chromium: the hang is a `SIGSTOP`ped
 * browser process, the deadline's clock is the only fake.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'
import { eq } from 'drizzle-orm'
import { finishCliScan, type CliScanFinish } from '../scripts/lib/cli-scan-finish.ts'
import { Execution } from '../src/server/execution.ts'
import { RESULTS_EVENT } from '../src/server/observability/post-loop-results.ts'
import { TEARDOWN_STEP_EVENT } from '../src/server/orchestration/teardown-steps.ts'
import { BROWSER_TEARDOWN_STEP_DEADLINE_MS } from '../src/server/run-safety-budgets.ts'
import { findings } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import {
  advisoryRun,
  ORIGIN,
  OUTSIDER,
  READ_NOTE,
  SEARCH,
  type AdvisoryFixture,
} from './helpers/advisory-run.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

const REPO_ROOT = join(import.meta.dirname, '..')

/** The run is over: each finding cites the exchange that showed it, the report is saved, and the row is terminal. */
function settle({ store, runId, ids }: AdvisoryFixture, status: 'complete' | 'stopped') {
  const run = store.run(runId)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'probe', 'test')
  const exchange = store.recordExchange({
    ...{ runId, assignmentId: worker.id, scopeRevision: run.scopeRevision, origin: ORIGIN },
    ...{ finalOrigin: ORIGIN, redirectOrigins: [], method: 'GET', pathAndQuery: '/api/search' },
    ...{ personaHandle: OUTSIDER.handle, reqHeaders: {}, status: 200, durationMs: 1 },
    ...{ mediaType: 'application/json', respHeaders: {}, body: '[]', extent: 'whole' },
  })
  for (const id of ids) {
    const [row] = store.db.select().from(findings).where(eq(findings.id, id)).all()
    const finding = { ...row!.finding, exchangeIds: [exchange.id] }
    store.db.update(findings).set({ finding }).where(eq(findings.id, id)).run()
  }
  store.writeReport(store.run(runId), false)
  store.updateRun(runId, { phase: 'complete', status })
  return store.run(runId)
}

function scanOf(
  { store, runId, outDir }: AdvisoryFixture,
  finalRun: CliScanFinish['finalRun'],
): Omit<CliScanFinish, 'stopEngine'> {
  mkdirSync(outDir, { recursive: true })
  return {
    ...{ storage: store, finalRun, diffScopes: [], modelProfiles: null },
    opts: { outputDir: outDir, sarifPath: undefined, failOn: 'high' },
    emit: (kind, message, detail) => void store.event(runId, kind, message, detail),
    certifyAdvisories: async () => null,
    labSeed: { kind: 'none' },
  }
}

const jsonOf = (path: string) => JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>

/** The four files, by what a reader looks for in each. */
function filesIn(dir: string) {
  const names = readdirSync(dir)
  const nameOf = (extension: string) => {
    const name = names.find(candidate => candidate.endsWith(extension))
    assert.ok(name, `no ${extension} in ${names.join(', ')}`)
    return join(dir, name)
  }
  return {
    markdown: readFileSync(nameOf('.md'), 'utf8'),
    sarif: readFileSync(nameOf('.sarif.json'), 'utf8'),
    leads: jsonOf(join(dir, 'leads.json')),
    summary: jsonOf(join(dir, 'summary.json')),
  }
}

const teardownSteps = (store: Store, runId: string) =>
  store
    .eventsOfKinds(runId, [TEARDOWN_STEP_EVENT])
    .map(({ detail }) => detail as Record<string, unknown>)

/** The processes this one started that lead their own group, as Playwright's browsers do. */
function browserPids(): number[] {
  return execFileSync('ps', ['-eo', 'pid=,ppid=,pgid='], { encoding: 'utf8' })
    .trim()
    .split('\n')
    .map(line => line.trim().split(/\s+/).map(Number))
    .filter(([pid, ppid, pgid]) => ppid === process.pid && pid === pgid)
    .map(([pid]) => pid!)
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

async function blankPage(t: TestContext): Promise<string> {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' }).end('<p>ok</p>')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

test('a hung browser.close() costs no file: exported first, killed at the deadline, named', async t => {
  const fixture = await advisoryRun(t, [SEARCH])
  const { store, runId, outDir } = fixture
  const origin = await blankPage(t)
  const engine = new Execution(store)
  t.after(async () => {
    for (const pid of browserPids()) process.kill(-pid, 'SIGKILL') // a stopped one would hang the stop
    await engine.stop()
  })
  assert.equal(engine.ownsBrowser, true)
  await engine.spawnRunTask(runId, 'browse', signal =>
    engine.browser.visitPage(
      {
        ...{ requestGuard: UNGUARDED_REQUESTS, origin, pathAndQuery: '/' },
        canaryToken: 'kovo-canary-teardown',
      },
      {
        ...{ origin, tier: 2, maxRpsPerOrigin: 30, allowLocalLab: true, audit: () => {} },
        canRead: candidate => candidate === origin,
      },
      signal,
    ),
  ).promise
  const [chromium, ...others] = browserPids()
  assert.ok(chromium !== undefined && others.length === 0, 'the pool keeps one warm Chromium')
  const finalRun = settle(fixture, 'complete')

  process.kill(-chromium, 'SIGSTOP')
  t.mock.method(console, 'log', () => {})
  t.mock.timers.enable({ apis: ['setTimeout'] })
  let exitCode: number | null = null
  const finished = finishCliScan({
    ...scanOf(fixture, finalRun),
    stopEngine: () => engine.stop(),
  }).then(code => {
    exitCode = code
  })
  while (!teardownSteps(store, runId).some(({ step }) => step === 'browser_close')) await turn()

  // The close hangs: every file is there, and the timeline ends in the step that hangs.
  const { markdown, sarif, leads, summary } = filesIn(outDir)
  assert.ok(markdown.includes(SEARCH.title))
  assert.ok(sarif.includes(fixture.ids[0]!))
  assert.equal(leads['runId'], runId)
  assert.deepEqual([summary['confirmedCount'], summary['exitCode']], [1, 2])
  assert.deepEqual(
    teardownSteps(store, runId).map(({ step, state }) => [step, state]),
    [
      ['engine_stop', 'started'],
      ['browser_close', 'started'],
    ],
  )
  t.mock.timers.tick(BROWSER_TEARDOWN_STEP_DEADLINE_MS - 1)
  for (let i = 0; i < 20; i += 1) await turn()
  assert.deepEqual([exitCode, isRunning(chromium)], [null, true], 'not before the deadline')

  t.mock.timers.tick(1)
  await finished
  assert.equal(exitCode, 2)
  assert.equal(isRunning(chromium), false)
  const ends = teardownSteps(store, runId).slice(2)
  assert.deepEqual(
    ends.map(({ step, state }) => [step, state]),
    [
      ['browser_close', 'force_killed'],
      ['engine_stop', 'done'],
    ],
  )
  assert.deepEqual(ends[0]!['killedPids'], [chromium])
  assert.equal(ends[0]!['close'], 'timed_out')
  assert.equal(ends[0]!['deadlineMs'], BROWSER_TEARDOWN_STEP_DEADLINE_MS)
  // Nothing changed meanwhile, so nothing was written twice.
  assert.equal(store.eventsOfKinds(runId, [RESULTS_EVENT]).length, 4)
})

test('what the teardown still changes reaches the files: a late ending, and the seed restore', async t => {
  const fixture = await advisoryRun(t, [READ_NOTE, SEARCH])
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
  // No model profile anywhere: the run fails at its first wake, without a request to the target.
  const cli = await spawnAsync(
    t,
    process.execPath,
    [
      '--disable-proto=delete',
      '--enable-experimental-regexp-engine-on-excessive-backtracks',
      '--regexp-backtracks-before-fallback=10000',
      ...['scripts/cli.ts', 'scan', '--origin', 'https://app-a.example.com'],
      ...['--output-dir', out, '--timeout-sec', '60'],
    ],
    {
      cwd: REPO_ROOT,
      env: hermeticHostEnv(join(dir, 'host'), { KOVO_DATA_DIR: join(dir, 'operator') }),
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
