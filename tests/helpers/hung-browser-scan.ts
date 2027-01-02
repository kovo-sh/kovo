/**
 * A finished scan whose browser hangs in `browser.close()`, over real SQLite, a real `Execution` and the real end of
 * `kovo scan` (`finishCliScan`). The deadline's clock is the only fake here; the caller brings the browser.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'
import { eq } from 'drizzle-orm'
import { finishCliScan, type CliScanFinish } from '../../scripts/lib/cli-scan-finish.ts'
import { Execution } from '../../src/server/execution.ts'
import { RESULTS_EVENT } from '../../src/server/observability/post-loop-results.ts'
import { TEARDOWN_STEP_EVENT } from '../../src/server/orchestration/teardown-steps.ts'
import { BROWSER_TEARDOWN_STEP_DEADLINE_MS } from '../../src/server/run-safety-budgets.ts'
import { findings } from '../../src/server/storage/schema.ts'
import type { Store } from '../../src/server/store.ts'
import { advisoryRun, ORIGIN, OUTSIDER, SEARCH, type AdvisoryFixture } from './advisory-run.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './unguarded-requests.ts'
import { placeRun } from './place-run.ts'

/** The run is over: each finding cites the exchange that showed it, the report is saved, and the row is terminal. */
export function settle({ store, runId, ids }: AdvisoryFixture, status: 'complete' | 'stopped') {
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
  placeRun(store, runId, { phase: 'complete', status })
}

export function scanOf({
  store,
  runId,
  outDir,
}: Pick<AdvisoryFixture, 'store' | 'runId' | 'outDir'>): Omit<CliScanFinish, 'stopEngine'> {
  mkdirSync(outDir, { recursive: true })
  return {
    ...{ storage: store, runId, diffScopes: [], modelProfiles: null },
    opts: { outputDir: outDir, sarifPath: undefined, failOn: 'high' },
    emit: (kind, message, detail) => void store.event(runId, kind, message, detail),
    certifyAdvisories: async () => null,
    labSeed: { kind: 'none' },
    stopSignal: () => null,
  }
}

export const jsonOf = (path: string) =>
  JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>

/** The four files, by what a reader looks for in each. */
export function filesIn(dir: string) {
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

export const teardownSteps = (store: Store, runId: string) =>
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

/** One visit by the engine's own pooled browser. */
export async function visit(engine: Execution, origin: string, signal: AbortSignal): Promise<void> {
  await engine.browser.visitPage(
    {
      runId: null,
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      origin,
      pathAndQuery: '/',
    },
    {
      ...{ origin, tier: 2, maxRpsPerOrigin: 30, allowLocalLab: true, audit: () => {} },
      canRead: candidate => candidate === origin,
    },
    signal,
  )
}

/**
 * `openBrowser` leaves the engine's own pool with one warm browser process, and `hang` makes its close never settle.
 * The files must be there while it hangs; at the registered deadline, not before, the browser is killed.
 */
export async function assertHungCloseCostsNoFile(
  t: TestContext,
  openBrowser: (engine: Execution, signal: AbortSignal) => Promise<void>,
  hang: (pid: number) => void,
): Promise<void> {
  const fixture = await advisoryRun(t, [SEARCH], undefined, 'running')
  const { store, runId, outDir } = fixture
  const engine = new Execution(store)
  t.after(async () => {
    for (const pid of browserPids()) process.kill(-pid, 'SIGKILL') // a stopped one would hang the stop
    await engine.stop()
  })
  assert.equal(engine.ownsBrowser, true)
  // A run task keeps its error to itself.
  let opened: { readonly error: unknown } | 'open' | 'never ran' = 'never ran'
  await engine.spawnRunTask(runId, 'browse', async signal => {
    opened = await openBrowser(engine, signal).then(
      () => 'open' as const,
      (error: unknown) => ({ error }),
    )
  }).promise
  assert.deepEqual(opened, 'open')
  const [chromium, ...others] = browserPids()
  assert.ok(chromium !== undefined && others.length === 0, 'the pool keeps one warm Chromium')
  settle(fixture, 'complete')

  hang(chromium)
  t.mock.method(console, 'log', () => {})
  t.mock.timers.enable({ apis: ['setTimeout'] })
  let exitCode: number | null = null
  const finished = finishCliScan({
    ...scanOf(fixture),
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
  assert.deepEqual(summary['unfinishedChecks'], { kind: 'none' })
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
}
