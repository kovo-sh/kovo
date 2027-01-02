/**
 * P0-3: a SQLite lock in a close step (and in the `seam.close.step_failed` event sink) fails fast with one structured
 * `KOVO_SESSION_CLOSE` warning and never blocks the later close steps (Tier 2 hook, run settlement); `kill -USR2` on a
 * scan process writes one structured diagnostic line and the process keeps running.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { StatementSync } from 'node:sqlite'
import { type TestContext, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

/** node:sqlite's real lock shape: `ERR_SQLITE_ERROR` with primary result code 5 (`SQLITE_BUSY`). */
const sqliteBusy = (): Error =>
  Object.assign(new Error('database is locked'), {
    code: 'ERR_SQLITE_ERROR',
    errcode: 5,
    errstr: 'database is locked',
  })

/**
 * Outer-edge fault injection at the SQL engine: every `INSERT INTO "events"` statement whose bound `kind` is in
 * `lockedKinds` throws node:sqlite's real lock shape, and the monotonic clock jumps past the store's busy-retry
 * deadline at the same instant (a lock that outlasts the retry budget), so the store rethrows the BUSY at once.
 */
function lockEventInserts(
  t: TestContext,
  lockedKinds: ReadonlySet<string>,
  onLock: (params: unknown[]) => void,
): void {
  let skewMs = 0
  const realNow = performance.now.bind(performance)
  t.mock.method(performance, 'now', () => realNow() + skewMs)
  const realGet = StatementSync.prototype.get
  t.mock.method(
    StatementSync.prototype,
    'get',
    function (this: StatementSync, ...params: Parameters<StatementSync['get']>) {
      if (
        /^insert into "events"/i.test(this.sourceSQL) &&
        params.some(p => typeof p === 'string' && lockedKinds.has(p))
      ) {
        onLock(params)
        skewMs += 60_000
        throw sqliteBusy()
      }
      return realGet.apply(this, params)
    },
  )
}

test('a SQLite lock in a close step and in the event sink fails fast; Tier 2 and run settlement still run', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-close-failfast-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: ['https://close.example.test'],
    tier: 2,
    budgetRequests: 10,
  })
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const sinkCalls: string[] = []
  // A locked close step event, and a locked failure sink for a non-lock step fault.
  lockEventInserts(
    t,
    new Set(['broker.origin_breaker_counters', 'seam.close.step_failed']),
    params => {
      if (!params.includes('seam.close.step_failed')) return
      const detail = params.find(p => typeof p === 'string' && p.startsWith('{'))
      sinkCalls.push(String((JSON.parse(String(detail)) as { step?: unknown }).step))
    },
  )
  const warnings: Array<{ message: string; code: string; detail: Record<string, unknown> }> = []
  t.mock.method(
    process,
    'emitWarning',
    (message: string, opts: { code: string; detail: string }) => {
      warnings.push({
        message,
        code: opts.code,
        detail: JSON.parse(opts.detail) as Record<string, unknown>,
      })
    },
  )
  const graph = composeRun(
    {
      storage,
      broker: new RequestBroker({ resolve: async () => [] }),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const session = openRunSession(
    graph,
    storage.run(runId),
    createLlmTurnSource(),
    sourceDirOf(storage, runId),
  )
  let judgedStarted = false
  const pending = closeRunSession(
    session,
    {
      workerStatus: 'complete',
      workerOutcome: 'done',
      turnsUsed: 0,
      partialReport: false,
      runStatus: 'complete',
      threatModel: null,
      sweep: null,
    },
    () => {
      throw new TypeError('clone teardown fault')
    },
    null,
    () => {
      judgedStarted = true
      return Promise.resolve()
    },
  )
  await pending
  assert.equal(judgedStarted, true, 'the Tier 2 hook runs after the locked close step')
  assert.equal(
    storage.run(runId).status,
    'complete',
    'run settlement runs after the locked close step',
  )

  // The lock step skipped the (locked) sink entirely; the non-lock fault tried it once, then fell back to a warning.
  assert.deepEqual(sinkCalls, ['dispose_clones'])
  const byStep = new Map(warnings.map(w => [w.detail.step, w]))
  const locked = byStep.get('breaker_counters_event')
  assert.ok(locked)
  assert.equal(locked.code, 'KOVO_SESSION_CLOSE')
  assert.deepEqual(locked.detail, {
    runId,
    step: 'breaker_counters_event',
    // The real store path: drizzle wraps node:sqlite's BUSY (kept as its `cause`).
    errorName: 'DrizzleQueryError',
    failureKind: 'sqlite_lock',
    errorCode: 'SQLITE_BUSY',
    sink: 'run event sink skipped (store locked)',
  })
  const fault = byStep.get('dispose_clones')
  assert.ok(fault)
  assert.equal(fault.code, 'KOVO_SESSION_CLOSE')
  assert.equal(fault.detail.runId, runId)
  assert.equal(fault.detail.failureKind, 'exception')
  assert.equal(fault.detail.errorName, 'TypeError')
  assert.match(
    String(fault.detail.sink),
    /run event sink unavailable \(DrizzleQueryError, sqlite_lock SQLITE_BUSY\)/,
  )
})

test('SIGUSR2 writes one structured diagnostic to stderr and the process keeps running', async t => {
  const moduleUrl = pathToFileURL(
    resolve(import.meta.dirname, '../scripts/lib/cli-signal-report.ts'),
  ).href
  // The real handler on the real stderr; a later listener proves the process outlives the signal it just handled.
  const script = `import { installCliSignalReport } from ${JSON.stringify(moduleUrl)}
const state = { runId: 'run-diag-1', stage: 'scan', runPhase: 'investigation', runStatus: 'running' }
installCliSignalReport(state)
const keepAlive = setTimeout(() => {}, 60_000)
process.once('SIGUSR2', () => setImmediate(() => {
  clearTimeout(keepAlive)
  console.log('alive-after-signal')
}))
process.kill(process.pid, 'SIGUSR2')`
  const res = await spawnAsync(t, process.execPath, ['--input-type=module', '-e', script], {
    cwd: import.meta.dirname,
    signal: t.signal,
  })
  assert.equal(res.signal, null, 'SIGUSR2 never terminates the process')
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stdout, /alive-after-signal/)
  const lines = res.stderr.split('\n').filter(l => l.startsWith('[kovo] diagnostic '))
  assert.equal(lines.length, 1)
  const snapshot = JSON.parse(lines[0]!.slice('[kovo] diagnostic '.length)) as Record<
    string,
    unknown
  >
  assert.equal(snapshot.kind, 'kovo.cli.diagnostic')
  assert.equal(snapshot.signal, 'SIGUSR2')
  assert.equal(snapshot.runId, 'run-diag-1')
  assert.equal(snapshot.stage, 'scan')
  assert.equal(snapshot.runPhase, 'investigation')
  assert.equal(snapshot.runStatus, 'running')
  assert.equal(typeof snapshot.pid, 'number')
  assert.equal(typeof snapshot.uptimeMs, 'number')
  assert.equal(typeof snapshot.rssBytes, 'number')
  assert.equal(typeof snapshot.activeResources, 'object')
  assert.ok(Array.isArray(snapshot.jsStack), 'process.report supplies the JS stack')
})
