/**
 * P0-3: a SQLite lock in a close step (and in the `seam.close.step_failed` event sink) fails fast with one structured
 * `KOVO_SESSION_CLOSE` warning and never blocks the later close steps (Tier 2 hook, run settlement); `kill -USR2` on a
 * scan process writes one structured diagnostic line and the process keeps running.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

/** node:sqlite's real lock shape: `ERR_SQLITE_ERROR` with primary result code 5 (`SQLITE_BUSY`). */
const sqliteBusy = (): Error =>
  Object.assign(new Error('database is locked'), {
    code: 'ERR_SQLITE_ERROR',
    errcode: 5,
    errstr: 'database is locked',
  })

/** `storage` with some methods overridden (every other member bound to the real store). */
function overlay(storage: Store, overrides: Partial<Record<keyof Store, unknown>>): Store {
  return new Proxy(storage, {
    get(target, prop) {
      if (Object.hasOwn(overrides, prop)) return overrides[prop as keyof Store]
      const value: unknown = Reflect.get(target, prop, target)
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
}

test('a SQLite lock in a close step and in the event sink fails fast; Tier 2 and run settlement still run', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-close-failfast-'))
  const real = new Store(dir)
  const { runId } = await setupApprovedRun(real, {
    environment: 'public',
    seeds: ['https://close.example.test'],
    tier: 2,
    budgetRequests: 10,
  })
  real.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    real.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const sinkCalls: string[] = []
  const storage = overlay(real, {
    event: (id: string, kind: string, message: string, detail?: Record<string, unknown>) => {
      // A locked close step event, and a locked failure sink for a non-lock step fault.
      if (kind === 'broker.origin_breaker_counters') throw sqliteBusy()
      if (kind === 'seam.close.step_failed') {
        sinkCalls.push(String(detail?.step))
        throw sqliteBusy()
      }
      return real.event(id, kind, message, detail)
    },
  })
  const warnings: Array<{ message: string; code: string; detail: Record<string, unknown> }> = []
  t.mock.method(process, 'emitWarning', (message: string, opts: { code: string; detail: string }) => {
    warnings.push({ message, code: opts.code, detail: JSON.parse(opts.detail) as Record<string, unknown> })
  })
  const graph = composeRun(
    {
      storage,
      broker: { executeHttp: async () => Promise.reject(new Error('no network')) } as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage: real }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    real.run(runId),
  )
  const session = openRunSession(graph, real.run(runId), createLlmTurnSource())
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
      adjudicator: { kind: 'unavailable', reason: 'engine_failed' },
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
  assert.equal(real.run(runId).status, 'complete', 'run settlement runs after the locked close step')

  // The lock step skipped the (locked) sink entirely; the non-lock fault tried it once, then fell back to a warning.
  assert.deepEqual(sinkCalls, ['dispose_clones'])
  const byStep = new Map(warnings.map(w => [w.detail.step, w]))
  const locked = byStep.get('breaker_counters_event')
  assert.ok(locked)
  assert.equal(locked.code, 'KOVO_SESSION_CLOSE')
  assert.deepEqual(locked.detail, {
    runId,
    step: 'breaker_counters_event',
    errorName: 'Error',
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
  assert.match(String(fault.detail.sink), /run event sink unavailable \(Error, sqlite_lock SQLITE_BUSY\)/)
})

test('SIGUSR2 writes one structured diagnostic to stderr and the process keeps running', async () => {
  const moduleUrl = pathToFileURL(resolve(import.meta.dirname, '../scripts/lib/cli-signal-report.ts')).href
  const child = spawn(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `import { installCliSignalReport } from ${JSON.stringify(moduleUrl)}
const state = { runId: 'run-diag-1', stage: 'scan', runPhase: 'investigation', runStatus: 'running' }
installCliSignalReport(state)
process.stdin.resume()
process.stdin.on('end', () => { console.log('alive-after-signal'); process.exit(0) })
console.log('ready')`,
    ],
    { stdio: ['pipe', 'pipe', 'pipe'] },
  )
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()))
  const diagnostic = new Promise<string>(resolveLine => {
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString()
      const line = stderr.split('\n').find(l => l.startsWith('[kovo] diagnostic '))
      if (line) resolveLine(line)
    })
  })
  await new Promise<void>(ready => {
    child.stdout.on('data', () => {
      if (stdout.includes('ready')) ready()
    })
  })
  child.kill('SIGUSR2')
  const line = await diagnostic
  const snapshot = JSON.parse(line.slice('[kovo] diagnostic '.length)) as Record<string, unknown>
  assert.equal(snapshot.kind, 'kovo.cli.diagnostic')
  assert.equal(snapshot.signal, 'SIGUSR2')
  assert.equal(snapshot.pid, child.pid)
  assert.equal(snapshot.runId, 'run-diag-1')
  assert.equal(snapshot.stage, 'scan')
  assert.equal(snapshot.runPhase, 'investigation')
  assert.equal(snapshot.runStatus, 'running')
  assert.equal(typeof snapshot.uptimeMs, 'number')
  assert.equal(typeof snapshot.rssBytes, 'number')
  assert.equal(typeof snapshot.activeResources, 'object')
  assert.ok(Array.isArray(snapshot.jsStack), 'process.report supplies the JS stack')
  child.stdin.end()
  const [code, signal] = await new Promise<[number | null, NodeJS.Signals | null]>(done =>
    child.on('exit', (c, s) => done([c, s])),
  )
  assert.equal(signal, null, 'SIGUSR2 never terminates the process')
  assert.equal(code, 0)
  assert.match(stdout, /alive-after-signal/)
})
