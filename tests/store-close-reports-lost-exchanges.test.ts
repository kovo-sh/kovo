/**
 * Requests that were sent and are still queued when the store closes: `close()` saves them, or says how many it could
 * not save. A real store file is locked by another connection, or has no page left.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { AppRuntime, Store } from '../src/server/app-runtime.ts'
import { runNode } from './helpers/drainer-fixture.ts'
import { admitTestRepos, makeTestRepo } from './helpers/repo-admission.ts'
import { HARDENED_NODE_FLAGS, spawnKovoServer } from './helpers/kovo-server.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

type Fault = 'none' | 'locked' | 'full'
const ROOT = resolve(import.meta.dirname, '..')
const CAUSE = { locked: /database is locked/, full: /database or disk is full/ }

async function scanning(t: TestContext) {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-store-close-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const store = new Store(dataDir, { busyDeadlineMs: 0 })
  store.client.exec('PRAGMA busy_timeout = 0')
  const { runId } = await setupApprovedRun(store)
  const run = store.run(runId)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'worker', 'Work')
  const { origin } = run.candidates[0]!
  const send = () =>
    store.recordExchange({
      ...{ runId, assignmentId: worker.id, scopeRevision: run.scopeRevision, origin },
      ...{ finalOrigin: origin, redirectOrigins: [], method: 'GET', pathAndQuery: '/' },
      ...{ personaHandle: null, reqHeaders: {}, status: 200, durationMs: 1 },
      ...{ mediaType: 'text/plain', respHeaders: {}, body: 'x'.repeat(20_000), extent: 'whole' },
    })
  /** What a later process finds: exchange rows, and exchanges given up on but charged to the run with an event. */
  const saved = () => {
    const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
    const count = (from: string) =>
      (db.prepare(`SELECT count(*) AS n FROM ${from}`).get() as { n: number }).n
    const found = {
      rows: count('broker_exchanges'),
      charged: count("events WHERE kind = 'broker.exchange_dead_letter'"),
    }
    db.close()
    return found
  }
  const breakStore = (fault: Fault) => {
    if (fault === 'full') {
      const { page_count: pages } = store.client.prepare('PRAGMA page_count').get() as {
        page_count: number
      }
      store.client.exec(`PRAGMA max_page_count = ${pages}`)
    }
    if (fault === 'locked') {
      const other = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
      other.exec('BEGIN IMMEDIATE')
      t.after(() => other.close())
    }
  }
  return { dataDir, store, send, saved, breakStore }
}

/** `background`: the queue already failed to save them once by itself, as it does between two requests. */
for (const when of ['at once', 'background'] as const)
  for (const fault of ['none', 'locked', 'full'] as const)
    test(`close() with three queued exchanges, store ${fault}, ${when}`, async t => {
      const { store, dataDir, send, saved, breakStore } = await scanning(t)
      breakStore(fault)
      for (let i = 0; i < 3; i += 1) send()
      if (when === 'background') await new Promise(done => setImmediate(done))

      const closed = store.close()

      const { rows, charged } = saved()
      assert.equal(rows, fault === 'none' ? 3 : 0)
      if (fault === 'none') assert.deepEqual(closed, { ok: true, value: undefined })
      else {
        assert.ok(!closed.ok)
        assert.equal(closed.error.kind, 'exchanges_not_saved')
        assert.ok(closed.error.count > 0)
        assert.equal(closed.error.count + charged, 3, 'every request is accounted for')
        const { cause } = closed.error
        assert.match(`${String(cause)} ${String((cause as Error).cause)}`, CAUSE[fault])
      }
      assert.equal(store.close(), closed, 'a second close says the same')
      if (fault !== 'locked') new Store(dataDir).close() // the process lock is free again
    })

for (const fault of ['none', 'locked'] as const)
  test(`dispose() reports the exchanges of a store that is ${fault}`, async t => {
    const { store, dataDir, send, breakStore } = await scanning(t)
    const runtime = new AppRuntime({ dataDir, store, maintenance: false })
    breakStore(fault)
    send()
    const { storeClosed, errors } = await runtime.dispose()
    assert.equal(storeClosed, true)
    if (fault === 'none') assert.deepEqual(errors, [])
    else {
      assert.equal(errors.length, 1)
      assert.match(errors[0]!, /^store-close: 1 exchange\(s\) were not saved: /)
    }
  })

/** Loaded into a real process: its shutdown sends one more request, which a full disk then keeps out of the store. */
const LAST_REQUEST = `
  const timer = setInterval(() => {
    const [runtime] = globalThis[Symbol.for('kovo.appRuntime')]?.values() ?? []
    if (!runtime) return
    clearInterval(timer)
    runtime.registerDisposer('last request', () => {
      const { store } = runtime
      if (process.env.TEST_DISK === 'full')
        for (const table of ['broker_exchanges', 'events'])
          store.client.exec('CREATE TRIGGER full_' + table + ' BEFORE INSERT ON ' + table +
            " BEGIN SELECT RAISE(ABORT, 'simulated full disk'); END")
      const run = store.run(process.env.TEST_RUN)
      const { origin } = run.candidates[0]
      store.recordExchange({
        runId: run.id, assignmentId: store.workerList(run.id)[0].id, scopeRevision: run.scopeRevision,
        origin, finalOrigin: origin, redirectOrigins: [], method: 'GET', pathAndQuery: '/', personaHandle: null,
        reqHeaders: {}, status: 200, durationMs: 1, mediaType: 'text/plain', respHeaders: {}, body: 'x', extent: 'whole',
      })
    })
  }, 1)`
const PRELOAD = ['--import', `data:text/javascript,${encodeURIComponent(LAST_REQUEST)}`]
const LOST = /Shutdown: store-close: 1 exchange\(s\) were not saved: .*/

async function stoppedProcess(t: TestContext, disk: 'fine' | 'full') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-shutdown-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dataDir = join(root, 'out', 'data')
  const store = new Store(dataDir)
  const { runId } = await setupApprovedRun(store)
  const run = store.run(runId)
  store.makeWorker(run, 'investigation', run.candidates[0]!, 'worker', 'Work')
  store.close()
  const env = {
    ...process.env,
    ...{ TEST_RUN: runId, TEST_DISK: disk, KOVO_OFFLINE: '1', KOVO_ALLOW_LOCAL_LAB: '1' },
    ...{ KOVO_STATE_DIR: join(root, 'state'), KOVO_NODE_LOCKS_DIR: join(root, 'node-locks') },
  }
  return { root, dataDir, env }
}

const built = existsSync(join(ROOT, 'build/server/server.js'))
for (const disk of ['fine', 'full'] as const) {
  const check = (output: string) =>
    disk === 'full' ? assert.match(output, LOST) : assert.doesNotMatch(output, /were not saved/)

  test(
    `a stopped server says what it lost, disk ${disk}`,
    { skip: built ? false : 'build/server/server.js not built (run `npm run build`)' },
    async t => {
      const { dataDir, env } = await stoppedProcess(t, disk)
      const server = await spawnKovoServer({
        ...{ dataDir, env, cwd: ROOT, nodeArgs: [...HARDENED_NODE_FLAGS, ...PRELOAD] },
        teardown: { defer: fn => t.after(fn) },
      })
      server.child.kill('SIGTERM')
      const [code] = await once(server.child, 'close')
      assert.equal(code, 0)
      check(server.output())
    },
  )

  test(`an ended kovo scan says what it lost, disk ${disk}`, async t => {
    const { root, env } = await stoppedProcess(t, disk)
    const scanEnv = { ...env, HOME: join(root, 'home'), KOVO_DATA_DIR: join(root, 'operator') }
    admitTestRepos(scanEnv)
    const r = await runNode(
      t,
      [
        ...[...HARDENED_NODE_FLAGS, ...PRELOAD, join(ROOT, 'scripts/cli.ts')],
        // An unknown run to resume ends the scan before it asks a model.
        ...['scan', '--origin', 'http://127.0.0.1:9', '--resume-run', 'no-such-run'],
        ...['--repo', makeTestRepo(t), '--output-dir', join(root, 'out')],
      ],
      scanEnv,
      ROOT,
    )
    assert.equal(r.code, 1, r.stderr)
    assert.match(r.stderr, /Scan failed: Run not found/)
    assert.doesNotMatch(
      r.stderr,
      /recovery failed/i,
      'the store the scan opened is the one recovered',
    )
    check(r.stderr)
  })
}
