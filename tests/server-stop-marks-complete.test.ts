/**
 * A scan whose server stops under it was cut off: it is never stored or shown as complete, its report says what happened, and it can
 * be resumed. A whole scan in virtual time, the real `scripts/serve.ts` ended by SIGTERM, and a scan its user paused. Only the
 * target and the model are stand-ins, on loopback or in the simulation.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { determineExitCode } from '../packages/cli/src/runs.mjs'
import { scanLines, scanOverview } from '../packages/cli/src/scan-overview.mjs'
import { PLAIN_MARKS } from '../packages/cli/src/terminal-progress.mjs'
import { cliScanVerdict } from '../scripts/lib/cli-scan-termination.ts'
import type { ReportBody } from '../src/domain.ts'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { readRunProgress } from '../src/server/app/rpc/run-progress.ts'
import { Execution } from '../src/server/execution.ts'
import { Store } from '../src/server/store.ts'
import { HARDENED_NODE_FLAGS, spawnKovoServer } from './helpers/kovo-server.ts'
import { placeRun } from './helpers/place-run.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { withEnv } from './helpers/with-env.ts'
import { labEnv, simulateScan } from './sim/sim-scan.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ROOT = resolve(import.meta.dirname, '..')
const PRELOAD = new URL('./helpers/unbuilt-server-preload.mjs', import.meta.url).href
const CUT_OFF = /cut off when the Kovo server stopped/

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-server-stop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const lastReport = (store: Store, runId: string) => {
  const sql = 'SELECT partial, body FROM reports WHERE run_id = ? ORDER BY version DESC LIMIT 1'
  const row = store.client.prepare(sql).get(runId)
  assert.ok(row !== undefined, 'a report was saved')
  const { gaps } = JSON.parse(String(row['body'])) as ReportBody
  return { partial: row['partial'] !== 0, gaps: gaps.join('\n') }
}

const eventsOf = (store: Store, runId: string) => store.eventsAfter(runId, 0, 10_000)

function progressOf(store: Store, runId: string) {
  const { run, assignments } = store.runDetail(runId)
  return { run, ...readRunProgress(store, run, assignments) }
}

/** Everything a stopped server may leave of the scan it cut off, read from the store the next server opens. */
function assertCutOff(store: Store, runId: string): void {
  for (const when of ['as the server left it', 'after the next start'] as const) {
    if (when === 'after the next start') store.recover()
    const { run, phase, progress } = progressOf(store, runId)
    assert.deepEqual([run.status, run.phase, phase], ['paused', 'investigation', 'investigation'], when)
    assert.equal(progress.parts.main.kind, 'halted', when)
    assert.deepEqual([progress.parts.judging.kind, progress.parts.report.kind], ['ahead', 'ahead'])
    const data = { run, progress, approvals: [], findings: [] }
    const view = { columns: 100, marks: PLAIN_MARKS }
    assert.doesNotMatch(scanLines(scanOverview('', data), view).join('\n'), /complete/)
    assert.equal(determineExitCode([], 'high', run.status), 1)
    assert.equal(cliScanVerdict(store, runId, 0, run.status).exitCode, 1)
  }
  const kinds = eventsOf(store, runId).map(e => e.kind)
  assert.ok(kinds.includes('report.partial') && !kinds.includes('report.complete'))
  assert.equal(kinds.filter(kind => kind === 'interrupted').length, 1)
  const report = lastReport(store, runId)
  assert.equal(report.partial, true)
  assert.match(report.gaps, CUT_OFF)
  const workers = store.runDetail(runId).assignments.filter(a => a.phase === 'investigation')
  assert.ok(workers.length > 0 && workers.every(a => a.status !== 'complete'))
}

test('a scan whose server stops is paused and says that it was cut off, until it goes on', async t => {
  const keepDir = tempDir(t)
  const stop = new AbortController()
  const scan = await simulateScan({
    ...{ seed: 3, twin: 'vulnerable', budgetUsd: 5, maxDurationMs: 300_000, keepDir },
    profiles: [{ id: 'p1', fault: () => undefined }],
    signal: stop.signal,
    onTargetRequest: () => void stop.abort(new Error('execution stopped')),
  })
  assert.equal(scan.stopReason, 'upstream_aborted')
  const store = new Store(keepDir, { autoRecover: false })
  t.after(() => store.close())
  assertCutOff(store, scan.runId)

  store.command({ requestId: randomUUID(), runId: scan.runId, action: 'resume' })
  assert.equal(progressOf(store, scan.runId).progress.parts.main.kind, 'at_work')
  store.writeReport(store.run(scan.runId), false)
  assert.doesNotMatch(lastReport(store, scan.runId).gaps, CUT_OFF, 'a resumed scan takes it back')
})

test('a scan that an earlier version stored as complete when its server stopped shows its cut', async t => {
  const store = new Store(tempDir(t))
  t.after(() => store.close())
  const { runId } = await setupApprovedRun(store)
  store.event(runId, 'v9.option7.completed', 'x', { stopReason: 'upstream_aborted' })
  store.event(runId, 'report.partial', 'x')
  placeRun(store, runId, { status: 'complete' })
  assert.equal(progressOf(store, runId).progress.parts.main.kind, 'halted')
})

test('a session that a changed scope replaced does not halt the part its successor works on', async t => {
  const store = new Store(tempDir(t))
  t.after(() => store.close())
  const { runId } = await setupApprovedRun(store)
  placeRun(store, runId, { status: 'running', phase: 'investigation' })
  store.event(runId, 'v9.option7.completed', 'x', { stopReason: 'upstream_aborted' })
  store.event(runId, 'run.session.superseded', 'x')
  assert.equal(progressOf(store, runId).progress.parts.main.kind, 'at_work')
})

async function listen(t: TestContext, handler: RequestListener): Promise<string> {
  const server = createServer(handler).listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** A paused run over a loopback target, and a model that takes each question and never answers. */
async function heldScan(t: TestContext) {
  const root = tempDir(t)
  const dataDir = join(root, 'data')
  mkdirSync(dataDir)
  const asked = Promise.withResolvers<void>()
  const model = await listen(t, req => {
    req.resume()
    if (req.method === 'POST') asked.resolve()
  })
  const target = await listen(t, (_req, res) => {
    res.setHeader('content-type', 'application/json').end('{"ok":true}')
  })
  // A `docker` that has no engine; `/health` of a server that is told of none is good.
  const { PATH } = labEnv(root)
  const env = {
    KOVO_DATA_DIR: dataDir,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_NODE_LOCKS_DIR: join(root, 'node-locks'),
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_ALLOW_LOCAL_LAB: '1',
    DOCKER_HOST: undefined,
    PATH,
  }
  const store = new Store(dataDir)
  await seedEnabledModelProfile(store, { endpoint: `${model}/v1` })
  const { runId } = await setupApprovedRun(store, { seeds: [target] })
  placeRun(store, runId, { status: 'paused' })
  return { dataDir, env, store, runId, asked: asked.promise }
}

test('the real server, ended by SIGTERM while the model is at work', async t => {
  const { dataDir, env, store, runId, asked } = await heldScan(t)
  store.close()
  const server = await spawnKovoServer({
    ...{ dataDir, cwd: ROOT, teardown: { defer: fn => t.after(fn) } },
    nodeArgs: [...HARDENED_NODE_FLAGS, '--import', PRELOAD],
    env: { ...env, KOVO_TEST_RESUME_RUN: runId },
  })
  const exited = once(server.child, 'exit')
  await Promise.race([asked, exited.then(() => assert.fail(server.output()))])
  server.child.kill('SIGTERM')
  assert.deepEqual(await exited, [0, null], server.output())
  const after = new Store(dataDir, { autoRecover: false })
  t.after(() => after.close())
  assertCutOff(after, runId)
})

test('a scan that its user paused stays paused, and no server is blamed', async t => {
  const { dataDir, env, store, runId, asked } = await heldScan(t)
  using _env = withEnv(env)
  const runtime = new AppRuntime({ dataDir, store, maintenance: false })
  const engine = new Execution(store, { runtime })
  t.after(async () => {
    await engine.stop()
    await runtime.dispose()
    store.close()
  })
  await engine.start()
  store.command({ requestId: randomUUID(), runId, action: 'resume' })
  await asked
  store.command({ requestId: randomUUID(), runId, action: 'pause' })
  await engine.stop()
  const events = eventsOf(store, runId)
  const end = events.find(e => e.kind === 'v9.option7.completed')
  assert.equal(end?.detail?.['stopReason'], 'upstream_aborted')
  assert.equal(store.run(runId).status, 'paused')
  assert.equal(progressOf(store, runId).progress.parts.main.kind, 'halted')
  assert.ok(events.every(e => e.kind !== 'interrupted' && !CUT_OFF.test(e.message)))
})
