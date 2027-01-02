/**
 * A run that cannot be read now is still there. Each reader that acts on a missing run is asked twice: about a run that
 * never was, and about one whose row SQLite refuses to read (a real error of the real store).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import { eventsResponse } from '../src/actions/run-events.ts'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { scheduleFinalReport } from '../src/server/orchestration/execution-scheduling.ts'
import { Store } from '../src/server/store.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { placeRun } from './helpers/place-run.ts'
import { makeTempDir, withEnv } from './v4-tier-helpers.ts'

/** SQLite's own refusal, which the query error carries as its cause. */
const UNREADABLE = (error: unknown): boolean =>
  error instanceof Error && /no such table: runs/.test(String(error.cause))

function tempStore(t: TestContext): Store {
  const store = openPrimedStore(storeScratchDir('kovo-unreadable-run-'))
  t.after(() => {
    store.close()
    rmSync(store.directory, { recursive: true, force: true })
  })
  return store
}

function liveRun(store: Store): string {
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'app-a',
    seeds: ['http://127.0.0.1:9'],
  })
  const { id } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Stay there while the store is in trouble',
    capabilityTier: 1,
  } as Parameters<Store['createRun']>[0])
  placeRun(store, id, { phase: 'investigation', status: 'running' })
  return id
}

/** Until it is disposed, run rows can be read and the tenant that owns a run cannot. */
function unreadableTenants(store: Store): Disposable {
  store.client.exec('ALTER TABLE projects RENAME TO projects_away')
  return {
    [Symbol.dispose]: () => store.client.exec('ALTER TABLE projects_away RENAME TO projects'),
  }
}

/** Until it is disposed, `store` serves `tenantId` alone. */
function servingOnly(store: Store, tenantId: string): Disposable {
  const session = store.session as { tenantId?: string }
  session.tenantId = tenantId
  return { [Symbol.dispose]: () => void delete session.tenantId }
}

const answerOf = async (response: Response) => [
  response.status,
  [...response.headers],
  await response.text(),
]

/** Until it is disposed, no run row can be read. */
function unreadableRuns(store: Store): Disposable {
  store.client.exec('ALTER TABLE runs RENAME TO runs_away')
  return { [Symbol.dispose]: () => store.client.exec('ALTER TABLE runs_away RENAME TO runs') }
}

test('the timeline says "not found" for a missing run only', async t => {
  const store = tempStore(t)
  const runId = liveRun(store)
  const ask = (id: string) => runTimelineResponse(() => store, { kind: 'timeline', runId: id })

  const missing = ask(randomUUID())
  assert.deepEqual([missing.status, await missing.text()], [404, 'Run not found.'])
  {
    using _ = unreadableRuns(store)
    assert.throws(() => ask(runId), UNREADABLE)
  }
  assert.equal(ask(runId).status, 200)
})

test('the timeline tells a run of another tenant from one whose tenant cannot be read', async t => {
  const store = tempStore(t)
  const runId = liveRun(store)
  store.setRunTenant(runId, 'tenant-a')
  const ask = (id: string) => runTimelineResponse(() => store, { kind: 'timeline', runId: id })
  const missing = await answerOf(ask(randomUUID()))
  assert.equal(missing[0], 404)
  {
    using _ = servingOnly(store, 'tenant-b')
    assert.deepEqual(await answerOf(ask(runId)), missing)
  }
  {
    using _ = unreadableTenants(store)
    assert.throws(() => ask(runId), /no such table: (main\.)?projects/)
  }
  using _ = servingOnly(store, 'tenant-a')
  assert.equal(ask(runId).status, 200)
})

test('the live event stream says "not found" for a missing run only', async t => {
  await withEnv({ KOVO_DATA_DIR: makeTempDir(t, 'kovo-unreadable-run-stream-') }, async () => {
    const runtime = getAppRuntime()
    const { store } = runtime
    const runId = liveRun(store)
    const ask = (id: string) =>
      eventsResponse(new Request(`http://127.0.0.1/api/runs/${id}/events`), id)

    const missing = ask(randomUUID())
    assert.deepEqual([missing.status, await missing.text()], [404, 'Run not found.'])
    {
      using _ = unreadableRuns(store)
      assert.throws(() => ask(runId), UNREADABLE)
    }
    store.setRunTenant(runId, 'tenant-a')
    {
      using _ = servingOnly(store, 'tenant-b')
      assert.deepEqual(await answerOf(ask(runId)), await answerOf(ask(randomUUID())))
    }
    {
      using _ = unreadableTenants(store)
      assert.throws(() => ask(runId), /no such table: (main\.)?projects/)
    }
    const stream = ask(runId)
    assert.equal(stream.status, 200)
    await stream.body!.cancel()
    await runtime.dispose()
  })
})

test('a run whose row cannot be read gets no actor without a tenant', async t => {
  const store = tempStore(t)
  const runId = liveRun(store)
  store.setRunTenant(runId, 'tenant-a')
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(() => execution.stop())
  {
    using _ = unreadableRuns(store)
    assert.throws(() => execution.ensureRunActor(runId), UNREADABLE)
  }
  assert.equal(execution.getRunActor(runId), undefined)
  assert.equal(execution.ensureRunActor(runId).context.tenantId, 'tenant-a')
  assert.equal(execution.ensureRunActor(randomUUID()).state, 'queued')
})

for (const readable of [true, false])
  test(`a run that goes on is not disposed of after its report check (row readable: ${readable})`, async t => {
    const store = tempStore(t)
    const runId = liveRun(store)
    const run = store.run(runId)
    const execution = new Execution(store, { deterministicOnly: true })
    t.after(() => execution.stop())
    const actor = execution.ensureRunActor(run)
    execution.capabilityVaultFor(runId)
    const transaction = store.transaction.bind(store)
    let fault: Disposable | null = null
    // The run is in no verification, so the report check writes nothing; then the next read of the run fails.
    store.transaction = ((...args: Parameters<Store['transaction']>) => {
      const value = transaction(...args)
      if (!readable) fault ??= unreadableRuns(store)
      return value
    }) as Store['transaction']
    const report = t.mock.method(console, 'error', () => {})

    scheduleFinalReport(execution, run)
    await new Promise(resolve => setImmediate(resolve))
    store.transaction = transaction
    ;(fault as Disposable | null)?.[Symbol.dispose]()

    assert.equal(execution.getRunActor(runId), actor, 'the live run keeps its actor')
    assert.equal(execution.capabilityVaults.has(runId), true, 'the live run keeps its logins')
    assert.equal(report.mock.callCount(), readable ? 0 : 1, 'a failed read is reported')
  })
