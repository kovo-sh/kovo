/**
 * An emergency stop while the store cannot say which tenant owns a run. "Unreadable" is not "no tenant": the run is
 * paused, no new work starts for it, and its live event stream is refused. The fault is a real SQL error (the
 * `projects` table the tenant lookup joins is renamed away), so nothing in Kovo is stubbed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { Execution } from '../src/server/execution.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { pauseRunsForKillSwitch } from '../src/server/run-actor.ts'
import type { Store } from '../src/server/store.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { placeRun } from './helpers/place-run.ts'

function tempStore(t: TestContext): Store {
  const store = openPrimedStore(storeScratchDir('kovo-kill-switch-fault-'))
  t.after(() => {
    store.close()
    rmSync(store.directory, { recursive: true, force: true })
  })
  return store
}

function runningRun(store: Store, tenantId: string): string {
  const project = store.createProject({
    requestId: randomUUID(),
    name: `App of ${tenantId}`,
    seeds: ['https://app.example.test'],
    environment: 'public',
  })
  store.setProjectTenant(project.id, tenantId)
  const { id } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Stop when told to',
    capabilityTier: 1,
  } as Parameters<Store['createRun']>[0])
  placeRun(store, id, { phase: 'investigation', status: 'running' })
  return id
}

function breakTenantLookup(store: Store, runId: string): void {
  store.client.exec('ALTER TABLE projects RENAME TO projects_unreadable')
  assert.throws(() => store.getRunTenant(runId), /no such table/)
}

const trip = { tenantId: 'tenant-a', reason: 'incident' }

function pause(store: Store) {
  const events: { runId: string; detail: Record<string, unknown> | undefined }[] = []
  const disposed: string[] = []
  pauseRunsForKillSwitch(
    store,
    trip,
    (runId, _kind, _message, detail) => events.push({ runId, detail }),
    runId => disposed.push(runId),
  )
  return { events, disposed }
}

test('a tenant kill switch pauses only that tenant while tenants are readable', t => {
  const store = tempStore(t)
  const own = runningRun(store, 'tenant-a')
  const other = runningRun(store, 'tenant-b')

  const { events, disposed } = pause(store)

  assert.deepEqual(disposed, [own])
  assert.deepEqual(events, [{ runId: own, detail: trip }])
  assert.equal(store.run(own).status, 'paused')
  assert.equal(store.run(other).status, 'running')
})

test('a tenant kill switch pauses a run whose tenant cannot be read', t => {
  const store = tempStore(t)
  const runId = runningRun(store, 'tenant-a')
  breakTenantLookup(store, runId)

  const { events, disposed } = pause(store)

  assert.equal(store.run(runId).status, 'paused')
  assert.deepEqual(disposed, [runId])
  assert.equal(events.length, 1)
  assert.equal(events[0]!.detail?.tenantId, null)
  assert.match(String(events[0]!.detail?.tenantLookupError), /no such table/)
})

test('the scheduler starts nothing for a run whose tenant cannot be read', async t => {
  const store = tempStore(t)
  const runId = runningRun(store, 'tenant-a')
  const execution = new Execution(store)
  t.after(() => execution.stop())
  breakTenantLookup(store, runId)

  execution.wake()

  assert.equal(execution.getRunActor(runId), undefined)
  const failed = store
    .eventsAfter(runId, 0, 100)
    .find(event => event.kind === 'run.wake_step_failed')
  assert.match(JSON.stringify(failed), /runnable_drive.*no such table/)
})

async function eventStreams(t: TestContext, store: Store) {
  const reached: string[] = []
  const killSwitch = new GlobalKillSwitch()
  const { local, origin } = await listenOnFreePort(port =>
    createKovoLocalServer({
      app: {
        fetch: async (req: Request) => {
          reached.push(new URL(req.url).pathname)
          return new Response('stream')
        },
      },
      directory: store.directory,
      port,
      store,
      killSwitch,
    }),
  )
  t.after(() => {
    local.server.closeAllConnections()
    local.server.close()
  })
  const open = async (runId: string) => {
    const res = await fetch(`${origin}/api/runs/${runId}/events`, {
      headers: { cookie: `kovo_local=${local.token}` },
    })
    return { status: res.status, text: await res.text() }
  }
  return { killSwitch, open, reached }
}

test('the live event stream is refused when the tenant of its run cannot be read', async t => {
  const store = tempStore(t)
  const own = runningRun(store, 'tenant-a')
  const other = runningRun(store, 'tenant-b')
  const { killSwitch, open, reached } = await eventStreams(t, store)
  killSwitch.trip({ ...trip, trippedBy: 'test' })

  assert.match((await open(own)).text, /KILL_SWITCH_TRIPPED/)
  assert.deepEqual(await open(other), { status: 200, text: 'stream' })
  assert.equal(reached.length, 1)

  breakTenantLookup(store, own)
  for (const runId of [own, other]) {
    const refused = await open(runId)
    assert.equal(refused.status, 503)
    assert.equal(JSON.parse(refused.text).code, 'RUN_TENANT_UNREADABLE')
  }
  assert.equal(reached.length, 1, 'a refused stream never reaches the app')
})

test('the event stream of an unknown run answers 404 without reaching the app', async t => {
  const { open, reached } = await eventStreams(t, tempStore(t))
  assert.deepEqual(await open(randomUUID()), { status: 404, text: 'Run not found.' })
  assert.deepEqual(reached, [])
})
