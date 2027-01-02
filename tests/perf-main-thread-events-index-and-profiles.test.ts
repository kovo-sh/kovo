/**
 * Two reads the main thread repeated: the whole event list of a run on every request (`hasExplicitEnvironmentMode`), and
 * the model profiles and providers on every scheduler wake. The first has an index now; the second reads the tables again
 * only after they may have changed, and sees every change on the very next wake.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { setModelProfilePrioritiesInStore } from '../src/server/app/rpc/models.ts'
import { Execution } from '../src/server/execution.ts'
import { providerAccountIdText } from '../src/server/core/ids/provider-account-id.ts'
import { rotateModelProviderKey } from '../src/server/runtime/llm/model-providers.ts'
import {
  deleteModelProfile,
  recordProfileFailure,
  recordProfileSuccess,
  setModelProfileEnabled,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { modelProfiles } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'

const INDEX = 'events_run_kind_id'

function tempDir(t: TestContext): string {
  const env = withEnv({ KOVO_CREDENTIALS_DIR: undefined })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-main-thread-reads-'))
  t.after(() => {
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  return dir
}

function openStore(t: TestContext, dir: string): Store {
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => storage.close())
  return storage
}

function createRun(storage: Store): string {
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Reads', seeds: ['http://127.0.0.1:9'] },
  })
  return storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'g', capabilityTier: 1 },
  } as Parameters<Store['createRun']>[0]).id
}

/** The SQL `storage` prepares while `act` runs. */
function statementsOf(storage: Store, act: () => void): string[] {
  const seen: string[] = []
  const { client } = storage
  const prepare = client.prepare
  client.prepare = (sql: string) => {
    seen.push(sql)
    return prepare(sql)
  }
  try {
    act()
  } finally {
    Reflect.deleteProperty(client, 'prepare')
  }
  return seen
}

const KIND = 'probe.kind'

function assertKindLookupUsesIndex(storage: Store, runId: string): void {
  const [sql, ...others] = statementsOf(storage, () => storage.eventsOfKinds(runId, [KIND]))
  assert.ok(sql)
  assert.deepEqual(others, [])
  const plan = storage.client
    .prepare(`EXPLAIN QUERY PLAN ${sql}`)
    .all(storage.workspace.id, runId, KIND)
    .map(row => String(row['detail']))
  assert.deepEqual(plan, [`SEARCH events USING INDEX ${INDEX} (run_id=? AND kind=?)`])
}

test('a lookup by kind reads one kind of event through the index, and answers as before', t => {
  const storage = openStore(t, tempDir(t))
  const runId = createRun(storage)
  const otherId = createRun(storage)
  for (const kind of ['b.second', 'a.first', 'b.second'])
    storage.event(runId, kind, `message of ${kind}`, { kind })
  assertKindLookupUsesIndex(storage, runId)
  assert.deepEqual(storage.eventsOfKinds(runId, [KIND]), [])

  storage.event(runId, KIND, 'message', { n: 1 })
  assert.deepEqual(storage.eventsOfKinds(runId, [KIND]), [{ kind: KIND, detail: { n: 1 } }])
  assert.deepEqual(storage.eventsOfKinds(otherId, [KIND]), [])

  // Reads of all events of a run keep the order they were written in, whatever index serves them.
  const ids = storage.runTelemetryRows.coverageTelemetry(runId).events.map(event => event.id)
  assert.deepEqual(
    ids,
    ids.toSorted((a, b) => a - b),
  )
  assert.deepEqual(
    storage.eventsAfter(runId, 0).map(event => event.id),
    ids,
  )
})

test('a failed lookup by kind throws: it never reads as no events', t => {
  const storage = openStore(t, tempDir(t))
  const runId = createRun(storage)
  storage.client.exec('ALTER TABLE events RENAME TO events_gone')
  assert.throws(() => storage.eventsOfKinds(runId, [KIND]))
})

test('a database of form 17 gains the index in the numbered step, with its events', t => {
  const dir = tempDir(t)
  const before = openStore(t, dir)
  const runId = createRun(before)
  before.event(runId, KIND, 'message', { n: 1 })
  for (const kind of ['z.last', 'a.first', 'm.middle']) before.event(runId, kind, kind, {})
  const events = before.eventsAfter(runId, 0)
  before.close()
  const old = new DatabaseSync(join(dir, 'kovo.sqlite'))
  old.exec(`DROP INDEX ${INDEX}; PRAGMA user_version = 17`)
  old.close()

  const storage = openStore(t, dir)
  assert.deepEqual(storage.migrationReport.applied, [
    { version: 18, name: 'v18_events_run_kind_index' },
    { version: 19, name: 'v19_patch_trial_job' },
    { version: 20, name: 'v20_steps_and_patches' },
    { version: 21, name: 'v21_unfinished_checks' },
    { version: 22, name: 'v22_mvp_cleanup' },
    { version: 23, name: 'v23_run_llm_costs' },
    { version: 24, name: 'v24_parked_approvals_and_write_rules' },
  ])
  assertKindLookupUsesIndex(storage, runId)
  assert.deepEqual(storage.eventsOfKinds(runId, [KIND]), [{ kind: KIND, detail: { n: 1 } }])
  assert.deepEqual(storage.eventsAfter(runId, 0), events)
  assert.deepEqual(
    storage.runTelemetryRows.coverageTelemetry(runId).events.map(event => event.id),
    events.map(event => event.id),
  )
})

/** An execution over one live run, whose `wake()` returns the profiles that wake gave the run. */
function wakeFixture(t: TestContext, storage: Store) {
  const runId = createRun(storage)
  mountSourceRepo(storage.directory, storage.run(runId).projectId)
  placeRun(storage, runId, { phase: 'investigation', status: 'running' })
  let given: readonly ResolvedModelProfile[] | null = null
  class RecordingExecution extends Execution {
    override startThreatModel(...[, profiles]: Parameters<Execution['startThreatModel']>): void {
      given = profiles
    }
  }
  const execution = new RecordingExecution(storage, { backend: stubWorkerBackend() })
  t.after(() => execution.stop())
  return {
    wake(): readonly ResolvedModelProfile[] {
      given = null
      execution.wake()
      assert.ok(given, 'the wake started the run')
      return given
    },
  }
}

/** How often each table of the model settings was read, in full or by row. */
const settingsReads = (statements: readonly string[]): number =>
  statements.filter(sql => /from "model_(?:profiles|providers)"/.test(sql)).length

test('wakes without a change reuse the profiles; each change of the settings is in the very next wake', async t => {
  const storage = openStore(t, tempDir(t))
  const first = await seedEnabledModelProfile(storage, { name: 'First' })
  const second = await seedEnabledModelProfile(storage, { name: 'Second' })
  const { wake } = wakeFixture(t, storage)
  const names = () => wake().map(profile => profile.name)
  const firstNow = () => wake().find(profile => profile.id === first)
  const providerId = storage.modelProfileRows.find(first)?.providerId
  assert.ok(providerId)

  setModelProfilePrioritiesInStore([first, second], storage)
  const initial = wake()
  assert.deepEqual(
    initial.map(profile => profile.name),
    ['First', 'Second'],
  )
  const reads = statementsOf(storage, () => {
    // An event of this store is a write too, but not one of the settings.
    placeRun(storage, createRun(storage), { status: 'paused' })
    assert.deepEqual(wake(), initial)
    assert.deepEqual(wake(), initial)
  })
  assert.equal(settingsReads(reads), 0)

  setModelProfilePrioritiesInStore([second, first], storage)
  assert.equal(settingsReads(statementsOf(storage, wake)), 1, 'only the changed table is read')
  assert.deepEqual(names(), ['Second', 'First'])

  recordProfileFailure(first, 'HTTP 503', true, storage)
  assert.equal(firstNow()?.healthState, 'open')
  recordProfileSuccess(first, storage)
  assert.equal(firstNow()?.healthState, 'closed')

  rotateModelProviderKey(
    { providerId: providerAccountIdText(providerId), key: 'sk-rotated-fixture-key' },
    storage,
  )
  assert.equal(firstNow()?.key, 'sk-rotated-fixture-key')

  storage.modelProviderRows.update(providerId, { endpoint: 'http://127.0.0.1:10/v1' })
  const moved = storage.modelProviderRows.list().find(provider => provider.id === providerId)
  assert.equal(moved?.endpoint, 'http://127.0.0.1:10/v1')
  storage.modelProviderRows.update(providerId, { endpoint: 'http://127.0.0.1:9/v1' })
  storage.modelProviderRows.setKeyHealth(providerId, {
    ...{ keyHealth: 'rejected', keyError: 'HTTP 401', keyHealthAt: 1 },
  })
  const unhealthy = storage.modelProviderRows.list().find(provider => provider.id === providerId)
  assert.equal(unhealthy?.keyHealth, 'rejected')

  // A write that goes around the repository is seen all the same.
  storage.db.update(modelProfiles).set({ maxTokens: 777 }).where(eq(modelProfiles.id, first)).run()
  assert.equal(firstNow()?.maxTokens, 777)
  storage.client.exec(`UPDATE model_providers SET endpoint = 'http://127.0.0.1:11/v1'`)
  const endpoints = storage.modelProviderRows.list().map(provider => provider.endpoint)
  assert.deepEqual([...new Set(endpoints)], ['http://127.0.0.1:11/v1'])
  storage.client.exec(`UPDATE model_providers SET endpoint = 'http://127.0.0.1:9/v1'`)

  setModelProfileEnabled(first, false, storage)
  assert.deepEqual(names(), ['Second'])
  setModelProfileEnabled(first, true, storage)
  assert.deepEqual(names(), ['Second', 'First'])

  await seedEnabledModelProfile(storage, { name: 'Third' })
  assert.deepEqual(names(), ['Third', 'Second', 'First'])
  deleteModelProfile(second, storage)
  assert.deepEqual(names(), ['Third', 'First'])
})

test('a cooldown ends by the clock, not by a write of the settings', async t => {
  const storage = openStore(t, tempDir(t))
  const id = await seedEnabledModelProfile(storage)
  const { wake } = wakeFixture(t, storage)
  const until = Date.now() + 60_000
  storage.modelProfileRows.setHealth(id, { healthState: 'open', cooldownUntil: until })
  assert.equal(wake()[0]?.healthState, 'open')
  t.mock.timers.enable({ apis: ['Date'], now: until + 1 })
  assert.equal(wake()[0]?.healthState, 'half_open')
  assert.equal(storage.modelProfileRows.find(id)?.healthState, 'half_open')
})

test('a change another store or process commits is in the very next wake', async t => {
  const dir = tempDir(t)
  const storage = openStore(t, dir)
  const id = await seedEnabledModelProfile(storage, { name: 'Before' })
  const { wake } = wakeFixture(t, storage)
  assert.equal(wake()[0]?.name, 'Before')

  const other = new DatabaseSync(join(dir, 'kovo.sqlite'))
  t.after(() => other.close())
  other.exec('BEGIN IMMEDIATE')
  other.prepare('UPDATE model_profiles SET name = ? WHERE id = ?').run('After', id)
  assert.equal(storage.modelProfileRows.list()[0]?.name, 'Before', 'not committed yet')
  other.exec('COMMIT')
  assert.equal(wake()[0]?.name, 'After')

  other.exec(`UPDATE model_providers SET key_health = 'no_credit'`)
  assert.equal(storage.modelProviderRows.list()[0]?.keyHealth, 'no_credit')

  // A reader of the same folder sees what this store commits.
  const reader = new Store(dir, { readOnly: true })
  t.after(() => reader.close())
  assert.equal(reader.modelProfileRows.list()[0]?.name, 'After')
  storage.modelProfileRows.update(id, { name: 'Last' })
  assert.equal(reader.modelProfileRows.list()[0]?.name, 'Last')
})

test('settings a transaction took back are not kept, and a caller cannot change the kept rows', async t => {
  const storage = openStore(t, tempDir(t))
  const id = await seedEnabledModelProfile(storage, { name: 'Kept' })
  const nameNow = () => storage.modelProfileRows.list()[0]?.name
  assert.equal(nameNow(), 'Kept')
  assert.throws(
    () =>
      storage.transaction(() => {
        storage.modelProfileRows.update(id, { name: 'Taken back' })
        assert.equal(nameNow(), 'Taken back')
        throw new Error('roll back')
      }),
    /roll back/,
  )
  assert.equal(nameNow(), 'Kept')

  const [row] = storage.modelProfileRows.list()
  assert.ok(row)
  row.name = 'Changed by the caller'
  assert.equal(nameNow(), 'Kept')
})
