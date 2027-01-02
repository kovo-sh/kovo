import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { determineExitCodeFromSarif } from '../scripts/lib/cli-exit-code.ts'
import { cliScanVerdict } from '../scripts/lib/cli-scan-termination.ts'
import { Execution } from '../src/server/execution.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import {
  noUsableModelText,
  resolveRuntimeModelProfiles,
} from '../src/server/orchestration/resolve-runtime-profiles.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'

function fixtureStores(t: TestContext) {
  const env = withEnv({ KOVO_CREDENTIALS_DIR: undefined })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-runtime-profiles-'))
  const stores: Store[] = []
  t.after(() => {
    for (const store of stores) store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  return {
    dir,
    open(name: string) {
      const store = new Store(join(dir, name), { autoRecover: false })
      stores.push(store)
      return store
    },
  }
}

const usable = (storage: Store) =>
  unwrapOrThrow(resolveRuntimeModelProfiles(storage), f => new Error(noUsableModelText(f)))

test('the attached store resolves its profiles with an order-independent ID digest', async t => {
  const { open } = fixtureStores(t)
  const storage = open('store')
  const first = await seedEnabledModelProfile(storage, { name: 'First model' })
  const second = await seedEnabledModelProfile(storage, { name: 'Second model' })
  storage.modelProfileRows.update(first, { priority: 200 })

  const before = usable(storage)
  assert.deepEqual(
    before.profiles.map(profile => profile.id),
    [first, second],
  )
  assert.equal(before.provenance.profileSource, 'attached_store')
  assert.match(before.provenance.profileIdDigest, /^[\da-f]{64}$/)

  storage.modelProfileRows.update(second, { priority: 300 })
  const after = usable(storage)
  assert.deepEqual(
    after.profiles.map(profile => profile.id),
    [second, first],
  )
  assert.deepEqual(after.provenance, before.provenance)
})

test('a model-backed invocation rejects a store with zero enabled profiles', async t => {
  const { open } = fixtureStores(t)
  const storage = open('empty')
  await seedEnabledModelProfile(storage, { enabled: false })

  const resolved = resolveRuntimeModelProfiles(storage)
  assert.deepEqual(resolved, { ok: false, error: { kind: 'none_enabled' } })
  assert.match(
    noUsableModelText({ kind: 'none_enabled' }),
    /^V9_MODEL_REQUIRED: An enabled model profile is required/,
  )
})

test('enabled profiles without usable credentials are rejected with the reason of each key', async t => {
  const { open } = fixtureStores(t)
  const storage = open('unusable')
  const id = await seedEnabledModelProfile(storage)
  const row = storage.modelProfileRows.find(id)
  assert.ok(row)
  const provider = storage.modelProviderRows.find(row.providerId)
  assert.ok(provider)
  unlinkSync(join(storage.directory, 'credentials', provider.credentialId))

  const resolved = resolveRuntimeModelProfiles(storage)
  assert.ok(!resolved.ok && resolved.error.kind === 'no_usable_key')
  const { enabled, reasons } = resolved.error
  assert.equal(enabled, 1)
  assert.equal(reasons.length, 1)
  assert.match(reasons[0]!, /ENOENT/)
  assert.match(
    noUsableModelText(resolved.error),
    /^V9_MODEL_REQUIRED: None of the 1 enabled model profiles.*ENOENT/,
  )
})

test('wake fails a zero-profile store before launch and ignores an ambient KOVO_DATA_DIR elsewhere', async t => {
  const { open } = fixtureStores(t)
  const storage = open('attached')
  const ambient = open('ambient')
  await seedEnabledModelProfile(ambient)
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Runtime profile admission test',
    seeds: ['http://127.0.0.1:9'],
  })
  mountSourceRepo(storage.directory, project.id)
  const { id } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify runtime profile admission',
    capabilityTier: 1,
  } as Parameters<Store['createRun']>[0])
  placeRun(storage, id, { phase: 'investigation', status: 'running' })

  class AdmissionOnlyExecution extends Execution {
    override startThreatModel(): void {
      assert.fail('Wake must reject the configuration before launch')
    }
  }

  using env = withEnv({ KOVO_DATA_DIR: ambient.directory })
  const execution = new AdmissionOnlyExecution(storage)
  try {
    execution.wake()
    assert.equal(storage.run(id).status, 'failed')
    const failure = storage.client
      .prepare('SELECT message FROM events WHERE run_id = ? AND kind = ?')
      .get(id, 'threat_model.failed')
    assert.match(String(failure?.message), /V9_MODEL_REQUIRED/)
    const unconfigured = storage.client
      .prepare('SELECT COUNT(*) AS n FROM events WHERE run_id = ? AND kind = ?')
      .get(id, 'v9.option7.unconfigured') as { n: number }
    assert.equal(unconfigured.n, 1)
  } finally {
    await execution.stop()
  }
})

/** A running investigation on a store with `models` switched on, `readable` of them with a key that can be read. */
async function investigation(t: TestContext, models: readonly string[], keys: 'readable' | 'gone') {
  const storage = fixtureStores(t).open('scan')
  for (const name of models) {
    const row = storage.modelProfileRows.find(await seedEnabledModelProfile(storage, { name }))
    const provider = row && storage.modelProviderRows.find(row.providerId)
    assert.ok(provider)
    if (keys === 'gone') unlinkSync(join(storage.directory, 'credentials', provider.credentialId))
  }
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'No usable model',
    seeds: ['http://127.0.0.1:9'],
  })
  mountSourceRepo(storage.directory, project.id)
  const { id } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'End as failed without a usable model',
    capabilityTier: 1,
  } as Parameters<Store['createRun']>[0])
  placeRun(storage, id, { phase: 'investigation', status: 'running' })
  const launched: number[] = []
  class RecordedLaunch extends Execution {
    override startThreatModel(...[, profiles]: Parameters<Execution['startThreatModel']>): void {
      launched.push(profiles.length)
    }
  }
  const execution = new RecordedLaunch(storage)
  t.after(() => execution.stop())
  execution.wake()
  const events = storage.eventsAfter(id, 0, 1000)
  return { storage, id, launched, of: (kind: string) => events.filter(e => e.kind === kind) }
}

const PASTED_KEY = `sk-proj-${'a1B2c3D4'.repeat(5)}`
for (const { name, models, says } of [
  { name: 'no model is switched on', models: [], says: /An enabled model profile is required/ },
  {
    name: 'no key of three models can be read',
    models: ['First', 'Second', `Third ${PASTED_KEY}`],
    // Models of one priority come in no fixed order.
    says: /None of the 3 enabled model profiles(?=.*'First': The saved API key is gone)(?=.*'Second': The saved API key)/,
  },
])
  test(`a scan ends as failed when ${name}, and says how many and why`, async t => {
    const { storage, id, launched, of } = await investigation(t, models, 'gone')
    assert.deepEqual(launched, [])
    const [unconfigured, ...more] = of('v9.option7.unconfigured')
    assert.ok(unconfigured)
    assert.deepEqual(more, [])
    assert.deepEqual(unconfigured.detail, {
      code: 'V9_MODEL_REQUIRED',
      role: 'tactical',
      enabledProfiles: models.length,
    })
    assert.match(unconfigured.message, /^V9_MODEL_REQUIRED: /)
    assert.match(unconfigured.message, says)
    assert.match(of('threat_model.failed')[0]?.message ?? '', says)
    assert.ok(!JSON.stringify(storage.eventsAfter(id, 0, 1000)).includes(PASTED_KEY))
    // Failed, never complete with no findings.
    const run = storage.run(id)
    assert.equal(run.status, 'failed')
    assert.notEqual(run.phase, 'complete')
    const { log } = exportReportSarif(storage, id, storage.runDetail(id).reports[0]?.id)
    const findingsExit = determineExitCodeFromSarif(log, 'high', run.status)
    assert.equal(cliScanVerdict(storage, id, findingsExit, run.status).exitCode, 1)
  })

test('the same scan starts when the keys can be read', async t => {
  const { storage, id, launched, of } = await investigation(t, ['First', 'Second'], 'readable')
  assert.deepEqual(launched, [2])
  assert.deepEqual(of('v9.option7.unconfigured'), [])
  assert.equal(storage.run(id).status, 'running')
})

test('a store that cannot be read is no answer about models: the run is left as it was', async t => {
  const { storage, id } = await investigation(t, ['First'], 'readable')
  // A write makes the next look read the table again, and it is not there.
  for (const { id } of storage.modelProfileRows.list())
    storage.modelProfileRows.update(id, { priority: 1 })
  storage.client.exec('ALTER TABLE model_profiles RENAME TO model_profiles_gone')
  class NeverLaunched extends Execution {
    override startThreatModel(): void {
      assert.fail('no model was resolved')
    }
  }
  const execution = new NeverLaunched(storage)
  t.after(() => execution.stop())
  execution.wake()
  assert.equal(storage.run(id).status, 'running')
  const events = storage.eventsAfter(id, 0, 1000)
  assert.ok(!events.some(e => e.kind === 'v9.option7.unconfigured'))
  const failed = events.find(e => e.kind === 'run.wake_step_failed')
  assert.equal(failed?.detail['step'], 'runtime_profiles')
  assert.match(String(failed?.detail['error']), /model_profiles/)
})
