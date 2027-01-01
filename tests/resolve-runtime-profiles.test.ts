import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import { resolveRuntimeModelProfiles } from '../src/server/orchestration/resolve-runtime-profiles.ts'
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

test('the attached store resolves its profiles with an order-independent ID digest', async t => {
  const { open } = fixtureStores(t)
  const storage = open('store')
  const first = await seedEnabledModelProfile(storage, { name: 'First model' })
  const second = await seedEnabledModelProfile(storage, { name: 'Second model' })
  storage.modelProfileRows.update(first, { priority: 200 })

  const before = resolveRuntimeModelProfiles(storage)
  assert.deepEqual(
    before.profiles.map(profile => profile.id),
    [first, second],
  )
  assert.equal(before.provenance.profileSource, 'attached_store')
  assert.match(before.provenance.profileIdDigest, /^[\da-f]{64}$/)

  storage.modelProfileRows.update(second, { priority: 300 })
  const after = resolveRuntimeModelProfiles(storage)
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

  assert.throws(() => resolveRuntimeModelProfiles(storage), {
    code: 'V9_MODEL_REQUIRED',
    message: /An enabled model profile is required/,
  })
})

test('enabled profiles without usable credentials are rejected with the load failure as the cause', async t => {
  const { open } = fixtureStores(t)
  const storage = open('unusable')
  const id = await seedEnabledModelProfile(storage)
  const row = storage.modelProfileRows.find(id)
  assert.ok(row)
  const provider = storage.modelProviderRows.find(row.providerId)
  assert.ok(provider)
  unlinkSync(join(storage.directory, 'credentials', provider.credentialId))

  assert.throws(
    () => resolveRuntimeModelProfiles(storage),
    (error: unknown) => {
      assert.ok(error instanceof Error)
      assert.match(error.message, /^V9_MODEL_REQUIRED: None of the 1 enabled model profiles/)
      assert.ok(error.cause instanceof AggregateError)
      assert.match(String(error.cause.errors[0]), /ENOENT/)
      return true
    },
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
    environment: 'local-lab',
  })
  mountSourceRepo(storage.directory, project.id)
  const { id } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify runtime profile admission',
    sourceMode: 'public',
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
