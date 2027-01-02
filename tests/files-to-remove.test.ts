/**
 * The list of files that a delete leaves for later: the storage upkeep works it off without a restart, what the disk refused is tried
 * again, nothing outside the data folder is ever removed, and a stored answer that a later scan shares is not on it.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { StorageMaintenanceController } from '../src/server/storage/storage-maintenance.ts'
import { Store } from '../src/server/store.ts'
import { KillSwitch } from './helpers/kill-switch.ts'

const APP = 'https://app-a.example.test'
const LATER_MS = 2 * 60 * 60_000

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-to-remove-'))
  const dir = join(root, 'data')
  const store = new Store(dir, { autoRecover: false })
  t.after(() => {
    store.close()
    rmSync(root, { recursive: true, force: true })
  })
  const warn = t.mock.method(console, 'warn', () => {})
  const projectId = store.createProject({ requestId: randomUUID(), name: 'A', seeds: [APP] }).id
  const upkeep = (now = Date.now()) => {
    const options = { store, ttlRetention: { kind: 'from_env' }, env: {} } as const
    assert.deepEqual(
      new StorageMaintenanceController(options).runMaintenanceCycle({ now }).errors,
      [],
    )
  }
  const listed = () =>
    store.client
      .prepare("SELECT key FROM store_settings WHERE key LIKE 'file_to_remove:%'")
      .all()
      .map(({ key }) => String(key).slice('file_to_remove:'.length))
  const list = (name: string, kind = 'path') =>
    store.client
      .prepare('INSERT INTO store_settings (key, value, updated_at) VALUES (?, ?, 0)')
      .run(`file_to_remove:${name}`, kind)
  return { root, dir, store, warn, projectId, upkeep, listed, list }
}

function put(path: string): string {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, 'x', { mode: 0o600 })
  return path
}

test('a delete is killed, and the storage upkeep ends it without a restart', async t => {
  const { dir, store, projectId, upkeep, listed } = setup(t)
  createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'user-a', roleLabel: 'member' },
    ...{ originAllowlist: [APP], authKind: 'bearer', secret: 'token-a-11111111' },
    canaryMarkers: [],
  })
  const run = store.createRun(newRun.parse({ requestId: randomUUID(), projectId, goal: 'Look' }))
  const source = put(join(dir, 'repos', projectId, 'acme', 'index.ts'))
  const vault = put(join(dir, 'capability-vaults', `${run.id}.json`))

  const kill = new KillSwitch(t)
  const { wasKilled } = await kill.run(dir, 0, () => store.deleteProject(projectId))
  assert.equal(wasKilled, true)
  assert.ok(existsSync(source) && existsSync(vault))
  assert.equal(readdirSync(join(dir, 'credentials')).length, 1)
  assert.equal(store.deleteProject(projectId).deleted, false)

  upkeep()
  assert.ok(!existsSync(dirname(dirname(source))) && !existsSync(vault))
  assert.deepEqual(readdirSync(join(dir, 'credentials')), [])
  assert.deepEqual(listed(), [])
})

test('what the disk refuses is named at the delete and goes with a later upkeep', t => {
  const { dir, store, projectId, upkeep, listed } = setup(t)
  const folder = dirname(put(join(dir, 'repos', projectId, 'acme', 'index.ts')))
  chmodSync(folder, 0o500)
  const source = join(dir, 'repos', projectId)
  assert.deepEqual(store.deleteProject(projectId).leftOnDisk, [source])
  upkeep()
  assert.deepEqual(listed(), [`repos/${projectId}`], 'still refused, still listed')
  chmodSync(folder, 0o700)
  upkeep()
  assert.equal(existsSync(source), false)
  assert.deepEqual(listed(), [])
})

test('a path outside the data folder is refused when it is listed and again when it is removed', t => {
  const { root, dir, store, warn, upkeep, listed, list } = setup(t)
  const outside = put(join(root, 'other', 'keep.txt'))
  const { filesToRemove } = store.session
  for (const path of [outside, dir, root, join(dir, 'repos', '..', '..', 'other')])
    assert.throws(() => filesToRemove.add([{ kind: 'path', path }]), /outside the data folder/)
  assert.deepEqual(listed(), [])

  symlinkSync(join(root, 'other'), join(dir, 'linked'))
  const names = ['../other/keep.txt', outside, 'repos/..', '.', '', 'linked/keep.txt']
  for (const name of names) list(name)
  list('../other/keep.txt/x', 'credential')
  const database = join(dir, 'kovo.sqlite')
  assert.equal(filesToRemove.remove().length, names.length + 1)
  upkeep()
  assert.ok(existsSync(outside) && existsSync(database))
  assert.equal(listed().length, names.length + 1)
  assert.match(JSON.stringify(warn.mock.calls.map(c => c.arguments)), /outside_data_folder/)
  assert.match(JSON.stringify(warn.mock.calls.map(c => c.arguments)), /behind_a_link/)

  // A link itself goes; what it points to stays.
  filesToRemove.add([{ kind: 'path', path: join(dir, 'linked') }])
  filesToRemove.remove()
  assert.ok(!existsSync(join(dir, 'linked')) && existsSync(outside))
})

test('a stored answer that could not be removed stays when a later scan stores the same one', t => {
  const { dir, store, projectId, upkeep, listed } = setup(t)
  store.client.prepare(`UPDATE projects SET tenant_id = 'tenant-a' WHERE id = ?`).run(projectId)
  const scan = () => {
    const run = store.createRun(newRun.parse({ requestId: randomUUID(), projectId, goal: 'Look' }))
    const worker = store.makeWorker(store.run(run.id), 'investigation', undefined, 'W', 'Look.')
    store.recordExchange({
      ...{ runId: run.id, assignmentId: worker.id, scopeRevision: 0, method: 'GET', status: 200 },
      ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], pathAndQuery: '/api/items' },
      ...{ reqHeaders: {}, respHeaders: {}, mediaType: 'application/json', durationMs: 1 },
      ...{ body: '{"id":1}', extent: 'whole', personaHandle: 'user-a' },
    })
    store.flushNow()
    return run.id
  }
  const first = scan()
  const blobs = join(dir, 'artifacts', 'tenant-a', 'blobs')
  const [bucket] = readdirSync(blobs)
  const [name] = readdirSync(join(blobs, bucket!))
  const answer = join(blobs, bucket!, name!)
  chmodSync(dirname(answer), 0o500)
  assert.deepEqual(store.deleteRun(first).leftOnDisk, [answer])
  chmodSync(dirname(answer), 0o700)
  assert.deepEqual(listed(), [])

  const second = scan()
  upkeep(Date.now() + LATER_MS)
  assert.ok(existsSync(answer), 'the second scan names it')
  store.deleteRun(second)
  assert.equal(existsSync(answer), false)
})
