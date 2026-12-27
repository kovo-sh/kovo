/**
 * The two modules behind the `Store` facade that own the data directory's open modes (`store-facade-open.ts`) and the
 * kernel input snapshot statements (`store-facade-kernel-snapshots.ts`), driven directly over a real store.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import {
  createStoredKisExchangeReader,
  insertStoredKernelInputSnapshot,
  listStoredKernelInputSnapshots,
  readStoredKisExchange,
} from '../src/server/storage/store-facade-kernel-snapshots.ts'
import {
  acquireProcessLock,
  openStoreReadOnly,
  releaseProcessLock,
} from '../src/server/storage/store-facade-open.ts'
import { ftsModes } from '../src/server/storage/store-session.ts'
import { openPrimedStore, STORE_DB_FILE } from './helpers/store-template.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'

function scratch(t: TestContext): string {
  const dir = storeScratchDir('kovo-store-open-')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function openStore(t: TestContext) {
  const dir = scratch(t)
  const store = openPrimedStore(dir)
  t.after(() => store.close())
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'App A',
      seeds: ['https://app-a.example.test'],
    }),
  )
  const run = () =>
    store.createRun(
      newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Assess app-a' }),
    ).id
  return { store, run }
}

const capsule = (runId: string, exchanges: { sha256: string; body: string }[] = []) => ({
  runId,
  oracle: 'cross_actor_read',
  opId: null,
  outcome: 'rejected',
  reasonCode: 'no_control',
  snapshotJson: '{}',
  exchanges,
})

test('the process lock admits one holder per directory until it is released', t => {
  const dir = scratch(t)
  const lock = acquireProcessLock(dir)
  assert.equal(lock.kind, 'exclusive')
  assert.throws(() => acquireProcessLock(dir), {
    message: 'Another Kovo server is using this data directory.',
  })
  releaseProcessLock({ kind: 'read_only' })
  assert.throws(() => acquireProcessLock(dir), /Another Kovo server/)
  releaseProcessLock(lock)
  releaseProcessLock(lock) // a second release is a no-op
  releaseProcessLock(acquireProcessLock(dir))
})

test('a read-only open reports the stored version, refuses writes and leaves the directory as it was', t => {
  const dir = scratch(t)
  openPrimedStore(dir).close()
  const before = readdirSync(dir).toSorted()
  const path = join(dir, STORE_DB_FILE)
  for (const mode of ftsModes) {
    const { client, report, ftsAvailable, ftsTableExists } = openStoreReadOnly(path, mode)
    try {
      const { user_version: version } = client.prepare('PRAGMA user_version').get() as {
        user_version: number
      }
      assert.ok(version > 0)
      assert.deepEqual(report, { fromVersion: version, toVersion: version, applied: [] })
      assert.equal(ftsAvailable, ftsTableExists && mode !== 'off')
      assert.throws(() => client.exec("UPDATE workspaces SET name = 'x'"), /readonly/)
    } finally {
      client.close()
    }
  }
  assert.deepEqual(readdirSync(dir).toSorted(), before)
})

test('a read-only open of a database whose schema drifted fails closed', t => {
  const path = join(scratch(t), STORE_DB_FILE)
  const db = new DatabaseSync(path)
  db.exec('CREATE TABLE workspaces (id TEXT)')
  db.close()
  assert.throws(() => openStoreReadOnly(path, 'off'))
})

test('snapshots take the next attempt index of their own run and store each cited body once', t => {
  const { store, run } = openStore(t)
  const [a, b] = [run(), run()]
  const body = { sha256: 'd1', body: 'first' }
  const first = insertStoredKernelInputSnapshot(store, capsule(a, [body]))
  const second = insertStoredKernelInputSnapshot(
    store,
    capsule(a, [{ sha256: 'd1', body: 'later' }]),
  )
  const other = insertStoredKernelInputSnapshot(store, capsule(b))
  assert.deepEqual(
    [first, second, other].map(row => row.attemptIndex),
    [0, 1, 0],
  )
  assert.equal(readStoredKisExchange(store, a, 'd1'), 'first')
  assert.equal(readStoredKisExchange(store, b, 'd1'), null)
  const plain = (rows: object[]) => rows.map(row => ({ ...row }))
  assert.deepEqual(plain(listStoredKernelInputSnapshots(store, a)), [first, second])
  assert.deepEqual(
    plain(listStoredKernelInputSnapshots(store)),
    a < b ? [first, second, other] : [other, first, second],
  )
  assert.deepEqual(store.listKernelInputSnapshots(a), listStoredKernelInputSnapshots(store, a))
})

test('a refused snapshot row rolls its bodies back with it', t => {
  const { store, run } = openStore(t)
  const runId = run()
  const { id } = insertStoredKernelInputSnapshot(store, capsule(runId))
  assert.throws(
    () =>
      insertStoredKernelInputSnapshot(store, {
        ...capsule(runId, [{ sha256: 'd2', body: 'orphan' }]),
        id,
      }),
    /UNIQUE/,
  )
  assert.equal(readStoredKisExchange(store, runId, 'd2'), null)
})

test('an exchange reader reads each digest once, never caches an absence, and refuses use after dispose', t => {
  const { store, run } = openStore(t)
  const runId = run()
  const reader = createStoredKisExchangeReader(store, runId)
  assert.equal(reader.read('d3'), null)
  insertStoredKernelInputSnapshot(store, capsule(runId, [{ sha256: 'd3', body: 'kept' }]))
  assert.equal(reader.read('d3'), 'kept')
  store.client.prepare('DELETE FROM kis_exchanges WHERE run_id = ?').run(runId)
  assert.equal(reader.read('d3'), 'kept')
  reader.dispose()
  assert.throws(() => reader.read('d3'), /used after dispose/)
})
