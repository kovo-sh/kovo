/**
 * The modules behind the `Store` facade that own the data directory's open modes (`store-facade-open.ts`), the copy from before
 * an update and the way back to it (`store-before-migration.ts`), and the kernel input snapshot statements
 * (`store-facade-kernel-snapshots.ts`), driven directly over a real store.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, existsSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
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
import { openReadOnlySqlite } from '../src/server/storage/sqlite-read-only.ts'
import {
  changeStoreForm,
  goBack,
  lookAtStore,
} from '../src/server/storage/store-before-migration.ts'
import {
  ftsModes,
  openSqliteDatabase,
  SchemaDowngradeError,
  STORE_SCHEMA_VERSION,
  type MigrationStep,
} from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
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

const OLD_FORM = STORE_SCHEMA_VERSION - 1
const oldCopy = `${STORE_DB_FILE}.form-${OLD_FORM}`

/** The names of the projects in a database file, and its form. */
function contentOf(path: string): { form: unknown; projects: unknown[] } {
  const db = openReadOnlySqlite(path)
  try {
    return {
      form: db.prepare('PRAGMA user_version').get()?.user_version,
      projects: db
        .prepare('SELECT name FROM projects ORDER BY name')
        .all()
        .map(row => row.name),
    }
  } finally {
    db.close()
  }
}

function addProject(dir: string, name: string): void {
  const store = new Store(dir, { autoRecover: false })
  store.createProject(
    newProject.parse({ requestId: randomUUID(), name, seeds: ['https://app-a.example.test'] }),
  )
  store.close()
}

/** A data folder as a Kovo of the form before left it. The steps of a form can run over their own result. */
function olderStore(t: TestContext): string {
  const dir = scratch(t)
  openPrimedStore(dir).close()
  addProject(dir, 'before')
  const db = new DatabaseSync(join(dir, STORE_DB_FILE))
  db.exec(`PRAGMA user_version = ${OLD_FORM}`)
  db.close()
  return dir
}

const beside = (dir: string) => readdirSync(dir).filter(name => name.startsWith(STORE_DB_FILE))

test('a change of form first saves the whole database, once; no other start does', t => {
  const fresh = scratch(t)
  new Store(fresh).close()
  assert.deepEqual(beside(fresh), [STORE_DB_FILE], 'a new database')

  const dir = olderStore(t)
  cpSync(join(dir, STORE_DB_FILE), join(dir, `${STORE_DB_FILE}.form-${OLD_FORM - 1}`))
  addProject(dir, 'after')
  assert.deepEqual(beside(dir), [STORE_DB_FILE, oldCopy], 'the newest copy replaces the older one')
  assert.deepEqual(contentOf(join(dir, oldCopy)), { form: OLD_FORM, projects: ['before'] })
  assert.equal(statSync(join(dir, oldCopy)).mode, statSync(join(dir, STORE_DB_FILE)).mode)

  const { mtimeMs } = statSync(join(dir, oldCopy))
  new Store(dir).close()
  assert.equal(statSync(join(dir, oldCopy)).mtimeMs, mtimeMs, 'the form stays, so does the copy')
})

test('a crash after the copy or in the middle of the change leaves the old form, and the next start opens it', t => {
  const dir = olderStore(t)
  const path = join(dir, STORE_DB_FILE)
  const crashes = { afterCopy: scratch(t), midChange: scratch(t) }
  // What is on the disk at that moment is what a crash leaves.
  const steps: MigrationStep[] = [
    {
      version: OLD_FORM + 1,
      name: 'one',
      up: () => cpSync(dir, crashes.afterCopy, { recursive: true }),
    },
    {
      version: OLD_FORM + 2,
      name: 'two',
      up({ client }) {
        client.exec("UPDATE projects SET name = 'half changed'")
        cpSync(dir, crashes.midChange, { recursive: true })
        throw new Error('the change fails')
      },
    },
  ]
  const client = openSqliteDatabase(path)
  assert.throws(() => changeStoreForm(client, path, steps), /two\) failed: the change fails/)
  client.close()
  for (const left of [dir, crashes.afterCopy, crashes.midChange]) {
    const old = { form: OLD_FORM, projects: ['before'] }
    assert.deepEqual(contentOf(join(left, oldCopy)), old)
    assert.deepEqual(contentOf(join(left, STORE_DB_FILE)), old, 'all steps or none')
    new Store(left).close()
    assert.deepEqual(contentOf(join(left, STORE_DB_FILE)), {
      form: STORE_SCHEMA_VERSION,
      projects: ['before'],
    })
  }
})

test('without room for the copy nothing changes, and one sentence says how much is missing', t => {
  const dir = olderStore(t)
  const path = join(dir, STORE_DB_FILE)
  const before = readFileSync(path)
  const client = openSqliteDatabase(path)
  const refusal =
    /^Kovo left its database as it is, because the copy .* needs \d+ MB, and \d+ MB of that is missing on the disk with Kovo's data\.$/
  assert.throws(() => changeStoreForm(client, path, Store.migrations, () => 0), {
    code: 'NO_ROOM_FOR_COPY',
    message: refusal,
  })
  client.close()
  assert.deepEqual(readFileSync(path), before)
  assert.deepEqual(beside(dir), [STORE_DB_FILE])

  const look = lookAtStore(dir, STORE_SCHEMA_VERSION, () => 0)
  assert.ok(look.kind === 'database')
  assert.match(look.refusal ?? '', refusal)
  // A database that keeps its form needs no room, and one of a newer form is refused with the way back.
  for (const [reads, said] of [
    [OLD_FORM, null],
    [OLD_FORM - 1, new SchemaDowngradeError(OLD_FORM, OLD_FORM - 1).message],
  ] as const) {
    const other = lookAtStore(dir, reads, () => 0)
    assert.equal(other.kind === 'database' && other.refusal, said)
  }
  assert.match(new SchemaDowngradeError(2, 1).message, /`kovo upgrade --back`/)
  assert.deepEqual(beside(dir), [STORE_DB_FILE], 'a look leaves nothing behind')
  assert.deepEqual(lookAtStore(scratch(t)), { kind: 'none' })
})

test('going back puts the copy in place, keeps the newer database beside it, and does nothing a second time', t => {
  const dir = olderStore(t)
  // The copy of a change that never came about: the database has what was done since.
  cpSync(join(dir, STORE_DB_FILE), join(dir, oldCopy))
  assert.deepEqual(goBack(dir), { kind: 'nothing_to_put_back' })
  assert.deepEqual(beside(dir), [STORE_DB_FILE, oldCopy])

  addProject(dir, 'after')
  // The end of a server that was killed: its last work is only in the log.
  const image = scratch(t)
  const live = new DatabaseSync(join(dir, STORE_DB_FILE))
  live.exec("UPDATE projects SET name = 'after, in the log' WHERE name = 'after'")
  cpSync(dir, image, { recursive: true })
  live.close()
  assert.ok(existsSync(join(image, `${STORE_DB_FILE}-wal`)))

  const lock = acquireProcessLock(image)
  assert.throws(() => goBack(image), /Another Kovo server/)
  releaseProcessLock(lock)
  const back = goBack(image)
  assert.ok(back.kind === 'back')
  assert.equal(back.form, OLD_FORM)
  assert.deepEqual(beside(image), [STORE_DB_FILE, back.kept])
  assert.match(back.kept, new RegExp(`\\.newer-form-${STORE_SCHEMA_VERSION}\\.`))
  assert.deepEqual(contentOf(join(image, STORE_DB_FILE)), { form: OLD_FORM, projects: ['before'] })
  assert.deepEqual(contentOf(join(image, back.kept)), {
    form: STORE_SCHEMA_VERSION,
    projects: ['after, in the log', 'before'],
  })
  assert.deepEqual(goBack(image), { kind: 'nothing_to_put_back' })
  assert.deepEqual(beside(image), [STORE_DB_FILE, back.kept])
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
