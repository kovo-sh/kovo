/**
 * The modules behind the `Store` facade that own the data directory's open modes (`store-facade-open.ts`), the copy from before
 * an update and the way back to it (`store-before-migration.ts`), and the kernel input snapshot statements
 * (`store-facade-kernel-snapshots.ts`), driven directly over a real store.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  cpSync,
  existsSync,
  ftruncateSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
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
  serverListens,
} from '../src/server/storage/store-before-migration.ts'
import {
  ftsModes,
  openSqliteDatabase,
  SchemaDowngradeError,
  STORE_SCHEMA_VERSION,
  type MigrationStep,
} from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import { killedAtWrite } from './helpers/killed-at-write.ts'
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

test('what the database has and its copy has not tells what came after the copy, and a copy stays until work was saved after it, whatever the clock says', t => {
  const dir = olderStore(t)
  const path = join(dir, STORE_DB_FILE)
  const since = () => {
    const look = lookAtStore(dir, STORE_SCHEMA_VERSION)
    assert.ok(look.kind === 'database')
    return [look.copy, look.older].map(copy => copy && [copy.form, copy.since])
  }
  const onDatabase = (action: (client: DatabaseSync) => void) => {
    const client = openSqliteDatabase(path)
    action(client)
    client.close()
  }
  const now = Date.now()
  t.mock.timers.enable({ apis: ['Date'], now })
  /** Each change is an hour before the last one by the clock, and what was done before it is an hour after it. */
  const change = (version: number) => {
    t.mock.timers.setTime(now - version * 3_600_000)
    onDatabase(client => changeStoreForm(client, path, [{ version, name: 'x', up() {} }]))
  }
  const [first, second, third] = [OLD_FORM, OLD_FORM + 1, OLD_FORM + 2]
  onDatabase(serverListens)
  change(second)
  assert.deepEqual(since(), [[first, 'nothing'], null], 'the server before it listened, and worked')
  // Nobody saw a server listen, so the version of the first form may be the one that somebody needs.
  change(third)
  assert.deepEqual(since(), [
    [second, 'nothing'],
    [first, 'nothing'],
  ])
  onDatabase(serverListens)
  assert.deepEqual(since()[0], [second, 'served'])

  onDatabase(client =>
    client.exec("INSERT INTO operations SELECT 'new', id, '', '{}', 0 FROM workspaces"),
  )
  assert.deepEqual(since()[0], [second, 'work'])
  change(third + 1)
  assert.deepEqual(since(), [[third, 'nothing'], null], 'the version that did that work worked')
  const look = lookAtStore(dir, third + 2)
  assert.equal(look.kind === 'database' && look.reads, third + 2)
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
    /^Kovo left its database as it is, because the copy .* needs (\d+) MB, and \1 MB of that is missing\. The whole update may need about (\d+) MB, and about \2 MB of that is missing on the disk with Kovo's data\.$/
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

const MIB = 1024 ** 2

/** What a sentence of Kovo says is missing at most, in bytes. */
function namedMissing(sentence: string | null): number {
  const [, amount, unit] =
    /and about ([\d.]+) (MB|GB) of that is missing/.exec(sentence ?? '') ?? []
  assert.ok(amount !== undefined, `no number in: ${sentence}`)
  return Number(amount) * (unit === 'GB' ? 1e9 : 1e6)
}

test('for a database of 742 MB, what Kovo names at first is enough when exactly that is freed', t => {
  const dir = olderStore(t)
  const path = join(dir, STORE_DB_FILE)
  // The header says how many pages there are, and the file has holes for the rest.
  const pages = Math.ceil(742e6 / 4096)
  const header = Buffer.alloc(4)
  header.writeUInt32BE(pages)
  const grow = (file: string) => {
    const fd = openSync(file, 'r+')
    writeSync(fd, header, 0, 4, 28)
    ftruncateSync(fd, pages * 4096)
    closeSync(fd)
  }
  const saved = readFileSync(path)
  grow(path)
  const refusal = (free: number) => {
    const look = lookAtStore(dir, STORE_SCHEMA_VERSION, () => free)
    return look.kind === 'database' ? look.refusal : assert.fail('no database')
  }
  // Measured on a real Debian: this much more than before the update, 742 MB of it the copy.
  const [peak, copy] = [2_228e6, 742e6]
  for (const free of [0, 1e6, 499_999_999, 741e6]) {
    const said = refusal(free)
    assert.match(said ?? '', /may need about 2\.4 GB, /)
    assert.ok(free + namedMissing(said) >= peak, `${free} free: ${said}`)
  }
  const at = new Date()
  writeFileSync(join(dir, oldCopy), saved)
  grow(join(dir, oldCopy))
  for (const file of [path, join(dir, oldCopy)]) utimesSync(file, at, at)
  // 1,088 MB were free, and the copy took its part.
  for (const free of [1_088e6 - copy, 0, 1_485e6]) {
    const said = refusal(free)
    assert.ok(free + namedMissing(said) >= peak - copy, `${free} free: ${said}`)
    assert.equal(refusal(free + namedMissing(said)), null)
  }
  assert.match(refusal(1_088e6 - copy) ?? '', /and about 1\.3 GB of that is missing/)
})

/** An older store whose rows are nearly all in one table, and a next form whose step rebuilds that table. */
function heavyStore(t: TestContext) {
  const dir = olderStore(t)
  const path = join(dir, STORE_DB_FILE)
  const db = new DatabaseSync(path)
  db.exec(`CREATE TABLE heavy (body BLOB); WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n
    WHERE i < 400) INSERT INTO heavy SELECT randomblob(10000) FROM n`)
  db.close()
  const steps = (during = () => {}): MigrationStep[] => [
    {
      ...{ version: OLD_FORM + 1, name: 'rebuild' },
      up({ client }) {
        client.exec('CREATE TABLE heavy_new (body BLOB); INSERT INTO heavy_new SELECT * FROM heavy')
        during()
        client.exec('DROP TABLE heavy; ALTER TABLE heavy_new RENAME TO heavy')
      },
    },
  ]
  /** Start on it with `free` bytes; `limit`: SQLite's own error for a full disk after so many more pages. */
  const start = (free: () => number, limit = false, change = steps()) => {
    const client = openSqliteDatabase(path)
    try {
      // Little memory, so that the change goes into the log as it does with a large database.
      client.exec('PRAGMA cache_size = 10')
      const pages = Number(client.prepare('PRAGMA page_count').get()?.page_count)
      if (limit) client.exec(`PRAGMA max_page_count = ${pages + 100}`)
      changeStoreForm(client, path, change, free)
    } finally {
      client.close()
    }
  }
  const refusal = (free: () => number) => {
    const look = lookAtStore(dir, STORE_SCHEMA_VERSION, free)
    return look.kind === 'database' ? look.refusal : assert.fail('no database')
  }
  const whole = () => {
    assert.deepEqual(contentOf(path), { form: OLD_FORM, projects: ['before'] })
    const db = new DatabaseSync(path)
    assert.equal(db.prepare('PRAGMA integrity_check').get()?.integrity_check, 'ok')
    db.close()
  }
  return { dir, path, steps, start, refusal, whole, copy: join(dir, oldCopy) }
}

test('a change that meets a full disk names the disk and the room it may need, and the next start goes on from the same copy', t => {
  const store = heavyStore(t)
  const { size } = statSync(store.path)
  // The copy fits, so Kovo tries, although the whole update may need more.
  const little = () => size * 1.5
  assert.equal(store.refusal(little), null)
  const numbers =
    /may need about (\d+) MB, and about (\d+) MB of that is missing on the disk with Kovo's data\.$/
  assert.throws(
    () => store.start(little, true),
    (error: Error & { code?: string }) => {
      assert.equal(error.code, 'NO_ROOM_FOR_CHANGE')
      assert.match(error.message, /^The disk with Kovo's data got full while an update changed/)
      assert.match(error.message, numbers)
      return true
    },
  )
  store.whole()
  // Another cause is possible for all that can be seen, so the sentence only says that it may be the disk.
  const said = store.refusal(little)
  assert.match(
    said ?? '',
    /^Kovo's database is as it was before the update\. The disk may be too full/,
  )
  assert.match(said ?? '', numbers)
  const cutOff = store.steps(() => {
    const log = statSync(`${store.path}-wal`).size
    assert.ok(log > MIB, 'the change is in the log')
    // The log and its index take their room from the disk.
    const index = statSync(`${store.path}-shm`).size
    assert.equal(
      store.refusal(() => little() - log - index),
      said,
      'also while a server tries',
    )
    throw new Error('cut off')
  })
  assert.throws(() => store.start(little, false, cutOff), /cut off/)
  store.whole()
  assert.equal(
    store.refusal(() => size * 2.1),
    null,
    'with the room that was asked for',
  )

  const { mtimeMs, ino } = statSync(store.copy)
  assert.throws(() => store.start(little, true), { code: 'NO_ROOM_FOR_CHANGE' })
  assert.equal(statSync(store.copy).ino, ino, 'the copy is not made again')
  // The log of a finished change has to fit into the file too, or nobody could write to the database.
  assert.throws(() => store.start(() => size * 0.5), { code: 'NO_ROOM_FOR_CHANGE' })
  store.whole()
  assert.throws(
    () => store.start(() => size * 2.1, true),
    /failed: database or disk is full/,
    'another disk than the one with the data',
  )
  store.start(() => size * 2.1)
  assert.equal(contentOf(store.path).form, STORE_SCHEMA_VERSION)
  assert.deepEqual([statSync(store.copy).ino, statSync(store.copy).mtimeMs], [ino, mtimeMs])
})

test('a copy that is out of date or damaged is made anew, in the room that it takes itself', t => {
  const store = heavyStore(t)
  const { size } = statSync(store.path)
  const fail = () => assert.throws(() => store.start(() => size * 1.5, true), /disk/)
  fail()
  const db = new DatabaseSync(store.path)
  db.exec("UPDATE projects SET name = 'later'")
  assert.equal(
    store.refusal(() => size * 0.1),
    null,
    'also while that is only in the log',
  )
  db.close()
  assert.equal(
    store.refusal(() => size * 0.1),
    null,
  )
  assert.throws(() => store.start(() => size * 0.1), { code: 'NO_ROOM_FOR_CHANGE' })
  assert.deepEqual(contentOf(store.copy), { form: OLD_FORM, projects: ['later'] })

  const { mtime } = statSync(store.copy)
  const bytes = readFileSync(store.copy)
  writeFileSync(store.copy, bytes.fill(0, 4096, bytes.length / 2))
  utimesSync(store.copy, mtime, mtime)
  store.start(() => size * 3)
  assert.deepEqual(contentOf(store.copy), { form: OLD_FORM, projects: ['later'] })
})

/**
 * The locks that this process has on the database file and on the index of its log. `/proc/locks` lists those of the
 * whole computer and comes in pieces: when others lock and unlock meanwhile, a lock that is there can be left out.
 * What the kernel says about one open file is read at once. Nothing here opens the files: closing one drops its locks.
 */
function locksOn(path: string): { database: boolean; index: boolean } {
  const has = (file: string): boolean => {
    const { dev, ino } = statSync(file)
    return readdirSync('/proc/self/fd').some(fd => {
      const open = statSync(`/proc/self/fd/${fd}`, { throwIfNoEntry: false })
      if (open?.ino !== ino || open.dev !== dev) return false
      return /^lock:.* POSIX /m.test(readFileSync(`/proc/self/fdinfo/${fd}`, 'utf8'))
    })
  }
  return { database: has(path), index: has(`${path}-shm`) }
}

test(
  "a look, the copy and a failed change leave SQLite's locks on the database and on the index of its log",
  { skip: process.platform === 'linux' ? false : 'only Linux lists the locks of a process' },
  t => {
    const { dir, path, steps } = heavyStore(t)
    const { size } = statSync(path)
    const kept = { database: true, index: true }
    let asked = 0
    // Kovo asks for the free room in the middle of its work, right after it asked about the log.
    const free = () => {
      asked += 1
      assert.deepEqual(locksOn(path), kept, `the ${asked}. time that Kovo asks for the room`)
      return size * 1.5
    }
    const stillThere = (after: string) => {
      assert.ok(asked > 0, `${after}: Kovo asked for the room`)
      asked = 0
      assert.deepEqual(locksOn(path), kept, after)
    }

    const client = openSqliteDatabase(path)
    client.exec("PRAGMA cache_size = 10; UPDATE projects SET name = 'in the log'")
    // What a killed server leaves: a look there has only the locks of its own connection. `cpSync` would drop the locks here.
    const killed = scratch(t)
    assert.equal(spawnSync('cp', ['-R', `${dir}/.`, killed]).status, 0)
    assert.deepEqual(locksOn(path), kept, 'before anything is done')

    lookAtStore(dir, STORE_SCHEMA_VERSION, free)
    stillThere('a look')
    const cutOff = steps(() => {
      throw new Error('cut off')
    })
    assert.throws(() => changeStoreForm(client, path, cutOff, free), /cut off/)
    assert.ok(existsSync(join(dir, oldCopy)))
    stillThere('the copy, and a change that was cut off')
    const pages = Number(client.prepare('PRAGMA page_count').get()?.page_count)
    client.exec(`PRAGMA max_page_count = ${pages + 100}`)
    assert.throws(() => changeStoreForm(client, path, steps(), free), {
      code: 'NO_ROOM_FOR_CHANGE',
    })
    assert.ok(statSync(`${path}-wal`).size > 0, 'the change was in the log')
    stillThere('a change that met a full disk')
    client.close()

    const left = join(killed, STORE_DB_FILE)
    let looked = 0
    lookAtStore(killed, STORE_SCHEMA_VERSION, () => {
      looked += 1
      assert.deepEqual(locksOn(left), kept, 'a look at what a killed server left')
      return size * 3
    })
    assert.equal(looked, 1)
  },
)

/** Fills a real file system of its own; `room` is a file whose removal makes room. */
const ON_SMALL_DISK = `
  import { copyFileSync, rmSync, statfsSync, statSync, writeFileSync } from 'node:fs'
  import { DatabaseSync } from 'node:sqlite'
  const [from, dir, server, open] = process.argv.slice(1)
  const { Store } = await import(server)
  const { changeStoreForm, lookAtStore } = await import(open)
  const { openSqliteDatabase } = await import(open.replace('store-before-migration', 'store-session'))
  const path = dir + '/kovo.sqlite'
  copyFileSync(from, path)
  const { size } = statSync(path)
  const free = () => statfsSync(dir).bavail * statfsSync(dir).bsize
  const start = times => {
    rmSync(dir + '/room', { force: true })
    writeFileSync(dir + '/room', Buffer.alloc(Math.max(0, free() - Math.round(size * times))))
    const client = openSqliteDatabase(path)
    client.exec('PRAGMA foreign_keys = OFF')
    let code = null
    try { changeStoreForm(client, path, Store.migrations) } catch (error) { code = error.code ?? error.message }
    client.close()
    const db = new DatabaseSync(path)
    const { integrity_check } = db.prepare('PRAGMA integrity_check').get()
    const { user_version } = db.prepare('PRAGMA user_version').get()
    db.close()
    const { refusal } = lookAtStore(dir)
    return { code, form: user_version, integrity_check, names: /disk with Kovo's data/.test(refusal ?? '') }
  }
  /** The first refusal, then exactly the room that it names. */
  const asTold = times => {
    for (const name of ['', '-wal', '-shm', '.form-' + form]) rmSync(path + name, { force: true })
    copyFileSync(from, path)
    const before = start(times)
    const { refusal } = lookAtStore(dir)
    const named = Number(/and about (\\d+) MB of that is missing/.exec(refusal)[1]) * 1e6
    return [before.code, start((free() + named) / size).code]
  }
  // Too little for the copy; for the log; for the database file, with the copy there; and enough.
  const { user_version: form } = new DatabaseSync(from, { readOnly: true }).prepare('PRAGMA user_version').get()
  console.log(JSON.stringify([...[0.9, 1.4, 0.9, 1.4, 2.1].map(start), asTold(0.9), asTold(1.4)]))
`

const canMount =
  process.platform === 'linux' &&
  spawnSync('unshare', ['-Urm', 'mount', '-t', 'tmpfs', 'none', '/mnt']).status === 0

test(
  'on a disk that really gets full the change leaves the old database whole each time, and finishes with the room it asked for',
  { skip: canMount ? false : 'no file system of its own without administrator rights here' },
  t => {
    const dir = olderStore(t)
    const path = join(dir, STORE_DB_FILE)
    const db = new DatabaseSync(path)
    // The form before the step that rebuilds the largest table: that one needs the most room.
    const rebuiltFrom = 16
    db.exec('PRAGMA foreign_keys = OFF; ALTER TABLE broker_exchanges DROP COLUMN extent')
    db.exec(`PRAGMA user_version = ${rebuiltFrom}`)
    const columns = db.prepare('PRAGMA table_info(broker_exchanges)').all()
    const values = columns.map(({ name, type }) =>
      name === 'body_preview'
        ? 'hex(randomblob(5000))'
        : type === 'INTEGER'
          ? 'i'
          : `'${String(name)}' || i`,
    )
    db.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
      INSERT INTO broker_exchanges SELECT ${values.join(', ')} FROM n`)
    db.close()
    const at = (file: string) => join(import.meta.dirname, '..', 'src', 'server', file)
    const script = 'mount -t tmpfs -o size=80m none /mnt && exec "$@"'
    const node = [process.execPath, '--input-type=module', '-e', ON_SMALL_DISK]
    const args = [path, '/mnt', at('store.ts'), at('storage/store-before-migration.ts')]
    const run = spawnSync('unshare', ['-Urm', 'sh', '-c', script, 'sh', ...node, ...args], {
      encoding: 'utf8',
    })
    assert.equal(run.status, 0, run.stderr)
    const old = { form: rebuiltFrom, integrity_check: 'ok', names: true }
    assert.deepEqual(JSON.parse(run.stdout), [
      { code: 'NO_ROOM_FOR_COPY', ...old },
      { code: 'NO_ROOM_FOR_CHANGE', ...old },
      { code: 'NO_ROOM_FOR_CHANGE', ...old },
      { code: 'NO_ROOM_FOR_CHANGE', ...old },
      { code: null, form: STORE_SCHEMA_VERSION, integrity_check: 'ok', names: false },
      // Whatever the first try could do: with the room that it names, the next one is the last.
      ['NO_ROOM_FOR_COPY', null],
      ['NO_ROOM_FOR_CHANGE', null],
    ])
  },
)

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

/** Each form of a data folder that had two changes of the form, with the name that its one workspace has in it. */
function changedTwice(t: TestContext) {
  const dir = scratch(t)
  openPrimedStore(dir).close()
  const path = join(dir, STORE_DB_FILE)
  const onDatabase = <T>(action: (client: DatabaseSync) => T): T => {
    const client = openSqliteDatabase(path)
    try {
      return action(client)
    } finally {
      client.close()
    }
  }
  const change = (version: number) =>
    onDatabase(client => changeStoreForm(client, path, [{ version, name: 'x', up() {} }]))
  const name = (what: string) =>
    onDatabase(client => client.exec(`UPDATE workspaces SET name = '${what}'`))
  const now = () => [
    onDatabase(client => client.prepare('PRAGMA user_version').get()?.user_version),
    onDatabase(client => client.prepare('SELECT name FROM workspaces').get()?.name),
  ]
  onDatabase(client => client.exec(`PRAGMA user_version = ${FIRST}`))
  name('first')
  const backup = join(scratch(t), 'backup.sqlite')
  cpSync(path, backup)
  change(SECOND)
  name('second')
  change(THIRD)
  return { dir, path, backup, change, name, now }
}
const [FIRST, SECOND, THIRD] = [
  STORE_SCHEMA_VERSION - 2,
  STORE_SCHEMA_VERSION - 1,
  STORE_SCHEMA_VERSION,
]
const damage = (file: string, from: number) => {
  const { size, atime, mtime } = statSync(file)
  const fd = openSync(file, 'r+')
  writeSync(fd, Buffer.alloc(size - from, 0xff), 0, size - from, from)
  closeSync(fd)
  // A fault of the disk leaves the time as it is.
  utimesSync(file, atime, mtime)
}

test('a start or a way back that is killed at any of its writes: the next one goes on, and the copy from right before the last change is the one that comes back', t => {
  const { dir, path, backup, change, name, now } = changedTwice(t)
  // The user gave up what was done since, and works on with a backup of the first form. The copy of the second one is out of date.
  for (const end of ['', '-wal', '-shm']) rmSync(`${path}${end}`, { force: true })
  cpSync(backup, path)
  name('newest')
  const before = scratch(t)
  cpSync(dir, before, { recursive: true, preserveTimestamps: true })
  const again = (from: string) => {
    rmSync(dir, { recursive: true })
    cpSync(from, dir, { recursive: true, preserveTimestamps: true })
  }

  let kills = 0
  for (; killedAtWrite(kills + 1, () => change(THIRD)); kills += 1) {
    assert.deepEqual(now(), [FIRST, 'newest'], `write ${kills + 1}`)
    change(THIRD)
    const look = lookAtStore(dir)
    assert.ok(look.kind === 'database')
    assert.deepEqual([look.copy?.form, look.older], [FIRST, null], `write ${kills + 1}`)
    assert.equal(goBack(dir).kind, 'back')
    assert.deepEqual(now(), [FIRST, 'newest'], `write ${kills + 1}`)
    again(before)
  }
  assert.ok(
    kills > 7,
    `${kills} writes: the copy, its mark, its name, the one that goes, and the change`,
  )

  const changed = scratch(t)
  cpSync(dir, changed, { recursive: true, preserveTimestamps: true })
  let steps = 0
  for (; killedAtWrite(steps + 1, () => void goBack(dir)); steps += 1) {
    assert.deepEqual(now(), [THIRD, 'newest'], `write ${steps + 1} of the way back`)
    assert.equal(goBack(dir).kind, 'back')
    assert.deepEqual(now(), [FIRST, 'newest'])
    assert.equal(beside(dir).length, 2, 'the newer database is kept once')
    again(changed)
  }
  assert.ok(steps > 1)
})

test("a damaged older copy is in nobody's way, and a damaged last one is said to be that and is never put back", t => {
  const { dir, path, change, now } = changedTwice(t)
  const copy = (form: number) => `${path}.form-${form}`
  const since = () => {
    const look = lookAtStore(dir)
    assert.ok(look.kind === 'database')
    return [look.copy, look.older].map(one => one && [one.form, one.since])
  }
  const whole = scratch(t)
  cpSync(dir, whole, { recursive: true, preserveTimestamps: true })
  // All but the first page, and all of it.
  for (const from of [4096, 0]) {
    damage(copy(FIRST), from)
    assert.deepEqual(since()[0], [SECOND, 'nothing'])
    if (from === 0) assert.deepEqual(since()[1], [FIRST, 'unknown'])
    assert.equal(goBack(dir).kind, 'back')
    assert.deepEqual(now(), [SECOND, 'second'])
    change(THIRD)
    assert.deepEqual(since(), [[SECOND, 'nothing'], null], 'the next change removes it')

    cpSync(whole, dir, { recursive: true, preserveTimestamps: true })
    damage(copy(SECOND), from)
    assert.deepEqual(since(), [
      [SECOND, 'unknown'],
      [FIRST, 'nothing'],
    ])
    assert.throws(() => goBack(dir), /The copy from before the update is damaged/)
    assert.deepEqual(now(), [THIRD, 'second'])
    cpSync(whole, dir, { recursive: true, preserveTimestamps: true })
  }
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
