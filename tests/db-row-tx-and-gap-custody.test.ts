/**
 * Lab DB snapshot custody (`<5s`, no Docker; real SQLite files):
 *   1. a canary locate rides ONE snapshot transaction per database: a write committed between its statements is seen by
 *      none of them, and concurrent locates over the same databases always settle;
 *   2. a canary in two databases names no row;
 *   3. a database discovery could not reach (a gap) refuses every whole-lab read `database_unverified`, while a keyed
 *      read a verified database holds still answers.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { locateDbCanaries } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import type { CreatePlant } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { dbUnreachable, type LabDbGap } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { snapshotLab, type SnapshotLab } from './helpers/db-snapshot-client.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-tx-gap-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const live = (): AbortSignal => new AbortController().signal
const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`
const OWNERSHIP = {
  personas: [
    { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
    { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
  ],
}
const BOB = { principal: 'bob', tenant: 'tenant_b' }

let seq = 0
function dbFile(extra = ''): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA journal_mode = WAL;
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    CREATE TABLE note_revs (id INTEGER PRIMARY KEY, note_id INTEGER NOT NULL REFERENCES notes(id),
      owner_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    CREATE TABLE ticks (id INTEGER PRIMARY KEY);
    INSERT INTO users VALUES (101, 'alice'), (102, 'bob');
    INSERT INTO notes VALUES (1, 102, 'seeded');
    ${extra}`)
  db.close()
  return file
}

type Lab = SnapshotLab & { readonly file: string; readonly at: CreatePlant }
async function labOf(extra = '', plantIndex = 0): Promise<Lab> {
  const file = dbFile(extra)
  const lab = snapshotLab(dir, { engine: 'sqlite', container: 'app-a-db', file })
  const graph = await lab.plant.introspect(live())
  lab.drain()
  return { ...lab, file, at: { plantIndex, plant: lab.plant, graph } }
}

/** Every statement since the last drain ran inside one transaction of one client. */
function assertOneTransaction(lab: Lab): void {
  const ran = lab.drain()
  const verbs = ran.map(r => r.sql.split(' ')[0])
  assert.ok(verbs.length > 4, `several reads: ${verbs.join()}`)
  assert.deepEqual([verbs[0], verbs.at(-1)], ['BEGIN', 'COMMIT'])
  assert.ok(
    verbs.slice(1, -1).every(v => v === 'SELECT'),
    verbs.join(),
  )
  assert.equal(new Set(ran.map(r => r.pid)).size, 1)
}

describe('one snapshot transaction per database', () => {
  it('a contested locate judges the rows its scan matched, whatever commits in between', async () => {
    const canary = marker()
    const lab = await labOf(`INSERT INTO notes VALUES (2, 102, '${canary}');
      INSERT INTO note_revs VALUES (1, 2, 102, '${canary}');`)
    const locate = () =>
      locateDbCanaries(
        [lab.plant],
        [{ owner: 'bob', plaintext: canary }],
        OWNERSHIP,
        live(),
        'one',
        [lab.at.graph],
      )
    lab.writeMidSnapshot('DELETE FROM note_revs; DELETE FROM notes WHERE id = 2;')
    assert.deepEqual(await locate(), [{ kind: 'row', table: 'notes', pk: '2', plantIndex: 0 }])
    assertOneTransaction(lab)
    assert.deepEqual(await locate(), [{ kind: 'refused', reason: 'row_absent' }])
  })

  /** One locate of `canary` over `labs`, in that order. */
  const locateIn = (labs: readonly Lab[], canary: string) =>
    locateDbCanaries(
      labs.map(l => l.plant),
      [{ owner: 'bob', plaintext: canary }],
      OWNERSHIP,
      live(),
      'any_in_one_row',
      labs.map(l => l.at.graph),
    )

  it('concurrent locates over the same databases in opposite orders all settle', async () => {
    const canary = marker()
    const [a, b] = [
      await labOf(),
      await labOf(`INSERT INTO notes VALUES (2, 102, '${canary}');`, 1),
    ]
    const [there, absent, reversed] = await Promise.all([
      locateIn([a, b], canary),
      locateIn([b, a], marker()),
      locateIn([b, a], canary),
    ])
    const row = { kind: 'row', table: 'notes', pk: '2' }
    assert.deepEqual(there, [{ ...row, plantIndex: 1 }])
    assert.deepEqual(reversed, [{ ...row, plantIndex: 0 }])
    assert.deepEqual(absent, [{ kind: 'refused', reason: 'row_absent' }])
  })

  it('a canary in two databases names no row', async () => {
    const canary = marker()
    const row = `INSERT INTO notes VALUES (2, 102, '${canary}');`
    assert.deepEqual(await locateIn([await labOf(row), await labOf(row, 1)], canary), [
      { kind: 'refused', reason: 'row_ambiguous', cause: 'multiple_databases' },
    ])
  })
})

describe('discovery gaps', () => {
  const GAP = dbUnreachable('mysql@ctr-b: no user database')
  const NAMED = 'database_unverified; db_unreachable: mysql@ctr-b: no user database'
  const canary = marker()

  function portOf(files: readonly string[], gaps: readonly LabDbGap[]) {
    const port = bindLabDbSnapshotPort({
      exec: {
        run: async argv =>
          runFakeSqlite3Cli(argv, dir, (db, sql) => {
            return printedRows(db, sql)
          }),
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      },
      connections: async () => ({
        conns: files.map((file): DbConnection => ({ engine: 'sqlite', container: 'ctr-a', file })),
        gaps,
      }),
    })
    return port.kind === 'bound' ? port : assert.fail(port.reason)
  }
  const keyed = (port: ReturnType<typeof portOf>, table: string) =>
    port.capture([{ table, pk: '1', owner: BOB }], OWNERSHIP, live()).then(r => r.capture)

  it('a partial gap keeps the keyed reads of a verified database and refuses every whole-lab read', async () => {
    const files = [dbFile(`INSERT INTO notes VALUES (2, 102, '${canary}');`)]
    const port = portOf(files, [GAP])
    assert.equal((await keyed(port, 'notes')).kind, 'complete')
    assert.deepEqual(
      await port.locate([{ owner: 'bob', plaintext: canary }], OWNERSHIP, live(), 'one'),
      [{ kind: 'row', table: 'notes', pk: '2', plantIndex: 0 }],
    )
    const refused = { kind: 'refused', reason: NAMED }
    assert.deepEqual(await keyed(port, 'invoices'), refused)
    assert.deepEqual(await port.captureScope(live()), refused)
    assert.deepEqual(await port.locateAddressedRows(['1'], live()), refused)
    assert.deepEqual(await port.scanGrantRows(0, live()), refused)
    assert.match(JSON.stringify(await port.digestScope(live())), /database_unverified/)

    // The twin whose discovery reached everything answers the same whole-lab reads.
    const whole = portOf(files, [])
    assert.equal((await whole.captureScope(live())).kind, 'complete')
    assert.equal((await whole.scanGrantRows(0, live())).kind, 'complete')
    assert.doesNotMatch(JSON.stringify(await whole.digestScope(live())), /unverified/)
  })

  it('a lab whose every database is a gap refuses every read database_unverified', async () => {
    const port = portOf([], [GAP])
    const refused = { kind: 'refused', reason: NAMED }
    assert.deepEqual(await keyed(port, 'notes'), refused)
    assert.deepEqual(await port.captureScope(live()), refused)
    const bob = { owner: 'bob', plaintext: canary }
    assert.deepEqual(await port.locate([bob], OWNERSHIP, live(), 'one'), [
      { kind: 'refused', reason: 'database_unverified', detail: `${GAP.reason}: ${GAP.detail}` },
    ])
  })
})
