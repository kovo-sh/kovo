/**
 * Lab DB snapshot custody (`<5s`, no Docker; real SQLite files):
 *   1. a canary locate and both owner-create reads each ride ONE snapshot transaction per database: a write committed
 *      between their statements is seen by none of them, and concurrent spans over the same databases always settle;
 *   2. a database whose key read fails after its locate is dropped alone; a canary in two databases names no row;
 *   3. a database discovery could not reach (a gap) refuses every whole-lab read `database_unverified`, while a keyed
 *      read a verified database holds still answers.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { locateDbCanaries } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import {
  captureCreatePostSnapshot,
  captureCreatePreSnapshot,
  type CreatePlant,
} from '../src/server/runtime/lab/db-row-create-scan.ts'
import type { LabDbGap } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { snapshotLab, type SnapshotLab } from './helpers/db-snapshot-client.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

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

function createScanTxs(t: TestContext): unknown[] {
  const seen: unknown[] = []
  const on = (message: unknown): void => void seen.push(message)
  subscribe('lab.db_read_session.create_scan_tx', on)
  t.after(() => void unsubscribe('lab.db_read_session.create_scan_tx', on))
  return seen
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

  it('the pre-create read is one instant: canary absence, owner plane and keys', async t => {
    const txs = createScanTxs(t)
    const canary = marker()
    const lab = await labOf()
    lab.writeMidSnapshot(`INSERT INTO notes VALUES (2, 102, '${canary}');`)
    const bob = { owner: 'bob', plaintext: canary }
    const pre = await captureCreatePreSnapshot([lab.at], bob, OWNERSHIP, live())
    assert.ok(pre.kind === 'complete', JSON.stringify(pre))
    assert.deepEqual([...pre.byPlant.get(0)!.keys.get('notes')!], ['1'])
    assertOneTransaction(lab)
    assert.deepEqual(txs, [{ side: 'pre', plantIndex: 0 }])
    assert.deepEqual(await captureCreatePreSnapshot([lab.at], bob, OWNERSHIP, live()), {
      kind: 'refused',
      reason: 'canary_not_absent:row',
    })
  })

  it('the post-create read is one instant: the located row and the keys beside it', async t => {
    const txs = createScanTxs(t)
    const canary = marker()
    const lab = await labOf(`INSERT INTO notes VALUES (2, 102, '${canary}');`, 3)
    lab.writeMidSnapshot(`INSERT INTO notes VALUES (9, 101, 'later');`)
    const post = await captureCreatePostSnapshot(
      [lab.at],
      { owner: 'bob', plaintext: canary, createdWireKeys: ['2'] },
      OWNERSHIP,
      live(),
    )
    assert.ok(post.kind === 'complete', JSON.stringify(post))
    assert.equal(post.plantIndex, 3)
    assert.equal(post.location.pk, '2')
    assert.deepEqual([...post.keys.get('notes')!], ['1', '2'])
    assertOneTransaction(lab)
    assert.deepEqual(txs, [{ side: 'post', plantIndex: 3 }])
  })

  it('concurrent spans over the same databases in opposite orders all settle', async () => {
    const canary = marker()
    const [a, b] = [
      await labOf(),
      await labOf(`INSERT INTO notes VALUES (2, 102, '${canary}');`, 1),
    ]
    const created = { owner: 'bob', plaintext: canary, createdWireKeys: ['2'] }
    const fresh = { owner: 'bob', plaintext: marker() }
    const [post, pre, reversed] = await Promise.all([
      captureCreatePostSnapshot([a.at, b.at], created, OWNERSHIP, live()),
      captureCreatePreSnapshot([b.at, a.at], fresh, OWNERSHIP, live()),
      captureCreatePostSnapshot([b.at, a.at], created, OWNERSHIP, live()),
    ])
    assert.equal(pre.kind, 'complete')
    assert.ok(post.kind === 'complete' && reversed.kind === 'complete')
    assert.deepEqual([post.plantIndex, reversed.plantIndex], [1, 1])
  })

  it('a canary in two databases names no row', async () => {
    const canary = marker()
    const row = `INSERT INTO notes VALUES (2, 102, '${canary}');`
    const plants = [(await labOf(row)).at, (await labOf(row, 1)).at]
    const created = { owner: 'bob', plaintext: canary, createdWireKeys: ['2'] }
    assert.deepEqual(await captureCreatePostSnapshot(plants, created, OWNERSHIP, live()), {
      kind: 'unlocated',
      location: { kind: 'refused', reason: 'row_ambiguous', cause: 'multiple_databases' },
    })
  })

  it('a key read that fails after the locate drops its own database only', async () => {
    const [ok, broken] = [await labOf(), await labOf('', 1)]
    const db = new DatabaseSync(broken.file)
    db.exec('DROP TABLE ticks')
    db.close()
    const fresh = { owner: 'bob', plaintext: marker() }
    const pre = await captureCreatePreSnapshot([ok.at, broken.at], fresh, OWNERSHIP, live())
    assert.ok(pre.kind === 'complete', JSON.stringify(pre))
    assert.deepEqual([...pre.byPlant.keys()], [0])
    assert.equal(pre.dropped.length, 1)
  })
})

describe('discovery gaps', () => {
  const GAP: LabDbGap = { reason: 'db_unreachable', detail: 'mysql@ctr-b: no user database' }
  const NAMED = 'database_unverified; db_unreachable: mysql@ctr-b: no user database'
  const canary = marker()

  function portOf(files: readonly string[], gaps: readonly LabDbGap[]) {
    const port = bindLabDbSnapshotPort({
      exec: {
        run: async argv =>
          runFakeSqlite3Cli(argv, dir, (db, sql) => {
            return printedRows(db, sql)
          }),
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
    assert.deepEqual(await port.captureCreatePre(bob, OWNERSHIP, live()), refused)
    assert.deepEqual(await port.locate([bob], OWNERSHIP, live(), 'one'), [
      { kind: 'refused', reason: 'database_unverified', detail: `${GAP.reason}: ${GAP.detail}` },
    ])
  })
})
