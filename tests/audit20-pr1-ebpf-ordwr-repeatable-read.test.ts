/**
 * AUDIT20 PR 1: two state-diff blind spots. (1) An `O_RDWR` kernel open of a sentinel inode is journaled as a
 * `write` (`O_RDONLY` stays `open_read`), over a real AF_UNIX daemon socket. (2) Every read of one DB snapshot rides ONE
 * `REPEATABLE READ READ ONLY` transaction on one persistent client, so a write committed between two of its
 * statements is seen by all of them or by none. The container engine is the only stand-in: its `exec -i` argv runs a
 * host process that speaks the CLI frame protocol over a real SQLite file (or answers `[]` for the server engines).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { DbPlant } from '../src/server/runtime/lab/db-plant.ts'
import {
  captureDbRowSnapshot,
  captureDbScopeSnapshot,
  type DbSnapshotReadOutcome,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import { attachLabEbpfSensors } from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { snapshotLab, type SnapshotLab } from './helpers/db-snapshot-client.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-audit20-pr1-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const live = (): AbortSignal => new AbortController().signal

describe('eBPF file_open access mode', () => {
  it('O_WRONLY and O_RDWR are writes, O_RDONLY stays open_read, whatever the other flags', async t => {
    const budget = 64 * 1024
    const journal = new LabPhysicalSensorJournal(budget, () => 1, processHostOrderClock())
    const sentinelRoot = mkdtempSync(join(dir, 'sentinel-'))
    const sentinelPath = join(sentinelRoot, 'read')
    writeFileSync(sentinelPath, 'kovo-sentinel\n', { mode: 0o444 })
    const { dev, ino } = statSync(sentinelPath, { bigint: true })
    const O_CREAT_TRUNC_CLOEXEC = 0o2001100
    const flags = [0o0, 0o1, 0o2, O_CREAT_TRUNC_CLOEXEC, 0o2 | O_CREAT_TRUNC_CLOEXEC]
    const daemon = await loopbackSensorDaemon(t)
    const attachment = await attachLabEbpfSensors(journal, {
      containers: ['app-a'],
      docker: async () => `${process.pid}\n`,
      socketPath: daemon.socketPath,
      fsSentinelRoots: [sentinelRoot],
      frameBudgetBytes: budget,
      signal: AbortSignal.timeout(60_000),
    })
    assert.ok(attachment.kind === 'attached', JSON.stringify(attachment))
    t.after(() => attachment.collector.close())
    const { socket, watchAdd } = await daemon.client
    const [cgroupId] = watchAdd.cgroupIds
    const opens = flags.map(f => ({
      type: 'file_open',
      cgroupId,
      dev: `${dev}`,
      ino: `${ino}`,
      flags: f,
    }))
    socket.write(opens.map(sensorFrame).join(''))
    while (journal.envelopeFor('vfs_access').records.length < flags.length)
      await new Promise(resolve => setTimeout(resolve, 2))
    assert.deepEqual(
      journal.envelopeFor('vfs_access').records.map(r => r.entry.kind),
      ['open_read', 'write', 'write', 'open_read', 'write'],
    )
  })
})

let seq = 0
function sqliteLab(): SnapshotLab {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA journal_mode = WAL;
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    INSERT INTO users (id, username) VALUES (101, 'alice'), (102, 'bob');
    INSERT INTO notes (id, owner_id, title) VALUES (1, 102, 'before');`)
  db.close()
  return snapshotLab(dir, { engine: 'sqlite', container: 'app-a-db', file })
}

const PERSONAS = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
]
const BOB = { principal: 'bob', tenant: 'tenant_b' }

/** The captured note: its title and live custody. */
function noteOf(out: DbSnapshotReadOutcome) {
  assert.ok(out.capture.kind === 'complete', JSON.stringify(out.capture))
  const row = out.capture.rows.find(r => r.table === 'notes')
  return { cells: JSON.stringify(row?.cells), owner: row?.owner.kind }
}

describe('single-transaction read snapshots', () => {
  it('a row capture sees none of a write committed between its statements; the next one sees all of it', async () => {
    const { plant, writeMidSnapshot, drain } = sqliteLab()
    const graph = await plant.introspect(live())
    const capture = () =>
      captureDbRowSnapshot(
        plant,
        [{ table: 'notes', pk: '1', owner: BOB }],
        { personas: PERSONAS },
        live(),
        graph,
      )
    const quiet = await capture()
    drain()
    writeMidSnapshot(
      `BEGIN; UPDATE notes SET title = 'after', owner_id = 101 WHERE id = 1; COMMIT;`,
    )
    const during = await capture()
    const ran = drain()
    const later = await capture()

    assert.deepEqual(during, quiet, 'the capture straddling the write is the pre-write state')
    assert.equal(noteOf(during).owner, 'owned')
    assert.notDeepEqual(noteOf(later), noteOf(quiet), 'the write did commit during the capture')

    assert.equal(ran[0]!.sql, 'BEGIN')
    assert.equal(ran.at(-1)!.sql, 'COMMIT')
    const reads = ran.slice(1, -1)
    assert.ok(reads.length >= 2, 'the capture is several statements')
    assert.ok(reads.every(r => r.sql.startsWith('SELECT')))
    assert.equal(new Set(ran.map(r => r.pid)).size, 1)
  })

  it('a whole-scope capture rides one transaction too', async () => {
    const { plant, drain } = sqliteLab()
    const graph = await plant.introspect(live())
    drain()
    const out = await captureDbScopeSnapshot(plant, graph, live())
    assert.equal(out.capture.kind, 'complete')
    const sqls = drain().map(r => r.sql)
    assert.deepEqual([sqls[0], sqls.at(-1)], ['BEGIN', 'COMMIT'])
  })

  it('server engines open REPEATABLE READ READ ONLY', async () => {
    const server = { container: 'app-b-db', user: 'app', database: 'app_b' } as const
    const auth = { kind: 'container_local' } as const
    const mysqlOpen =
      'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;\n' +
      'START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY'
    for (const [engine, open] of [
      ['postgres', 'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'],
      ['mysql', mysqlOpen],
      ['mariadb', mysqlOpen],
    ] as const) {
      const { plant, drain } = snapshotLab(dir, { engine, ...server, auth })
      await plant.readSnapshot(live(), view => view.introspect(live()))
      const sqls = drain().map(r => r.sql)
      assert.equal(sqls[0], open)
      assert.equal(sqls.at(-1), 'COMMIT')
      assert.ok(sqls.length > 3 && sqls.slice(1, -1).every(s => s.startsWith('SELECT')))
    }
  })

  it('a thrown body rolls back on the same client; concurrent snapshots never interleave', async () => {
    const { plant, drain } = sqliteLab()
    await plant.introspect(live())
    drain()
    const cell = { table: 'notes', pk: '1', column: 'title' }
    const failing = plant.readSnapshot(live(), async view => {
      await view.readback(cell, live())
      throw new Error('body failed')
    })
    const next = plant.readSnapshot(live(), view => view.readback(cell, live()))
    await assert.rejects(failing, /body failed/)
    assert.deepEqual(await next, { kind: 'value', value: 'before' })
    const ran = drain()
    assert.deepEqual(
      ran.map(r => (r.sql.startsWith('SELECT') ? 'SELECT' : r.sql)),
      ['BEGIN', 'SELECT', 'ROLLBACK', 'BEGIN', 'SELECT', 'COMMIT'],
    )
    assert.equal(new Set(ran.map(r => r.pid)).size, 1)
  })

  it('once its client is gone a snapshot rejects every read, never re-reading outside the transaction', async () => {
    const { plant, drain } = sqliteLab()
    await plant.introspect(live())
    drain()
    const cell = { table: 'notes', pk: '1', column: 'title' }
    const abort = new AbortController()
    let leaked: DbPlant | null = null
    await plant.readSnapshot(live(), async view => {
      leaked = view
      const inflight = view.readback(cell, abort.signal)
      const queued = view.readback(cell, live())
      abort.abort(new Error('caller gave up'))
      await assert.rejects(inflight, /caller gave up/)
      await assert.rejects(queued, /transaction was lost/)
      await assert.rejects(view.readback(cell, live()), /transaction was lost/)
      await assert.rejects(
        view.deletePlantedRows([{ ...cell, plaintext: 'before' }], live()),
        /write refused/,
      )
    })
    await assert.rejects(leaked!.readback(cell, live()), /already closed/)
    drain()
    const again = await plant.readSnapshot(live(), view => view.readback(cell, live()))
    assert.deepEqual(again, { kind: 'value', value: 'before' })
    assert.equal(drain()[0]!.sql, 'BEGIN', 'a fresh client opens a fresh transaction')
  })

  it('an aborted caller leaves the queue without blocking the snapshots behind it', async () => {
    const { plant } = sqliteLab()
    await plant.introspect(live())
    const cell = { table: 'notes', pk: '1', column: 'title' }
    const gate = Promise.withResolvers<void>()
    const holder = plant.readSnapshot(live(), () => gate.promise)
    const abort = new AbortController()
    const waiting = plant.readSnapshot(abort.signal, view => view.readback(cell, live()))
    const behind = plant.readSnapshot(live(), view => view.readback(cell, live()))
    abort.abort(new Error('settlement clock'))
    await assert.rejects(waiting, /settlement clock/)
    gate.resolve()
    await holder
    assert.deepEqual(await behind, { kind: 'value', value: 'before' })
  })
})
