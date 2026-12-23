/**
 * AUDIT20 PR 1: two state-diff blind spots. (1) An `O_RDWR` open of a watched path is journaled as a `write`
 * (`O_RDONLY` stays `open_read`), over a real AF_UNIX daemon socket. (2) Every read of one DB snapshot rides ONE
 * `REPEATABLE READ READ ONLY` transaction on one persistent client, so a write committed between two of its
 * statements is seen by all of them or by none. The container engine is the only stand-in: its `exec -i` argv runs a
 * host process that speaks the CLI frame protocol over a real SQLite file (or answers `[]` for the server engines).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import {
  listenDisposableStream,
  spawnDisposable,
} from '../src/server/runtime/disposable-handles.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlant,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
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
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-audit20-pr1-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const live = (): AbortSignal => new AbortController().signal

describe('eBPF openat access mode', () => {
  it('O_WRONLY and O_RDWR are writes, O_RDONLY stays open_read, whatever the other flags', async t => {
    const budget = 64 * 1024
    const journal = new LabPhysicalSensorJournal(budget, () => 1, processHostOrderClock())
    const secret = `kovo-canary-${'d'.repeat(48)}`
    journal.watchSecret(secret)
    const O_CREAT_TRUNC_CLOEXEC = 0o2001100
    const flags = [0o0, 0o1, 0o2, O_CREAT_TRUNC_CLOEXEC, 0o2 | O_CREAT_TRUNC_CLOEXEC]
    const onConnection = (socket: Socket): void => {
      socket.once('data', chunk => {
        const { cgroupIds } = JSON.parse(chunk.toString('utf8')) as { cgroupIds: string[] }
        const path = Buffer.from(`/srv/${secret}`).toString('base64')
        const frames = [
          { type: 'subscribed', cgroupIds },
          ...flags.map(f => ({
            type: 'openat',
            cgroupId: cgroupIds[0],
            path,
            flags: f,
            ret: 5,
            truncated: false,
          })),
        ]
        socket.write(frames.map(f => `${JSON.stringify({ v: 1, ...f })}\n`).join(''))
      })
    }
    const socketPath = join(dir, 'sensor.sock')
    await listenDisposableStream({ defer: fn => t.after(fn) }, onConnection, { socketPath })
    const attachment = await attachLabEbpfSensors(journal, {
      containers: ['app-a'],
      docker: async () => `${process.pid}\n`,
      socketPath,
      frameBudgetBytes: budget,
      signal: AbortSignal.timeout(60_000),
    })
    assert.ok(attachment.kind === 'attached', JSON.stringify(attachment))
    t.after(() => attachment.collector.close())
    while (journal.envelope().records.length < flags.length)
      await new Promise(resolve => setTimeout(resolve, 2))
    assert.deepEqual(
      journal.envelope().records.map(r => (r.kind === 'vfs_access' ? r.entry.kind : r.kind)),
      ['open_read', 'write', 'write', 'open_read', 'write'],
    )
  })
})

/**
 * The in-container CLI: argv `<log> <db file | ''> <write file>`. Every statement is appended to the log as
 * `[pid, sql]`. With a db file it runs over a real SQLite connection (read-only, bailing on an error, as
 * `sqlite3 -readonly -bail`), and right after its first in-transaction SELECT it commits the SQL in the write file (if any, once) on
 * a second connection: the app's concurrent write. Without one it answers every SELECT with `[]`.
 */
const CLIENT = String.raw`
const fs = require('node:fs')
const { DatabaseSync } = require('node:sqlite')
const [log, file, writeFile] = process.argv.slice(1)
const db = file ? new DatabaseSync(file, { readOnly: true }) : null
let buf = '', stmt = [], inTxn = false
process.stdin.on('data', d => {
  buf += d
  let i
  while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); handle(line) }
})
process.stdin.on('end', () => process.exit(0))
function handle(line) {
  if (line === ';') { const s = stmt.join('\n'); stmt = []; return run(s) }
  const m = stmt.length === 0 && (/^\\echo (.*)$/.exec(line) || /^SELECT '(.*)';$/.exec(line) || /^\.print (.*)$/.exec(line))
  if (m) return void process.stdout.write(m[1] + '\n')
  stmt.push(line)
}
function run(s) {
  fs.appendFileSync(log, JSON.stringify([process.pid, s]) + '\n')
  if (!s.startsWith('SELECT')) { inTxn = s !== 'COMMIT' && s !== 'ROLLBACK'; if (db) db.exec(s); return }
  if (!db) return void process.stdout.write('[]\n')
  try {
    const row = db.prepare(s).get()
    if (row) process.stdout.write(String(Object.values(row)[0] ?? '') + '\n')
  } catch (err) { process.stderr.write(String(err) + '\n'); process.exit(1) }
  const write = inTxn ? fs.readFileSync(writeFile, 'utf8') : ''
  if (write === '') return
  fs.writeFileSync(writeFile, '')
  const app = new DatabaseSync(file)
  app.exec(write)
  app.close()
}
`

interface Lab {
  readonly plant: DbPlant
  /** Commits `sql` right after the next snapshot's first SELECT. */
  readonly writeMidSnapshot: (sql: string) => void
  /** Every statement so far, with the pid of the client that ran it; cleared. */
  readonly drain: () => { pid: number; sql: string }[]
}

let seq = 0
function lab(conn: DbConnection): Lab {
  const log = join(dir, `client-${++seq}.log`)
  const writeFile = join(dir, `write-${seq}.sql`)
  writeFileSync(log, '')
  writeFileSync(writeFile, '')
  const lifetime = new AbortController()
  after(() => lifetime.abort(new Error('test over')))
  const executor: DbPlantExecutor = {
    // Only the MySQL-family `--version` probe is one-shot here: no read may leave the persistent client.
    run: async argv => {
      assert.equal(argv.at(-1), '--version', argv.join(' '))
      return 'client 1.0\n'
    },
    readSession: {
      lifetimeSignal: lifetime.signal,
      spawn: (host, argv) => {
        assertSandboxRuleArgv(argv, 'lab')
        const file = conn.engine === 'sqlite' ? conn.file : ''
        const args = ['--no-warnings', '-e', CLIENT, '--', log, file, writeFile]
        return spawnDisposable(host, process.execPath, args, { stdio: ['pipe', 'pipe', 'pipe'] })
      },
    },
  }
  return {
    plant: createDbPlant(conn, executor),
    writeMidSnapshot: sql => writeFileSync(writeFile, sql),
    drain: () => {
      const lines = readFileSync(log, 'utf8').split('\n').slice(0, -1)
      writeFileSync(log, '')
      return lines.map(l => {
        const [pid, sql] = JSON.parse(l) as [number, string]
        return { pid, sql }
      })
    },
  }
}

function sqliteLab(): Lab {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA journal_mode = WAL;
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    INSERT INTO users (id, username) VALUES (101, 'alice'), (102, 'bob');
    INSERT INTO notes (id, owner_id, title) VALUES (1, 102, 'before');`)
  db.close()
  return lab({ engine: 'sqlite', container: 'app-a-db', file })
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
    const out = await captureDbScopeSnapshot(plant, graph, live(), 'sealed')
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
      const { plant, drain } = lab({ engine, ...server, auth })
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
