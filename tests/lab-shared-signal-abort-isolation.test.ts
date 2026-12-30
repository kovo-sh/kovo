/**
 * Abort ownership of the lab's shared discoveries (hermetic, < 1s): the read that happened to start one never owns it,
 * so its abort neither fails nor cancels what another read still waits on; with nobody waiting the work stops. Beside
 * it, the one refusal precedence of every single-database read once a candidate was skipped.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, test } from 'node:test'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { createTargetLogReader } from '../src/server/runtime/lab/target-log-reader.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const root = mkdtempSync(join(tmpdir(), 'kovo-shared-abort-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** Work that answers `value` once released and rejects as soon as the signal it was given aborts. */
function gated<T>(value: T) {
  const signals: AbortSignal[] = []
  const gate = Promise.withResolvers<void>()
  const start = (signal: AbortSignal): Promise<T> => {
    signals.push(signal)
    return new Promise((resolve, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason as Error), { once: true })
      void gate.promise.then(() => resolve(value))
    })
  }
  return { signals, start, release: gate.resolve }
}

const exec: DbPlantExecutor = {
  run: async argv =>
    runFakeSqlite3Cli(argv, root, (db, sql) => {
      return printedRows(db, sql)
    }),
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

function sqlite(name: string, schema: string): DbConnection {
  const file = join(root, name)
  const db = new DatabaseSync(file)
  db.exec(schema)
  db.close()
  return { engine: 'sqlite', container: `ctr-${name}`, file }
}

function bound(connections: (signal: AbortSignal) => Promise<readonly DbConnection[]>) {
  const port = bindLabDbSnapshotPort({
    exec,
    connections: async signal => ({ conns: await connections(signal), gaps: [] }),
  })
  return port.kind === 'bound' ? port : assert.fail('unbound port')
}

/** A whole-lab read's answer once a discovery that found no database settled. */
const NO_DATABASE = { kind: 'refused', reason: 'lab_db_tables_unmatched' }

test('snapshot port: the first read aborting never fails the read that joined its discovery', async () => {
  const discovery = gated<readonly DbConnection[]>([])
  const port = bound(discovery.start)
  const [first, second] = [new AbortController(), new AbortController()]
  const a = port.captureScope(first.signal)
  const b = port.captureScope(second.signal)
  first.abort(new Error('round over'))
  assert.deepEqual(await a, { kind: 'truncated', cause: 'read_aborted' })
  assert.equal(discovery.signals[0]?.aborted, false)
  discovery.release()
  assert.deepEqual(await b, NO_DATABASE)
  assert.equal(discovery.signals.length, 1, 'one discovery served both reads')
})

test('snapshot port: a discovery nobody waits on stops, and the next read starts afresh', async () => {
  const discovery = gated<readonly DbConnection[]>([])
  const port = bound(discovery.start)
  const only = new AbortController()
  const read = port.captureScope(only.signal)
  only.abort(new Error('round over'))
  await read
  assert.equal(discovery.signals[0]?.aborted, true)
  discovery.release()
  assert.deepEqual(await port.captureScope(new AbortController().signal), NO_DATABASE)
  assert.equal(discovery.signals.length, 2)
})

test('target log reader: the first read aborting never fails the read that joined its facts', async () => {
  const facts = gated({ serverContainer: 'web', dbConnections: [], containerEnvValues: [] })
  const reader = createTargetLogReader({
    secrets: { runSecrets: () => [], brokerSecrets: () => [], canaryValues: () => [] },
    facts: (_exec, signal) => facts.start(signal),
    engine: {
      listSqliteFiles: noSqliteSearch,
      run: async argv => {
        const line = `${new Date().toISOString()} up\n`
        const bytes = Buffer.from(argv[0] === 'logs' ? line : 'json-file\n', 'utf8')
        return { bytes, truncated: false, totalBytes: bytes.length }
      },
    },
    stateDir: root,
  })
  const first = new AbortController()
  const a = reader.read({}, first.signal)
  const b = reader.read({})
  first.abort(new Error('round over'))
  await assert.rejects(a, /round over/)
  facts.release()
  const read = await b
  assert.ok(read.available, JSON.stringify(read))
  assert.equal(facts.signals.length, 1)
})

test('a skipped candidate refuses every whole-scope read, and a keyed read no verified database answers', async () => {
  const notes = 'CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)'
  const [one, two] = [sqlite('one.db', notes), sqlite('two.db', notes)]
  const skipped: DbConnection = { engine: 'sqlite', container: 'ctr-x', file: '/nowhere/x.db' }
  const signal = new AbortController().signal
  const reasons = async (conns: readonly DbConnection[], table: string) => {
    const port = bound(async () => conns)
    const owner = { principal: 'bob', tenant: 'tenant_b' }
    const keyed = await port.capture([{ table, pk: '1', owner }], { personas: [] }, signal)
    const scope = await port.captureScope(signal)
    return [keyed.capture, scope].map(capture =>
      capture.kind === 'refused' ? capture.reason.split(';')[0] : capture.kind,
    )
  }
  const ambiguous = await reasons([one, two, skipped], 'notes')
  assert.deepEqual(ambiguous, ['lab_db_ambiguous', 'database_unverified'])
  assert.deepEqual(await reasons([skipped], 'notes'), [
    'database_unverified',
    'database_unverified',
  ])
  // A whole-scope read claims every row of the lab, so an unread candidate still refuses it.
  assert.equal((await reasons([one, skipped], 'notes'))[1], 'database_unverified')
})
