/**
 * A lab DB whose container engine is the only stand-in: the persistent read session's `exec -i` argv runs a host process
 * speaking the CLI frame protocol over a real SQLite file (or answering `[]` for the server engines), with a log of every
 * statement by client and one write committed in the middle of a snapshot.
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after } from 'node:test'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlant,
  type DbPlantExecutor,
} from '../../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import { noSqliteSearch } from './hermetic-db-reads.ts'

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
  if (!db) return
  try {
    for (const row of db.prepare(s).all()) process.stdout.write(String(Object.values(row)[0] ?? '') + '\n')
  } catch (err) { process.stderr.write(String(err) + '\n'); process.exit(1) }
  const write = inTxn ? fs.readFileSync(writeFile, 'utf8') : ''
  if (write === '') return
  fs.writeFileSync(writeFile, '')
  const app = new DatabaseSync(file)
  app.exec(write)
  app.close()
}
`

export interface SnapshotLab {
  readonly plant: DbPlant
  /** Commits `sql` right after the next snapshot's first SELECT. */
  readonly writeMidSnapshot: (sql: string) => void
  /** Every statement so far, with the pid of the client that ran it; cleared. */
  readonly drain: () => { pid: number; sql: string }[]
}

let seq = 0
/** A plant over `conn` whose every read rides the persistent {@link CLIENT}; its files live in `dir`. */
export function snapshotLab(dir: string, conn: DbConnection): SnapshotLab {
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
    listSqliteFiles: noSqliteSearch,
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
