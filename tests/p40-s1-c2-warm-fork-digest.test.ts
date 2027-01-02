/**
 * P40 S1 (`<5s`, `$0`, zero LLM): a fork's DB read-back is a host-only digest of EVERY verified lab database
 * (`DbSnapshotPort.digestScope`), never the sealed one-database capture, so neither a database past the 512-row capsule
 * ceiling nor a multi-database stack is unattested, and a database the host cannot read whole names its typed reason.
 *
 * Real seams: the fork's snapshot port (`bindLabDbSnapshotPort`) over its own SQLite files; the in-container `sqlite3`
 * CLI is the fake (the container boundary).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { DbSnapshotPort } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { loneScopeOf } from './helpers/db-scope-read.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const WIDE_ROWS = 600

const dir = mkdtempSync(join(tmpdir(), 'kovo-p40-s1-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))
let files = 0

/**
 * A universe's databases: `wide` is one database past the capsule row ceiling; `multi` is an app database plus a
 * sibling audit database (two tabled verified plants); `unverified` adds a candidate that is no database at all.
 */
type Stack = 'wide' | 'multi' | 'unverified'

function seedStack(stack: Stack): { readonly app: string; readonly all: readonly string[] } {
  const app = join(dir, `app-${++files}.sqlite`)
  const db = new DatabaseSync(app)
  db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)')
  if (stack === 'wide') {
    const insert = db.prepare('INSERT INTO notes (body) VALUES (?)')
    db.exec('BEGIN')
    for (let i = 0; i < WIDE_ROWS; i++) insert.run(`seed-${i}`)
    db.exec('COMMIT')
  }
  db.close()
  if (stack === 'wide') return { app, all: [app] }
  const audit = join(dir, `audit-${files}.sqlite`)
  const aux = new DatabaseSync(audit)
  aux.exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY, what TEXT NOT NULL)')
  aux.exec("INSERT INTO audit_log (what) VALUES ('boot')")
  aux.close()
  if (stack === 'multi') return { app, all: [app, audit] }
  const junk = join(dir, `junk-${files}.sqlite`)
  writeFileSync(junk, 'not a database file at all, just text bytes\n'.repeat(8))
  return { app, all: [app, audit, junk] }
}

/** The snapshot port over one fork's OWN database files (never the live lab's). */
const forkDbPortOf = (files: readonly string[]) =>
  bindLabDbSnapshotPort({
    exec: {
      run: async argv =>
        runFakeSqlite3Cli(argv, dir, (db, sql) => {
          return printedRows(db, sql)
        }),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: files.map((file, i) => ({
        engine: 'sqlite' as const,
        container: `fork-db-${i}`,
        file,
      })),
      gaps: [],
    }),
  })

/** The fork's bound snapshot port (the binding always binds one). */
function boundPort(port: DbSnapshotPort | undefined): Extract<DbSnapshotPort, { kind: 'bound' }> {
  assert.equal(port?.kind, 'bound')
  return port as Extract<DbSnapshotPort, { kind: 'bound' }>
}

const live = (): AbortSignal => AbortSignal.timeout(10_000)

function forkDb(stack: Stack) {
  const { app, all } = seedStack(stack)
  const port = boundPort(forkDbPortOf(all))
  const digest = async () => {
    const read = await port.digestScope(live())
    return read.kind === 'attested' ? read.digest : assert.fail(JSON.stringify(read))
  }
  const write = (file: string, sql: string) => {
    const db = new DatabaseSync(file)
    try {
      db.exec(sql)
    } finally {
      db.close()
    }
  }
  return { app, all, port, digest, write }
}

describe('P40 S1: a fork DB past the sealed-capture bounds is still attested whole', () => {
  for (const stack of ['wide', 'multi'] as const)
    it(`${stack}: unchanged databases read back as the same digest`, async () => {
      const { port, digest } = forkDb(stack)
      assert.equal(await digest(), await digest())
      // The whole-scope read covers every tabled database, each its own read.
      const sealed = await port.captureScope(live())
      if (stack === 'wide') {
        const { capture } = loneScopeOf(sealed)
        assert.ok(capture.kind === 'complete' && capture.rows.length >= WIDE_ROWS)
      } else assert.equal(sealed.kind === 'complete' && sealed.byPlant.size, 2)
    })

  for (const [stack, at, sql] of [
    ['wide', 0, "INSERT INTO notes (body) VALUES ('written')"],
    ['multi', 0, "INSERT INTO notes (body) VALUES ('written')"],
    ['multi', 1, "INSERT INTO audit_log (what) VALUES ('read')"],
  ] as const)
    it(`${stack}: a write to database ${at} moves the digest`, async () => {
      const { all, digest, write } = forkDb(stack)
      const before = await digest()
      write(all[at] ?? assert.fail('no such database'), sql)
      assert.notEqual(await digest(), before)
    })
})

describe('P40 S1: a database the host cannot read whole names its typed reason', () => {
  it('an unverified candidate attests nothing: database_unverified', async () => {
    const digest = await forkDb('unverified').port.digestScope(live())
    assert.equal(digest.kind === 'unattested' && digest.reason, 'database_unverified')
  })

  it('an aborted read is read_aborted, never an attested digest', async () => {
    const digest = await forkDb('wide').port.digestScope(AbortSignal.abort(new Error('round over')))
    assert.equal(digest.kind === 'unattested' && digest.reason, 'read_aborted')
  })
})
