/**
 * What a lab fork's snapshot port reads (`<5s`, `$0`, no Docker):
 *   1. The digest sees a burnt key counter and a DDL change, so neither passes for `S_0`.
 *   2. A Postgres superuser session in a clone's journal is never taken for an app's.
 *   3. A `snapshots` drain ends the snapshot client alone.
 * The container engine is the only fake: a `docker` shim on `PATH` running the argv's client on the host.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { readCatalogState } from '../src/server/runtime/lab/db-catalog-state-read.ts'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import {
  clonePgServerArgs,
  pgStatementJournalArgs,
} from '../src/server/runtime/lab/lab-fork-pg-flags.ts'
import { parsePgCsvlog } from '../src/server/runtime/lab/lab-fork-statement-journal.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-ffr-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const live = (): AbortSignal => AbortSignal.timeout(10_000)

/** A `docker` whose `exec` runs the container's client on the host. */
const bin = join(dir, 'bin')
mkdirSync(bin)
writeFileSync(
  join(bin, 'docker'),
  '#!/bin/sh\nwhile [ $# -gt 0 ]; do case "$1" in sqlite3|python3) break;; esac; shift; done\n' +
    '[ "$1" = python3 ] || { echo "no such client" >&2; exit 127; }\nexec "$@"\n',
  { mode: 0o755 },
)
const ENV = {
  ...process.env,
  PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
  DOCKER_HOST: 'unix:///nonexistent/engine.sock',
}

function execSql(file: string, sql: string): void {
  const db = new DatabaseSync(file)
  try {
    db.exec(sql)
  } finally {
    db.close()
  }
}

let files = 0
const SCHEMA =
  'CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT); ' +
  "INSERT INTO notes (body) VALUES ('first')"

/** A fork's own database file. */
function forkFile(ddl = SCHEMA) {
  const file = join(dir, `fork-${++files}.sqlite`)
  execSql(file, `PRAGMA journal_mode = delete; ${ddl}`)
  return { file }
}

const conn = (file: string) => ({ engine: 'sqlite', container: 'fork-app', file }) as const

function portOver(t: TestContext, file: string) {
  const lifetime = new AbortController()
  t.after(() => lifetime.abort(new Error('test over')))
  const exec = createLabDbExecutor(ENV, lifetime.signal)
  const port = bindLabDbSnapshotPort({
    exec,
    connections: async () => ({ conns: [conn(file)], gaps: [] }),
  })
  return { exec, port: port.kind === 'bound' ? port : assert.fail('unbound') }
}

describe('the digest covers key counters and the declared catalog', () => {
  const digestOf = async (port: ReturnType<typeof portOver>['port']) => {
    const read = await port.digestScope(live())
    return read.kind === 'attested' ? read : assert.fail(JSON.stringify(read))
  }

  it('a burnt AUTOINCREMENT value and a DDL change move it; a plain rowid schema digests without a counter', async t => {
    const { file } = forkFile()
    const { port } = portOver(t, file)
    const before = await digestOf(port)
    assert.equal(before.catalog, 'introspected')
    assert.deepEqual(await digestOf(port), { ...before, catalog: 'cached' })
    execSql(file, "INSERT INTO notes (body) VALUES ('x'); DELETE FROM notes WHERE body = 'x'")
    const burnt = await digestOf(port)
    assert.notEqual(burnt.digest, before.digest, 'the same rows, another next key')
    execSql(file, 'CREATE INDEX by_body ON notes (body)')
    const altered = await digestOf(port)
    assert.notEqual(altered.digest, burnt.digest)
    assert.equal(altered.catalog, 'introspected', 'a moved catalog is read afresh')
    execSql(file, "ALTER TABLE notes ADD COLUMN extra TEXT DEFAULT 'a'")
    const added = await digestOf(port)
    execSql(file, "UPDATE notes SET extra = 'b'")
    assert.notEqual((await digestOf(port)).digest, added.digest, 'the new column is hashed')

    const plain = forkFile('CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1)')
    await digestOf(portOver(t, plain.file).port)
  })

  it("Postgres: a sequence's first nextval() moves is_called alone, and an unreadable one refuses", async () => {
    const state = (isCalled: boolean, denied: '0' | '1') =>
      readCatalogState(
        'postgres',
        async sql => {
          if (sql.includes('is_called')) return `["public.s","1","${isCalled}"]\n`
          return sql.includes('has_sequence_privilege') ? `["public.s","${denied}"]\n` : '["ddl"]\n'
        },
        live(),
      )
    const [untouched, called] = [await state(false, '0'), await state(true, '0')]
    assert.ok(untouched.kind === 'read' && called.kind === 'read')
    assert.notEqual(untouched.counters, called.counters)
    assert.deepEqual(await state(false, '1'), { kind: 'refused', unreadableCounter: 'public.s' })
  })
})

describe("a Postgres superuser session never passes for the app's statements", () => {
  const row = (user: string, message: string, location: string): string => {
    const cols = Array.from({ length: 26 }, () => '')
    Object.assign(cols, { 0: 'now', 1: user, 5: 's1', 11: 'LOG', 13: message, 21: location })
    return `${cols.map(c => `"${c}"`).join(',')}\n`
  }
  const app = row('app', 'statement: SELECT 1', 'exec_simple_query, postgres.c:1')

  it('a superuser connection row alone leaves the journal unattested', () => {
    assert.equal(parsePgCsvlog(app, 0, ['postgres']).kind, 'complete')
    const injected = row(
      'postgres',
      'connection authorized: user=postgres',
      'PerformAuthentication, postinit.c:1',
    )
    assert.deepEqual(parsePgCsvlog(app + injected, 0, ['postgres']), {
      kind: 'unattested',
      reason: 'csvlog_superuser_session',
    })
    assert.ok(pgStatementJournalArgs('').includes('log_connections=on'))
    assert.deepEqual(clonePgServerArgs(['-c', 'log_connections=off', '-c', 'work_mem=8MB']), [
      '-c',
      'work_mem=8MB',
    ])
  })
})

describe('a snapshot drain ends the snapshot client and keeps the idle read client', () => {
  it('drains one child of two, and the kept one still answers', async t => {
    const drained: unknown[] = []
    const on = (message: unknown): void => void drained.push(message)
    subscribe('lab.db_read_session.drained_before_reset', on)
    t.after(() => void unsubscribe('lab.db_read_session.drained_before_reset', on))
    const { port } = portOver(t, forkFile().file)
    assert.equal((await port.digestScope(live())).kind, 'attested')
    await port.drainSessions('snapshots')
    assert.deepEqual(drained, [{ children: 1 }])
    assert.equal((await port.digestScope(live())).kind, 'attested')
    await port.drainSessions('all')
    assert.deepEqual(drained.at(-1), { children: 2 }, 'the read client outlived the first drain')
  })
})
