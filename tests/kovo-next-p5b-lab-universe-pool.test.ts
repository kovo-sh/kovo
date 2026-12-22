/**
 * Forkable lab DB universes (`lab-universe-pool.ts`, `db-plant-template-fork.ts`): a run's live DB freezes into `S_0`
 * and a warm standby of isolated copies is handed out without an engine round trip. SQLite runs for real (the fake
 * engine maps each SANDBOX-RULE-admitted `exec` argv onto a temp-dir file through `node:sqlite` / `rm`); Postgres is
 * pinned at the exact admitted `psql` argv. Destructive writes in one fork never reach the live DB, `S_0` or a sibling.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type {
  LabUniverseForkHandle,
  LabUniversePort,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-universe-pool-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** A fake engine running `sqlite3` / `rm` execs against host files (container paths are host temp paths). */
function sqliteEngine(): DbPlantExecutor & { readonly calls: string[][] } {
  const calls: string[][] = []
  return {
    calls,
    async run(argv, _signal) {
      assertSandboxRuleArgv(argv, 'lab')
      calls.push([...argv])
      const [verb, , client, ...rest] = argv
      assert.equal(verb, 'exec')
      if (client === 'rm') {
        assert.deepEqual(rest.slice(0, 2), ['-f', '--'])
        for (const file of rest.slice(2)) rmSync(file, { force: true })
        return ''
      }
      assert.equal(client, 'sqlite3')
      const readOnly = rest.includes('-readonly')
      const [file, sql] = rest.slice(-2) as [string, string]
      if (!existsSync(file)) throw new Error(`unable to open database "${file}"`)
      const db = new DatabaseSync(file, { readOnly })
      try {
        if (!readOnly) {
          db.exec(sql)
          return ''
        }
        return db
          .prepare(sql)
          .all()
          .map(
            row =>
              Object.values(row)
                .map(v => (v === null ? '' : String(v)))
                .join('|') + '\n',
          )
          .join('')
      } finally {
        db.close()
      }
    },
  }
}

function seedSqlite(name: string): Extract<DbConnection, { engine: 'sqlite' }> {
  const dir = mkdtempSync(join(root, `${name}-`))
  const file = join(dir, 'app.sqlite')
  const db = new DatabaseSync(file)
  db.exec(
    'PRAGMA journal_mode=WAL; CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, body TEXT);' +
      "INSERT INTO notes (owner, body) VALUES ('tenant-a', 'a1'), ('tenant-a', 'a2'), ('tenant-b', 'b1');",
  )
  db.close()
  return { engine: 'sqlite', container: 'app-a-primary', file }
}

const rowsOf = (file: string): string[] => {
  const db = new DatabaseSync(file, { readOnly: true })
  try {
    return db
      .prepare('SELECT owner, body FROM notes ORDER BY id')
      .all()
      .map(r => `${String(r.owner)}:${String(r.body)}`)
  } finally {
    db.close()
  }
}

const fileOf = (conn: DbConnection): string => {
  assert.equal(conn.engine, 'sqlite')
  return conn.file
}

const SEED = ['tenant-a:a1', 'tenant-a:a2', 'tenant-b:b1']

function forked(port: LabUniversePort, runId: string): LabUniverseForkHandle {
  const outcome = port.checkout(runId)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  return outcome.handle
}

/** Yields to the event loop until the background refill handed out a ready fork. */
async function forkedAfterRefill(
  port: LabUniversePort,
  runId: string,
): Promise<LabUniverseForkHandle> {
  for (;;) {
    const outcome = port.checkout(runId)
    if (outcome.kind === 'forked') return outcome.handle
    assert.deepEqual(outcome, { kind: 'unsupported', reason: 'pool_exhausted' })
    await new Promise(resolve => setImmediate(resolve))
  }
}

describe('sqlite_tmpfs universe (real SQLite files)', () => {
  it('warm checkout issues zero engine execs and every branch B_probe/B_ctrl/B_anon/B_noop is isolated', async () => {
    const live = seedSqlite('branches')
    const engine = sqliteEngine()
    const port = createLabUniversePort({ standby: 4 })
    assert.deepEqual(await port.start('run-1', [live], engine, signal), {
      kind: 'warm',
      backend: 'sqlite_tmpfs',
      standby: 4,
    })
    // freeze (1 VACUUM INTO of the live DB) + 4 standby mints, all read-only snapshots.
    assert.equal(engine.calls.length, 5)
    assert.ok(
      engine.calls.every(
        argv => argv.includes('-readonly') && argv.at(-1)!.startsWith('VACUUM INTO '),
      ),
    )

    const before = engine.calls.length
    const outcomes = [0, 1, 2, 3].map(() => port.checkout('run-1'))
    // The checkout itself is a synchronous standby pop: no engine round trip happens before it returns.
    assert.equal(engine.calls.length, before)
    const [probe, ctrl, anon, noop] = outcomes.map(o => {
      assert.equal(o.kind, 'forked')
      assert.equal(o.backend, 'sqlite_tmpfs')
      assert.ok(Number.isFinite(o.checkoutMs) && o.checkoutMs >= 0)
      return o.handle
    }) as [
      LabUniverseForkHandle,
      LabUniverseForkHandle,
      LabUniverseForkHandle,
      LabUniverseForkHandle,
    ]
    const files = [probe, ctrl, anon, noop].map(h => fileOf(h.connections[0]))
    assert.equal(new Set([...files, live.file]).size, 5)
    for (const file of files) assert.deepEqual(rowsOf(file), SEED)

    const write = (h: LabUniverseForkHandle, sql: string) => {
      const db = new DatabaseSync(fileOf(h.connections[0]))
      db.exec(sql)
      db.close()
    }
    write(probe, 'DELETE FROM notes')
    write(ctrl, "UPDATE notes SET body = 'ctrl' WHERE owner = 'tenant-b'")
    write(anon, "INSERT INTO notes (owner, body) VALUES ('anon', 'x')")
    assert.deepEqual(rowsOf(fileOf(probe.connections[0])), [])
    assert.deepEqual(rowsOf(fileOf(ctrl.connections[0])), [
      'tenant-a:a1',
      'tenant-a:a2',
      'tenant-b:ctrl',
    ])
    assert.deepEqual(rowsOf(fileOf(anon.connections[0])), [...SEED, 'anon:x'])
    assert.deepEqual(rowsOf(fileOf(noop.connections[0])), SEED)
    assert.deepEqual(rowsOf(live.file), SEED)

    // The refilled standby is minted from S_0, untouched by every branch's writes.
    const refilled = await forkedAfterRefill(port, 'run-1')
    assert.deepEqual(rowsOf(fileOf(refilled.connections[0])), SEED)

    await port.disposeRun('run-1')
    assert.deepEqual(readdirSync(join(live.file, '..')).sort(), [
      'app.sqlite',
      'app.sqlite-shm',
      'app.sqlite-wal',
    ])
    assert.deepEqual(port.checkout('run-1'), { kind: 'unsupported', reason: 'not_started' })
  })

  it('clean twin: live writes after the freeze never reach a checked-out or refilled fork', async () => {
    const live = seedSqlite('clean-twin')
    const port = createLabUniversePort({ standby: 1 })
    await port.start('run-2', [live], sqliteEngine(), signal)
    const db = new DatabaseSync(live.file)
    db.exec("INSERT INTO notes (owner, body) VALUES ('tenant-a', 'live-later')")
    db.close()
    const fork = forked(port, 'run-2')
    assert.deepEqual(rowsOf(fileOf(fork.connections[0])), SEED)
    const next = await forkedAfterRefill(port, 'run-2')
    assert.deepEqual(rowsOf(fileOf(next.connections[0])), SEED)
    assert.deepEqual(rowsOf(live.file), [...SEED, 'tenant-a:live-later'])
    await port.disposeAll()
  })

  it('ephemeral_fork_destructive drops its fork in finally, on success and on a throwing probe', async () => {
    const live = seedSqlite('ephemeral')
    const port = createLabUniversePort({ standby: 2 })
    await port.start('run-3', [live], sqliteEngine(), signal)
    let seen = ''
    const ran = await port.runEphemeralDestructive('run-3', async handle => {
      seen = fileOf(handle.connections[0])
      const db = new DatabaseSync(seen)
      db.exec('DELETE FROM notes')
      db.close()
      return rowsOf(seen).length
    })
    assert.equal(ran.kind, 'ran')
    assert.equal(ran.kind === 'ran' && ran.value, 0)
    assert.equal(existsSync(seen), false)
    assert.deepEqual(rowsOf(live.file), SEED)

    let thrownFile = ''
    await assert.rejects(
      port.runEphemeralDestructive('run-3', async handle => {
        thrownFile = fileOf(handle.connections[0])
        throw new Error('probe exploded')
      }),
      /probe exploded/,
    )
    assert.equal(existsSync(thrownFile), false)
    await port.disposeRun('run-3')
    assert.equal(
      readdirSync(join(live.file, '..')).some(name => name.startsWith('kovo-')),
      false,
    )
  })

  it('an empty standby answers pool_exhausted, never a live-DB fallback', async () => {
    const live = seedSqlite('exhausted')
    const engine = sqliteEngine()
    const port = createLabUniversePort({ standby: 1 })
    await port.start('run-4', [live], engine, signal)
    forked(port, 'run-4')
    assert.deepEqual(port.checkout('run-4'), { kind: 'unsupported', reason: 'pool_exhausted' })
    await port.disposeRun('run-4')
    assert.ok(engine.calls.every(argv => !argv.includes(live.file) || argv.includes('-readonly')))
  })
})

/** Records every admitted `psql` argv; `failOn` rejects the statement it matches (the engine's own error). */
function postgresEngine(failOn: (sql: string) => boolean = () => false) {
  const calls: string[][] = []
  const executor: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      calls.push([...argv])
      const sql = argv.at(-1)!.replace(/^--command=/, '')
      if (failOn(sql))
        throw new Error(`psql: ERROR: source database "app" is being accessed by other users`)
      return ''
    },
  }
  const sqls = () => calls.map(argv => argv.at(-1)!.replace(/^--command=/, ''))
  return { calls, executor, sqls }
}

const pgConn = (database: string): DbConnection => ({
  engine: 'postgres',
  container: 'app-a-db',
  user: 'app',
  database,
  auth: { kind: 'container_local' },
})

describe('postgres_template universe (admitted psql argv)', () => {
  it('freezes S_0 with CREATE DATABASE ... WITH TEMPLATE ... STRATEGY = FILE_COPY and forks from it', async () => {
    const engine = postgresEngine()
    const port = createLabUniversePort({ standby: 2 })
    const conn = pgConn('app')
    assert.deepEqual(await port.start('run-pg', [conn], engine.executor, signal), {
      kind: 'warm',
      backend: 'postgres_template',
      standby: 2,
    })
    const [freeze, close, mintA, mintB] = engine.sqls()
    const s0 =
      /^CREATE DATABASE "(kovo_s0_[0-9a-f]{16})" WITH TEMPLATE "app" STRATEGY = FILE_COPY$/.exec(
        freeze!,
      )?.[1]
    assert.ok(s0, freeze)
    assert.equal(close, `ALTER DATABASE "${s0}" WITH ALLOW_CONNECTIONS false`)
    for (const mint of [mintA, mintB])
      assert.match(
        mint!,
        new RegExp(
          `^CREATE DATABASE "kovo_fork_[0-9a-f]{16}" WITH TEMPLATE "${s0}" STRATEGY = FILE_COPY$`,
        ),
      )
    for (const argv of engine.calls) {
      assert.deepEqual(argv.slice(0, 3), ['exec', 'app-a-db', 'psql'])
      assert.ok(argv.includes('--dbname=postgres'), 'statements run on the maintenance database')
      assert.ok(argv.includes('--set=ON_ERROR_STOP=1'))
    }

    const before = engine.calls.length
    const outcome = port.checkout('run-pg')
    assert.equal(engine.calls.length, before)
    assert.equal(outcome.kind, 'forked')
    const handle = outcome.kind === 'forked' ? outcome.handle : assert.fail()
    assert.equal(handle.connections[0].engine, 'postgres')
    assert.equal(
      handle.connections[0].engine === 'postgres' && handle.connections[0].database,
      handle.forkId,
    )
    assert.equal(
      mintA,
      `CREATE DATABASE "${handle.forkId}" WITH TEMPLATE "${s0}" STRATEGY = FILE_COPY`,
    )
    await handle.dispose()
    await handle.dispose()
    assert.equal(
      engine.sqls().filter(sql => sql === `DROP DATABASE IF EXISTS "${handle.forkId}" WITH (FORCE)`)
        .length,
      1,
    )

    await port.disposeRun('run-pg')
    const drops = engine.sqls().filter(sql => sql.startsWith('DROP DATABASE'))
    assert.ok(drops.includes(`DROP DATABASE IF EXISTS "${s0}" WITH (FORCE)`))
    // fork A (dropped once by its handle), fork B, the refill minted after checkout, and S_0.
    assert.equal(drops.length, 4)
  })

  it('an app living in the postgres database is cloned from a template1 session', async () => {
    const engine = postgresEngine()
    const port = createLabUniversePort({ standby: 1 })
    await port.start('run-pg-maint', [pgConn('postgres')], engine.executor, signal)
    assert.ok(engine.calls.every(argv => argv.includes('--dbname=template1')))
    assert.match(engine.sqls()[0]!, /WITH TEMPLATE "postgres" STRATEGY = FILE_COPY$/)
    await port.disposeAll()
  })

  it('a failed mint fails start closed and still drops S_0 and the interrupted fork', async () => {
    let mints = 0
    const engine = postgresEngine(
      sql => sql.includes('"kovo_fork_') && sql.startsWith('CREATE') && ++mints === 2,
    )
    const port = createLabUniversePort({ standby: 2 })
    await assert.rejects(
      port.start('run-pg-fail', [pgConn('app')], engine.executor, signal),
      /being accessed by other users/,
    )
    const created = engine.sqls().flatMap(sql => /^CREATE DATABASE "([^"]+)"/.exec(sql)?.[1] ?? [])
    const dropped = engine
      .sqls()
      .flatMap(sql => /^DROP DATABASE IF EXISTS "([^"]+)"/.exec(sql)?.[1] ?? [])
    assert.equal(created.length, 3)
    assert.deepEqual([...dropped].sort(), [...created].sort())
    assert.deepEqual(port.checkout('run-pg-fail'), { kind: 'unsupported', reason: 'not_started' })
  })
})

/**
 * A Postgres whose live database the app's pool holds open: the template clone of `app` answers `55006`; `failArgv`
 * rejects any other admitted argv it matches (the engine's own error).
 */
function busyPostgresEngine(failArgv: (argv: readonly string[]) => boolean = () => false) {
  const calls: string[][] = []
  const executor: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      calls.push([...argv])
      if (argv.at(-1)!.includes('WITH TEMPLATE "app"'))
        throw new Error('psql: ERROR:  source database "app" is being accessed by other users')
      if (failArgv(argv)) throw new Error(`${argv[2]}: engine failure`)
      // The live database's owner role (`psql --tuples-only --no-align` prints it bare).
      if (argv.at(-1)!.includes('pg_get_userbyid(datdba)')) return 'app_owner\n'
      return ''
    },
  }
  const sqls = () =>
    calls.flatMap(argv => (argv.at(-1)!.startsWith('--command=') ? [argv.at(-1)!.slice(10)] : []))
  return { calls, executor, sqls }
}

describe('postgres_template S_0 freeze on a live database other sessions hold open (55006)', () => {
  it('falls back to a non-shell pg_dump -> psql --file copy, closes S_0, and mints from it', async () => {
    const engine = busyPostgresEngine()
    const port = createLabUniversePort({ standby: 1 })
    assert.deepEqual(await port.start('run-pg-busy', [pgConn('app')], engine.executor, signal), {
      kind: 'warm',
      backend: 'postgres_template',
      standby: 1,
    })
    const s0 = /^CREATE DATABASE "(kovo_s0_[0-9a-f]{16})" WITH TEMPLATE "app"/.exec(
      engine.sqls()[0]!,
    )?.[1]
    assert.ok(s0)
    assert.equal(
      engine.sqls()[1],
      `SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'app'`,
      'the fallback reads the live database owner',
    )
    assert.equal(
      engine.sqls()[2],
      `CREATE DATABASE "${s0}" WITH TEMPLATE template0 OWNER "app_owner"`,
      'S_0 is owned by the live owner, not the superuser',
    )
    const tools = engine.calls.map(argv => argv[2])
    assert.deepEqual(tools, ['psql', 'psql', 'psql', 'pg_dump', 'psql', 'rm', 'psql', 'psql'])
    const dump = engine.calls[3]!
    const restore = engine.calls[4]!
    assert.ok(dump.includes('--dbname=app'), 'the dump reads the live database (MVCC snapshot)')
    assert.ok(
      !dump.includes('--no-owner') && !dump.includes('--no-privileges'),
      'S_0 keeps owners and privileges, as the FILE_COPY clone does',
    )
    assert.ok(restore.includes(`--dbname=${s0}`), 'the restore writes only S_0')
    assert.ok(restore.includes('--set=ON_ERROR_STOP=1'))
    const file = dump.find(a => a.startsWith('--file='))
    assert.equal(
      restore.find(a => a.startsWith('--file=')),
      file,
    )
    assert.deepEqual(engine.calls[5]!.slice(-2), ['--', file!.slice('--file='.length)])
    assert.ok(!engine.calls.flat().some(a => a === 'sh' || a === '-c' || a === 'bash'), 'no shell')
    assert.ok(
      !engine
        .sqls()
        .some(sql => /pg_terminate_backend|WITH \(FORCE\)/.test(sql) && sql.includes('"app"')),
    )
    assert.equal(engine.sqls()[3], `ALTER DATABASE "${s0}" WITH ALLOW_CONNECTIONS false`)
    assert.match(
      engine.sqls()[4]!,
      new RegExp(
        `^CREATE DATABASE "kovo_fork_[0-9a-f]{16}" WITH TEMPLATE "${s0}" STRATEGY = FILE_COPY$`,
      ),
    )
    await port.disposeRun('run-pg-busy')
  })

  it('a mid-dump failure fails start closed and drops S_0 WITH (FORCE) plus the dump file', async () => {
    const engine = busyPostgresEngine(argv => argv[2] === 'pg_dump')
    const port = createLabUniversePort({ standby: 1 })
    await assert.rejects(
      port.start('run-pg-busy-fail', [pgConn('app')], engine.executor, signal),
      /pg_dump: engine failure/,
    )
    const s0 = /^CREATE DATABASE "(kovo_s0_[0-9a-f]{16})"/.exec(engine.sqls()[0]!)?.[1]
    assert.ok(engine.sqls().includes(`DROP DATABASE IF EXISTS "${s0}" WITH (FORCE)`))
    assert.ok(engine.calls.some(argv => argv[2] === 'rm' && argv.at(-1) === `/tmp/${s0}.sql`))
    assert.ok(!engine.calls.some(argv => argv.at(-1)!.includes('ALLOW_CONNECTIONS')))
    assert.ok(!engine.sqls().some(sql => sql.includes('kovo_fork_')), 'nothing is minted')
    assert.deepEqual(port.checkout('run-pg-busy-fail'), {
      kind: 'unsupported',
      reason: 'not_started',
    })
  })

  it('a freeze cancelled mid-dump still drops S_0 and removes the dump file', async () => {
    const calls: string[][] = []
    const cancel = new AbortController()
    const executor: DbPlantExecutor = {
      async run(argv, runSignal) {
        assertSandboxRuleArgv(argv, 'lab')
        // The engine honours its signal: an aborted one never reaches the container.
        runSignal?.throwIfAborted()
        calls.push([...argv])
        if (argv.at(-1)!.includes('WITH TEMPLATE "app"'))
          throw new Error('psql: ERROR:  source database "app" is being accessed by other users')
        if (argv[2] === 'pg_dump') {
          cancel.abort(new Error('run cancelled'))
          throw new Error('pg_dump: interrupted')
        }
        return ''
      },
    }
    const port = createLabUniversePort({ standby: 1 })
    await assert.rejects(port.start('run-pg-busy-cancel', [pgConn('app')], executor, cancel.signal))
    const s0 = /^CREATE DATABASE "(kovo_s0_[0-9a-f]{16})"/.exec(calls[0]!.at(-1)!.slice(10))?.[1]
    assert.ok(s0)
    assert.ok(
      calls.some(argv => argv.at(-1) === `--command=DROP DATABASE IF EXISTS "${s0}" WITH (FORCE)`),
    )
    assert.ok(calls.some(argv => argv[2] === 'rm' && argv.at(-1) === `/tmp/${s0}.sql`))
  })

  it('any other freeze error fails closed without the dump fallback', async () => {
    const calls: string[][] = []
    const failing: DbPlantExecutor = {
      async run(argv) {
        calls.push([...argv])
        if (argv.at(-1)!.includes('WITH TEMPLATE "app"'))
          throw new Error('psql: ERROR:  permission denied to create database')
        return ''
      },
    }
    const port = createLabUniversePort({ standby: 1 })
    await assert.rejects(
      port.start('run-pg-denied', [pgConn('app')], failing, signal),
      /permission denied/,
    )
    assert.ok(!calls.some(argv => argv[2] === 'pg_dump' || argv.at(-1)!.includes('template0')))
  })
})

describe('unforkable engines', () => {
  it('mysql / mariadb answer engine_unforkable without any engine exec', async () => {
    const engine = postgresEngine()
    const port = createLabUniversePort({ standby: 2 })
    for (const engineName of ['mysql', 'mariadb'] as const) {
      const runId = `run-${engineName}`
      const conn: DbConnection = {
        ...(pgConn('app') as DbConnection & { engine: 'postgres' }),
        engine: engineName,
      }
      assert.deepEqual(await port.start(runId, [conn], engine.executor, signal), {
        kind: 'unsupported',
        reason: 'engine_unforkable',
      })
      assert.deepEqual(port.checkout(runId), { kind: 'unsupported', reason: 'engine_unforkable' })
      assert.deepEqual(await port.runEphemeralDestructive(runId, async () => 1), {
        kind: 'unsupported',
        reason: 'engine_unforkable',
      })
    }
    assert.equal(engine.calls.length, 0)
    await port.disposeAll()
  })

  it('refuses a non-positive standby depth', () => {
    assert.throws(() => createLabUniversePort({ standby: 0 }), /positive integer/)
  })
})
