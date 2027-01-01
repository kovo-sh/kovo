/**
 * DJ-DB-OWNERSHIP-PLANE G10: lab DB reads ride ONE persistent `exec -i` client per connection (FIFO, fresh 128-bit
 * sentinel per query) instead of one engine spawn per query; writes stay one-shot. The "engine" here maps the
 * persistent argv onto real host processes: a frame-protocol emulator (`node -e`) for the server engines, the host
 * `sqlite3` CLI when present, and a client that exits 127 for the SQLite ladder fallback. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable, type DisposableChild } from '../src/server/runtime/disposable-handles.ts'
import { DRIVERS, type ResolvedClient } from '../src/server/runtime/lab/db-engine/driver.ts'
import {
  type DbReadSessionSpawner,
  sqlRunner,
} from '../src/server/runtime/lab/db-plant-read-session.ts'
import { type DbConnection, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-g10-read-session-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/**
 * Speaks the engine frame protocol: a statement ends at a lone `;` line; a sentinel echo line (`\echo S`,
 * `SELECT 'S';`, `.print S`) prints `S`. Statements: `ECHO <text>` prints text, `NOTHING` prints nothing, `HANG`
 * goes silent forever, `FAIL` exits 3 with a stderr diagnostic (psql `ON_ERROR_STOP`).
 */
const EMULATOR = String.raw`
let buf = '', stmt = [], hung = false
process.stdin.on('data', d => {
  buf += d
  let i
  while (!hung && (i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); handle(line) }
})
function handle(line) {
  if (line === ';') { const s = stmt.join('\n'); stmt = []; return run(s) }
  const m = stmt.length === 0 && (/^\\echo (.*)$/.exec(line) || /^SELECT '(.*)';$/.exec(line) || /^\.print (.*)$/.exec(line))
  if (m) return void process.stdout.write(m[1] + '\n')
  stmt.push(line)
}
function run(s) {
  if (s === 'HANG') hung = true
  else if (s === 'FAIL') { process.stderr.write('ERROR:  relation "t_missing" does not exist\n'); process.exit(3) }
  else if (s.startsWith('ECHO ')) process.stdout.write(s.slice(5) + '\n')
}
`

interface Engine {
  readonly executor: DbPlantExecutor
  readonly lifetime: AbortController
  readonly spawned: DisposableChild[]
  readonly oneShot: string[][]
}

/** An executor whose persistent spawns run `client(argv)` on the host and whose one-shot `run` is recorded. */
function engine(
  client: (argv: readonly string[]) => { cmd: string; args: string[] },
  oneShot: (argv: readonly string[]) => Promise<string> = async () => 'written\n',
): Engine {
  const lifetime = new AbortController()
  const spawned: DisposableChild[] = []
  const calls: string[][] = []
  const readSession: DbReadSessionSpawner = {
    lifetimeSignal: lifetime.signal,
    spawn(host: TeardownHost, argv: readonly string[]) {
      assertSandboxRuleArgv(argv, 'lab')
      const { cmd, args } = client(argv)
      const dc = spawnDisposable(host, cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] })
      spawned.push(dc)
      return dc
    },
  }
  after(() => lifetime.abort(new Error('test over')))
  return {
    executor: {
      run: argv => {
        calls.push([...argv])
        return oneShot(argv)
      },
      listSqliteFiles: noSqliteSearch,
      readSession,
    },
    lifetime,
    spawned,
    oneShot: calls,
  }
}

const emulator = () => ({ cmd: process.execPath, args: ['-e', EMULATOR] })
const closed = (dc: DisposableChild): Promise<void> =>
  dc.child.exitCode !== null || dc.child.signalCode !== null
    ? Promise.resolve()
    : new Promise(resolve => dc.child.once('close', () => resolve()))

const pg: DbConnection = {
  engine: 'postgres',
  container: 'app-a-db',
  user: 'app',
  database: 'app_a',
  auth: { kind: 'password_env', password: 'pw' },
}
const live = (): AbortSignal => new AbortController().signal

describe('G10 persistent read session', () => {
  it('reuses one child for sequential + concurrent reads; writes stay one-shot', async () => {
    const e = engine(emulator)
    const run = sqlRunner(pg, e.executor)
    for (let i = 0; i < 15; i += 1)
      assert.equal(await run(`ECHO row-${i}`, 'read', live()), `row-${i}\n`)
    const many = await Promise.all(
      Array.from({ length: 10 }, (_, i) => run(`ECHO c${i}|{"a":\n1}`, 'read', live())),
    )
    assert.deepEqual(
      many,
      Array.from({ length: 10 }, (_, i) => `c${i}|{"a":\n1}\n`),
    )
    assert.equal(await run('NOTHING', 'read', live()), '')
    // A cell holding a forged static marker is plain data: only the per-query random sentinel ends a query.
    assert.equal(
      await run('ECHO __KOVO_DB_READ_END_deadbeef__', 'read', live()),
      '__KOVO_DB_READ_END_deadbeef__\n',
    )
    assert.equal(await run('INSERT INTO t VALUES (1)', 'write', live()), 'written\n')
    assert.equal(e.spawned.length, 1)
    assert.equal(e.oneShot.length, 1)
    assert.ok(e.oneShot[0]!.includes('--command=INSERT INTO t VALUES (1)'))
    assert.ok(!e.oneShot[0]!.includes('-i'))
  })

  it('admits engine-native interactive argv and frames a fresh sentinel per query', () => {
    const conns: Exclude<DbConnection, { engine: 'sqlite' }>[] = [
      pg,
      { ...pg, auth: { kind: 'container_local' } },
      {
        engine: 'mysql',
        container: 'app-b-db',
        user: 'u',
        database: 'd',
        auth: { kind: 'password_env', password: 'p' },
      },
      {
        engine: 'mariadb',
        container: 'app-b-db',
        user: 'u',
        database: 'd',
        auth: { kind: 'container_local' },
      },
    ]
    const argvOf = (conn: DbConnection, client: ResolvedClient): string[] =>
      DRIVERS[conn.engine].wire.argv(conn, client, { kind: 'session' })
    const servers = conns.map(conn =>
      argvOf(
        conn,
        conn.engine === 'postgres' ? { kind: 'psql' } : { kind: 'mysql_family', bin: conn.engine },
      ),
    )
    const file = { engine: 'sqlite', container: 'app-c', file: '/data/app.db' } as const
    const sqlite = (
      [{ kind: 'sqlite3_cli' }, { kind: 'python3_stdlib' }, { kind: 'node_sqlite' }] as const
    ).map(client => argvOf(file, client))
    for (const argv of [...servers, ...sqlite]) {
      assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'exec')
      assert.deepEqual(argv.slice(0, 2), ['exec', '-i'])
    }
    assert.ok(sqlite[0]!.includes('-readonly'))
    const helper = argvOf(file, { kind: 'helper_container', user: '1000:1000' })
    assert.equal(assertSandboxRuleArgv(helper, 'lab'), 'run')
    assert.deepEqual(helper.slice(0, 3), ['run', '-i', '--rm'])
    assert.ok(servers[0]!.includes('PGPASSWORD=pw'))
    assert.ok(servers[2]!.includes('MYSQL_PWD=p'))
  })

  it('queued abort keeps the session; in-flight abort and SQL errors kill and respawn', async () => {
    const e = engine(emulator)
    const run = sqlRunner(pg, e.executor)
    const hang = new AbortController()
    const queued = new AbortController()
    const inflight = run('HANG', 'read', hang.signal)
    const dropped = run('ECHO never', 'read', queued.signal)
    const after1 = run('ECHO after', 'read', live())
    queued.abort(new Error('queued abort'))
    await assert.rejects(dropped, /queued abort/)
    assert.equal(e.spawned.length, 1)
    hang.abort(new Error('in-flight abort'))
    await assert.rejects(inflight, /in-flight abort/)
    await closed(e.spawned[0]!)
    assert.equal(await after1, 'after\n')
    assert.equal(e.spawned.length, 2)
    await assert.rejects(run('FAIL', 'read', live()), /exited \(3\).*t_missing/)
    assert.equal(await run('ECHO fresh', 'read', live()), 'fresh\n')
    assert.equal(e.spawned.length, 3)
  })

  it('lifetime abort kills the idle child at once and refuses new sessions', async () => {
    const e = engine(emulator)
    const run = sqlRunner(pg, e.executor)
    assert.equal(await run('ECHO up', 'read', live()), 'up\n')
    e.lifetime.abort(new Error('run closed'))
    await closed(e.spawned[0]!)
    assert.equal(e.spawned[0]!.child.signalCode, 'SIGKILL')
    await assert.rejects(run('ECHO late', 'read', live()), /run closed/)
    await assert.rejects(sqlRunner(pg, e.executor)('ECHO late', 'read', live()), /run closed/)
    assert.equal(e.spawned.length, 1)
  })

  it('a missing persistent sqlite3 falls through to the client ladder', async () => {
    const file = join(dir, 'ladder.db')
    new DatabaseSync(file).exec("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('via-node')")
    const e = engine(
      argv => ({
        cmd: process.execPath,
        args: argv.includes('node')
          ? argv.slice(argv.indexOf('node') + 1)
          : ['-e', 'process.stderr.write("exec: sqlite3: not found\\n"); process.exit(127)'],
      }),
      async argv => {
        assertSandboxRuleArgv(argv, 'lab')
        const at = argv.indexOf('node')
        if (argv[0] !== 'exec' || at < 0)
          throw new Error(`Docker command failed: ${argv[at < 0 ? 2 : at]} absent (127)`)
        const res = spawnSync(process.execPath, argv.slice(at + 1), {
          encoding: 'utf8',
          env: {
            ...Object.fromEntries(
              argv
                .slice(0, at)
                .filter((_, i) => argv[i - 1] === '--env')
                .map(kv => [kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1)]),
            ),
            PATH: process.env.PATH ?? '',
          },
        })
        if (res.status !== 0) throw new Error(`Docker command failed: ${res.stderr}`)
        return res.stdout
      },
    )
    const run = sqlRunner({ engine: 'sqlite', container: 'app-c', file }, e.executor)
    assert.equal(await run('SELECT v FROM t', 'read', live()), 'via-node\n')
    assert.equal(e.spawned.length, 2, 'the absent CLI, then one node session')
    assert.ok(!e.oneShot.some(argv => argv.includes('SELECT v FROM t')), 'the ladder only probes')
  })

  const hasSqlite3 = spawnSync('sqlite3', ['-version']).status === 0
  it(
    'drives the real sqlite3 CLI over one read-only session',
    { skip: !hasSqlite3 && 'no host sqlite3' },
    async () => {
      const file = join(dir, 'real.db')
      const db = new DatabaseSync(file)
      db.exec('CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)')
      db.prepare('INSERT INTO t (v) VALUES (?), (?)').run(
        '{"k":\n"multi"}',
        '__KOVO_DB_READ_END_0000__',
      )
      db.close()
      const e = engine(argv => ({ cmd: 'sqlite3', args: argv.slice(argv.indexOf('sqlite3') + 1) }))
      const run = sqlRunner({ engine: 'sqlite', container: 'app-c', file }, e.executor)
      const outs = await Promise.all(
        Array.from({ length: 12 }, () => run('SELECT id, v FROM t ORDER BY id;', 'read', live())),
      )
      for (const out of outs) assert.equal(out, '1|{"k":\n"multi"}\n2|__KOVO_DB_READ_END_0000__\n')
      assert.equal(await run('SELECT v FROM t WHERE id = 99', 'read', live()), '')
      // `-readonly`: a write smuggled through a read is refused, and the session respawns for the next read.
      await assert.rejects(run('DELETE FROM t', 'read', live()), /readonly|read-only/)
      assert.equal(await run('SELECT count(*) FROM t', 'read', live()), '2\n')
      assert.equal(e.spawned.length, 2)
      // The refused read probes the ladder once (`sqlite3 -version`, present), so the error is re-thrown verbatim.
      assert.deepEqual(e.oneShot, [['exec', 'app-c', 'sqlite3', '-version']])
    },
  )
})
