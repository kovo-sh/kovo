/**
 * MySQL / MariaDB lab servers end to end through the hermetic `DbPlantExecutor` boundary (no Docker, no internal mocks):
 *   - the client binary ladder (`db-engine/mysql-mariadb.ts`): a stock MariaDB 11.x image configured through `MYSQL_*`
 *     ships only `mariadb`, so one-shot SQL (`db-plant.ts`), persistent read sessions (`db-plant-read-session.ts`) and
 *     sibling listing all resolve `mariadb` by ONE cached `--version` probe, and no rung answering throws;
 *   - sibling databases (`lab-db-anchor.ts`): `information_schema.SCHEMATA` listed through the admin login,
 *     system schemas excluded in the catalog query, sorted host-side, each sibling opened by that admin login, and a
 *     failed query or refused admin `_FILE` secret is a gap (never silently fewer candidates);
 *   - startup plant (`lab-db-plant-startup.ts`): a MySQL / MariaDB server whose `*_DATABASE` holds no table is planted
 *     in its sibling database through the same expander (never a `no_tables` skip);
 *   - discovery gaps (`lab-db-anchor.ts` -> `lab-db-scope-kovo.ts` -> fork discovery): a MySQL server declaring a login
 *     but no `MYSQL_DATABASE`, whose catalog cannot be listed, is a typed gap that refuses the fork instead of vanishing
 *     (`r5-nk-lab-mysql-discovery.test.ts` covers the listed one).
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import type { DbReadSessionSpawner } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { sqlRunner } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { type DbConnection, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { resolveMysqlFamilyBin } from '../src/server/runtime/lab/db-engine/mysql-mariadb.ts'
import { runLabDbPlantStartup } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { expandServerSiblingDatabases } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { catalogAnswer, rowLines } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = AbortSignal.timeout(10_000)
const CTR = 'kovo-lab-db-0011aabbcc'
const ROOT_PW = 'lab-root-pw'
const APP: DbConnection = {
  engine: 'mysql',
  container: CTR,
  user: 'app',
  database: 'appdb',
  auth: { kind: 'password_env', password: 'lab-app-pw' },
}

interface Container {
  /** In-container binaries that exist (a missing one fails like the engine's `exec` ENOENT). */
  readonly bins: readonly string[]
  readonly env: readonly string[]
  readonly mounts?: readonly { readonly Destination: string; readonly RW: boolean }[]
  /** Answers one SQL statement (`--execute=`), or throws its error. */
  readonly sql: (sql: string, argv: readonly string[]) => string
}

/** A container engine answering `inspect` / `exec` for one container; every argv passes the lab SANDBOX-RULE. */
function lab(c: Container): { exec: DbPlantExecutor; calls: string[][] } {
  const calls: string[][] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      calls.push([...argv])
      if (argv[0] === 'ps') return argv.includes('-q') ? `${CTR}\n` : `${CTR} db \n`
      if (argv[0] === 'inspect') return JSON.stringify([`/${CTR}`, c.env, '/', c.mounts ?? [], {}])
      let at = 1
      while (argv[at] === '--env') at += 2
      assert.equal(argv[at], CTR)
      const [bin, ...rest] = argv.slice(at + 1)
      if (bin === 'find') return ''
      if (!c.bins.includes(bin!))
        throw new Error(
          `OCI runtime exec failed: exec: "${bin}": executable file not found in $PATH`,
        )
      if (rest.length === 1 && rest[0] === '--version') return `${bin} from 11.4.4-MariaDB\n`
      return c.sql(argv.at(-1)!.replace(/^--execute=/, ''), argv)
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  return { exec, calls }
}

const MARIADB_11 = { bins: ['mariadb', 'mariadb-dump', 'mariadb-admin'] } as const
const versionProbes = (calls: readonly string[][]): string[][] =>
  calls.filter(a => a.at(-1) === '--version')

describe('MySQL-family client ladder (mariadb-only image configured through MYSQL_*)', () => {
  it('one-shot SQL resolves `mariadb` by ONE cached probe; no rung answering throws naming each', async () => {
    const { exec, calls } = lab({ ...MARIADB_11, env: [], sql: () => 'ok\n' })
    const run = sqlRunner(APP, exec)
    assert.equal(await run('SELECT 1', 'write', signal), 'ok\n')
    assert.equal(await run('SELECT 2', 'read', signal), 'ok\n')
    assert.deepEqual(versionProbes(calls), [
      ['exec', CTR, 'mysql', '--version'],
      ['exec', CTR, 'mariadb', '--version'],
    ])
    const sqlExecs = calls.filter(a => a.at(-1)!.startsWith('--execute='))
    assert.equal(sqlExecs.length, 2)
    for (const a of sqlExecs)
      assert.deepEqual(a.slice(0, 4), ['exec', '--env', 'MYSQL_PWD=lab-app-pw', CTR])
    for (const a of sqlExecs) assert.equal(a[4], 'mariadb')

    assert.equal(await resolveMysqlFamilyBin(exec, CTR, 'mariadb', 'dump', signal), 'mariadb-dump')
    const none = lab({ bins: [], env: [], sql: () => '' })
    await assert.rejects(
      resolveMysqlFamilyBin(none.exec, CTR, 'mysql', 'admin', signal),
      /no MySQL-family admin binary .*mysqladmin: .*mariadb-admin: /,
    )
    // A failed resolution is never cached: the next call probes again.
    await assert.rejects(resolveMysqlFamilyBin(none.exec, CTR, 'mysql', 'admin', signal))
    assert.equal(versionProbes(none.calls).length, 4)
  })

  it('a persistent read session spawns the resolved `mariadb` client', async () => {
    const spawnedArgv: string[][] = []
    const lifetime = new AbortController()
    // Answers every framed query with its sentinel only (`SELECT '<sentinel>';` prints the sentinel).
    const echo = String.raw`require('readline').createInterface({ input: process.stdin }).on('line', l => {
      const m = /^SELECT '(.*)';$/.exec(l); if (m) process.stdout.write(m[1] + '\n') })`
    const readSession: DbReadSessionSpawner = {
      lifetimeSignal: lifetime.signal,
      spawn(host: TeardownHost, argv: readonly string[]) {
        assertSandboxRuleArgv(argv, 'lab')
        spawnedArgv.push([...argv])
        return spawnDisposable(host, process.execPath, ['-e', echo], {
          stdio: ['pipe', 'pipe', 'pipe'],
        })
      },
    }
    const { exec, calls } = lab({ ...MARIADB_11, env: [], sql: () => '' })
    try {
      const run = sqlRunner(
        { ...APP, container: CTR },
        { run: exec.run, listSqliteFiles: noSqliteSearch, readSession },
      )
      assert.equal(await run('SELECT 1', 'read', signal), '')
      assert.equal(spawnedArgv.length, 1)
      assert.deepEqual(spawnedArgv[0]!.slice(0, 6), [
        'exec',
        '-i',
        '--env',
        'MYSQL_PWD=lab-app-pw',
        CTR,
        'mariadb',
      ])
      assert.equal(versionProbes(calls).length, 2)
    } finally {
      lifetime.abort(new Error('test over'))
    }
  })
})

describe('expandServerSiblingDatabases (MySQL / MariaDB)', () => {
  const schemata = (names: readonly string[]) => (sql: string, argv: readonly string[]) => {
    assert.match(sql, /FROM information_schema\.SCHEMATA/)
    assert.match(sql, /NOT IN \('information_schema', 'performance_schema', 'mysql', 'sys'\)/)
    assert.match(sql, /NOT LIKE '#mysql50#%'/)
    assert.match(sql, /SCHEMA_NAME <> DATABASE\(\)/)
    // Listed through the admin login (root sees every schema).
    assert.ok(argv.includes('--user=root') && argv.includes(`MYSQL_PWD=${ROOT_PW}`), argv.join(' '))
    assert.ok(argv.includes('--database=appdb'))
    return rowLines(names.map(n => ({ n })))
  }

  it('lists siblings via root, sorted host-side, each opened by root, deduplicated', async () => {
    const { exec } = lab({
      ...MARIADB_11,
      env: [`MYSQL_ROOT_PASSWORD=${ROOT_PW}`, 'MYSQL_DATABASE=appdb', 'MYSQL_USER=app'],
      sql: schemata(['reports', 'audit', 'Zeta']),
    })
    const out = await expandServerSiblingDatabases([APP, { ...APP }], exec, signal)
    assert.deepEqual(out.gaps, [])
    assert.deepEqual(
      out.conns.map(c => (c.engine === 'sqlite' ? c.file : [c.database, c.user, c.auth])),
      [
        ['appdb', 'app', APP.auth],
        ...['Zeta', 'audit', 'reports'].map(d => [
          d,
          'root',
          { kind: 'password_env', password: ROOT_PW },
        ]),
      ],
    )
  })

  it('a failed catalog query or a refused admin secret file is a gap, never fewer candidates', async () => {
    const failing = lab({
      ...MARIADB_11,
      env: [`MYSQL_ROOT_PASSWORD=${ROOT_PW}`, 'MYSQL_DATABASE=appdb'],
      sql: () => {
        throw new Error('ERROR 1045 (28000): Access denied')
      },
    })
    const failed = await expandServerSiblingDatabases([APP], failing.exec, signal)
    assert.deepEqual(failed.conns, [APP])
    assert.equal(failed.gaps.length, 1)
    assert.match(failed.gaps[0]!.detail, new RegExp(`^mysql@${CTR} databases: .*Access denied`))

    const refused = lab({
      ...MARIADB_11,
      env: ['MYSQL_ROOT_PASSWORD_FILE=/etc/root_pw', 'MYSQL_DATABASE=appdb'],
      sql: () => assert.fail('no catalog read under a refused admin login'),
    })
    const out = await expandServerSiblingDatabases([APP], refused.exec, signal)
    assert.deepEqual(out.conns, [APP])
    assert.match(
      out.gaps[0]!.detail,
      /admin login refused: MYSQL_ROOT_PASSWORD_FILE is not under a \/run\/\* mount/,
    )
    assert.ok(!refused.calls.some(a => a.includes('cat')), 'the refused file is never read')
  })
})

describe('a listing by an app login is never whole', () => {
  const env = ['MYSQL_DATABASE=appdb', 'MYSQL_USER=app', 'MYSQL_PASSWORD=lab-app-pw']
  const asApp = (sql: string, argv: readonly string[]): string => {
    assert.match(sql, /FROM information_schema\.SCHEMATA/)
    assert.ok(argv.includes('--user=app'))
    return rowLines([{ n: 'granted' }])
  }

  it('no root password: the databases it sees stay candidates beside ONE standing gap per server', async () => {
    const { exec } = lab({ ...MARIADB_11, env, sql: asApp })
    const other = { ...APP, database: 'granted' }
    const out = await expandServerSiblingDatabases([APP, other], exec, signal)
    assert.deepEqual(out.conns, [APP, other])
    assert.deepEqual(
      out.gaps.map(g => [g.permanence, g.reason]),
      [['standing', 'app_login_only']],
    )
  })

  it('an undocumented container is a transient gap: its root login is unknown, not absent', async () => {
    const { exec } = lab({ ...MARIADB_11, env, sql: asApp })
    const undocumented: DbPlantExecutor = {
      ...exec,
      run: async (argv, s) => (argv[0] === 'inspect' ? 'null' : exec.run(argv, s)),
    }
    const out = await expandServerSiblingDatabases([APP], undocumented, signal)
    assert.deepEqual(out.conns, [APP])
    assert.deepEqual(
      out.gaps.map(g => [g.permanence, g.reason]),
      [['transient', 'db_unreachable']],
    )
  })
})

describe('a MySQL server without MYSQL_DATABASE whose catalog cannot be listed refuses the fork', () => {
  for (const env of [
    [`MYSQL_ROOT_PASSWORD=${ROOT_PW}`],
    ['MYSQL_USER=app', 'MYSQL_PASSWORD=lab-app-pw'],
  ]) {
    it(`${env.map(e => e.split('=')[0]).join(' + ')}`, async () => {
      const { exec } = lab({
        ...MARIADB_11,
        env,
        sql: (_sql, argv) => {
          throw new Error(
            `Command failed: docker ${argv.join(' ')}\nERROR 1045 (28000): Access denied`,
          )
        },
      })
      const scope = { kind: 'kovo_lab', labRunId: labRunIds.of('run-a') } as const
      const found = await discoverKovoLabDbConnections(exec, scope, signal, new Set())
      assert.deepEqual(found.conns, [])
      assert.equal(found.gaps.length, 1)
      assert.equal(found.gaps[0]!.reason, 'db_unreachable')
      assert.match(found.gaps[0]!.detail, /^mysql@kovo-lab-db-: databases: .*Access denied/s)
      for (const secret of [ROOT_PW, 'lab-app-pw'])
        assert.ok(!found.gaps[0]!.detail.includes(secret), 'value-free detail')
      const fork = await discoverLabForkLiveDbs(exec, scope, signal)
      assert.equal(fork.kind, 'gaps')
      assert.equal(fork.kind === 'gaps' && fork.reason, 'db_discovery_incomplete')
    })
  }

  it('a container declaring no login at all still names no DB', async () => {
    const { exec } = lab({ ...MARIADB_11, env: ['MYSQL_USER=app'], sql: () => '' })
    const found = await discoverKovoLabDbConnections(
      exec,
      { kind: 'kovo_lab', labRunId: labRunIds.of('run-a') },
      signal,
      new Set(),
    )
    assert.deepEqual(found, { conns: [], gaps: [] })
  })
})

describe('startup plant expands a MySQL-family server to its sibling databases', () => {
  /** One-table catalog (no FKs): a reached database yields a report without any planting SQL. */
  const oneTable = (sql: string): string =>
    catalogAnswer('mysql', sql, {
      columns: [{ t: 'accounts', c: 'id', ty: 'int', cls: 'other', fill: 'engine_filled' }],
      primaryKeys: [{ t: 'accounts', c: 'id', seq: 1 }],
    }) ?? ''
  for (const [engine, prefix, bins] of [
    ['mysql', 'MYSQL', ['mysql', 'mysqldump', 'mysqladmin']],
    ['mariadb', 'MARIADB', MARIADB_11.bins],
  ] as const) {
    it(`${engine}: an empty ${prefix}_DATABASE plants the sibling holding the schema`, async () => {
      const { exec, calls } = lab({
        bins,
        env: [`${prefix}_ROOT_PASSWORD=${ROOT_PW}`, `${prefix}_DATABASE=appdb`],
        sql: (sql, argv) => {
          if (sql.includes('information_schema.SCHEMATA')) return rowLines([{ n: 'reports' }])
          return argv.includes('--database=reports') ? oneTable(sql) : ''
        },
      })
      const outcome = await runLabDbPlantStartup({
        exec,
        scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
        personas: [{ handle: 'alice', tenant: 'tenant-a', identities: ['alice@lab.test'] }],
        signal,
      })
      assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
      if (outcome.kind !== 'planted') return
      assert.deepEqual(
        outcome.databases.map(d => [d.engine, d.container, d.database]),
        [[engine, CTR, 'reports']],
      )
      const schemata = calls.filter(a => a.at(-1)!.includes('information_schema.SCHEMATA'))
      assert.equal(schemata.length, 1, 'the default database is expanded exactly once')
    })
  }

  it('a failed sibling listing is a db_unreachable gap in the skip detail, never a silent no_tables', async () => {
    const { exec } = lab({
      ...MARIADB_11,
      env: [`MYSQL_ROOT_PASSWORD=${ROOT_PW}`, 'MYSQL_DATABASE=appdb'],
      sql: sql => {
        if (sql.includes('information_schema.SCHEMATA'))
          throw new Error('ERROR 1045 (28000): Access denied')
        return ''
      },
    })
    const outcome = await runLabDbPlantStartup({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [{ handle: 'alice', tenant: 'tenant-a', identities: ['alice@lab.test'] }],
      signal,
    })
    assert.equal(outcome.kind, 'skipped', JSON.stringify(outcome))
    if (outcome.kind !== 'skipped') return
    assert.match(outcome.detail, new RegExp(`mysql@${CTR} databases: .*Access denied`))
    assert.ok(!outcome.detail.includes(ROOT_PW), 'value-free detail')
  })
})
