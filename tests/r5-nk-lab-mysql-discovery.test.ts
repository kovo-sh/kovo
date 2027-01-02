/**
 * A MySQL / MariaDB lab server whose env names no `*_DATABASE` (its databases come from init scripts or migrations) is
 * discovered through its own `information_schema.SCHEMATA`: one connection per user database, never a system schema,
 * and a `db_unreachable` gap when the catalog lists none or cannot be read. Hermetic: a scripted container engine
 * behind the `DbPlantExecutor` boundary, every argv admitted by the lab SANDBOX-RULE. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { runLabDbPlantStartup } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { resolveLiveLabLogContext } from '../src/server/runtime/lab/target-log-discovery.ts'
import { catalogAnswer, rowLines } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = AbortSignal.timeout(10_000)
const CTR = 'kovo-lab-db-0011aabbcc'
const ROOT_PW = 'lab-root-pw'
const APP_PW = 'lab-app-pw'
const SCOPE = { kind: 'kovo_lab', labRunId: labRunIds.of('run-a') } as const
const SYSTEM = ['information_schema', 'mysql', 'performance_schema', 'sys']

type Sql = (sql: string, database: string) => string

/** One DB container holding `schemas` beside the engine's own; `answer` serves every statement but the listing. */
function server(
  env: readonly string[],
  schemas: readonly string[],
  answer: Sql = () => '',
): { readonly exec: DbPlantExecutor; readonly sqlArgvs: string[][] } {
  const sqlArgvs: string[][] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return argv.includes('-q') ? `${CTR}\n` : `${CTR} db \n`
      if (argv[0] === 'inspect') {
        const format = argv[argv.indexOf('--format') + 1]!
        return format.startsWith('[') ? JSON.stringify([`/${CTR}`, env, '/', [], {}]) : '[]'
      }
      if (argv.includes('find')) return ''
      if (argv.at(-1) === '--version') return 'client 11.4\n'
      sqlArgvs.push([...argv])
      const sql = argv.at(-1)!
      const database = argv.find(a => a.startsWith('--database='))!.slice('--database='.length)
      if (!sql.includes('FROM information_schema.SCHEMATA')) return answer(sql, database)
      // Serve the catalog as the server does: only what the statement itself excludes is left out.
      const listed = [...SYSTEM, ...schemas, '#mysql50#old-dir'].filter(
        n =>
          !sql.includes(`'${n}'`) && !(n.startsWith('#mysql50#') && sql.includes("'#mysql50#%'")),
      )
      return rowLines(
        listed
          .filter(n => !(sql.includes('SCHEMA_NAME <> DATABASE()') && n === database))
          .map(n => ({ n })),
      )
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  return { exec, sqlArgvs }
}

const named = (conns: readonly DbConnection[]) =>
  conns.map(c => (c.engine === 'sqlite' ? [c.file] : [c.engine, c.database, c.user]))

describe('a MySQL / MariaDB server without *_DATABASE is discovered through its catalog', () => {
  for (const [what, env, engine, user, password] of [
    ['mysql root', [`MYSQL_ROOT_PASSWORD=${ROOT_PW}`], 'mysql', 'root', ROOT_PW],
    ['mariadb root', [`MARIADB_ROOT_PASSWORD=${ROOT_PW}`], 'mariadb', 'root', ROOT_PW],
    ['app login only', ['MYSQL_USER=app', `MYSQL_PASSWORD=${APP_PW}`], 'mysql', 'app', APP_PW],
    [
      // The image grants the app login no database when the env names none.
      'root before the app login',
      ['MYSQL_USER=app', `MYSQL_PASSWORD=${APP_PW}`, `MYSQL_ROOT_PASSWORD=${ROOT_PW}`],
      'mysql',
      'root',
      ROOT_PW,
    ],
  ] as const) {
    it(`${what}: every user database, no system schema, no gap; the fork universe is complete`, async () => {
      const { exec, sqlArgvs } = server(env, ['jobs_db', 'app_db'])
      const found = await discoverKovoLabDbConnections(exec, SCOPE, signal, new Set())
      assert.deepEqual(found.gaps, [])
      assert.deepEqual(named(found.conns), [
        [engine, 'app_db', user],
        [engine, 'jobs_db', user],
      ])
      assert.equal(sqlArgvs.length, 1)
      assert.ok(sqlArgvs[0]!.includes('--database=information_schema'))
      assert.ok(sqlArgvs[0]!.includes(`MYSQL_PWD=${password}`))

      const fork = await discoverLabForkLiveDbs(exec, SCOPE, signal)
      assert.equal(fork.kind, 'discovered', JSON.stringify(fork))
      assert.deepEqual(fork.kind === 'discovered' && fork.conns, found.conns)
    })
  }

  it('a server holding only system schemas is a db_unreachable gap', async () => {
    const { exec } = server([`MYSQL_ROOT_PASSWORD=${ROOT_PW}`], [])
    const found = await discoverKovoLabDbConnections(exec, SCOPE, signal, new Set())
    assert.deepEqual(found.conns, [])
    assert.deepEqual(
      found.gaps.map(g => g.reason),
      ['db_unreachable'],
    )
    assert.match(found.gaps[0]!.detail, /lists no user database/)
  })

  it('an env-named database keeps the app login and lists nothing at discovery', async () => {
    const env = ['MYSQL_DATABASE=app_db', 'MYSQL_USER=app', `MYSQL_PASSWORD=${APP_PW}`]
    const { exec, sqlArgvs } = server([...env, `MYSQL_ROOT_PASSWORD=${ROOT_PW}`], ['app_db'])
    const found = await discoverKovoLabDbConnections(exec, SCOPE, signal, new Set())
    assert.deepEqual(named(found.conns), [['mysql', 'app_db', 'app']])
    assert.deepEqual(sqlArgvs, [])
  })
})

describe('the consumers of a catalog-discovered server', () => {
  it('the startup plant visits each database exactly once', async () => {
    const oneTable: Sql = sql =>
      catalogAnswer('mysql', sql.replace(/^--execute=/, ''), {
        columns: [{ t: 'accounts', c: 'id', ty: 'int', cls: 'other', fill: 'engine_filled' }],
        primaryKeys: [{ t: 'accounts', c: 'id', seq: 1 }],
      }) ?? ''
    const { exec } = server([`MYSQL_ROOT_PASSWORD=${ROOT_PW}`], ['jobs_db', 'app_db'], oneTable)
    const outcome = await runLabDbPlantStartup({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [{ handle: 'alice', tenant: 'tenant-a', identities: ['alice@lab.test'] }],
      signal,
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    assert.deepEqual(outcome.kind === 'planted' && outcome.databases.map(d => d.database), [
      'app_db',
      'jobs_db',
    ])
  })

  it('the target log reader holds the login (its password is a redaction needle)', async () => {
    const { exec } = server([`MYSQL_ROOT_PASSWORD=${ROOT_PW}`], ['app_db'])
    const target = { kind: 'lab', serverContainer: CTR, containers: [CTR] } as const
    const facts = await resolveLiveLabLogContext(exec, target, signal)
    assert.deepEqual(
      facts.dbConnections.map(c => c.engine !== 'sqlite' && [c.container, c.user, c.auth]),
      [[CTR, 'root', { kind: 'password_env', password: ROOT_PW }]],
    )
  })
})
