/**
 * Proof (P1 candidate): fork discovery expands each Postgres server to its sibling databases, which always include
 * the image's `postgres` maintenance DB. An ordinary env value that merely equals `postgres` (an ORM dialect, a
 * client name, a compose service host) must not make that maintenance DB a fork member: the env never connects to
 * it, so the fork must select only the app DB and keep those values verbatim. Clean twin: an env that names the
 * maintenance DB through a real postgres URL still selects it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { expandPostgresSiblingDatabases } from '../src/server/runtime/lab/lab-db-postgres-siblings.ts'
import {
  rewriteForkDbEnv,
  selectForkDbConnections,
} from '../src/server/runtime/lab/lab-fork-router.ts'

const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) }
const appConn = (user: string): Extract<DbConnection, { readonly user: string }> => ({
  engine: 'postgres',
  container: 'kovo-lab-db-0011aabbcc',
  user,
  database: 'app',
  auth: { kind: 'container_local' },
})

/** A stub psql: the server holds `app` (POSTGRES_DB) and the always-present `postgres` maintenance DB. */
const pgServer: DbPlantExecutor = {
  async run(argv) {
    const database = argv.find(a => a.startsWith('--dbname='))?.slice('--dbname='.length)
    const sql = argv.at(-1) ?? ''
    assert.ok(sql.includes('pg_catalog.pg_database'), sql)
    return JSON.stringify(['app', 'postgres'].filter(n => n !== database).map(n => ({ n })))
  },
}

const ENV_BASE = { DATABASE_URL: 'postgres://app:pw@db:5432/app' }
const BARE_POSTGRES_VALUES = [
  { DB_DIALECT: 'postgres' },
  { DB_CLIENT: 'postgres' },
  { DB_HOST: 'postgres' },
] as const

for (const user of ['postgres', 'app']) {
  for (const extra of BARE_POSTGRES_VALUES) {
    const [[key, value]] = Object.entries(extra) as [[string, string]]
    test(`fork of app DB (user=${user}) ignores the maintenance DB when ${key}=${value}`, async () => {
      const live = appConn(user)
      const expanded = await expandPostgresSiblingDatabases(
        [live],
        pgServer,
        AbortSignal.timeout(5_000),
      )
      assert.deepEqual(expanded.gaps, [])
      assert.deepEqual(
        expanded.conns.map(c => (c.engine === 'sqlite' ? c.file : c.database)),
        ['app', 'postgres'],
        'sibling discovery includes the maintenance DB (scenario precondition)',
      )
      const env = { ...ENV_BASE, ...extra }
      const selected = selectForkDbConnections(expanded.conns, env, {})
      assert.deepEqual(selected, { kind: 'selected', live: [live] })
      const fork: DbConnection = { ...live, database: 'app_kovo_fork_0011' }
      const rewrite = rewriteForkDbEnv({
        env,
        extraEnv: {},
        pairs: [{ live, fork }],
        primaryData: { kind: 'none' },
        primaryContainer: PRIMARY,
      })
      assert.equal(rewrite.kind, 'rewritten', JSON.stringify(rewrite))
      assert.equal((rewrite as { env: Record<string, string> }).env[key], value)
    })
  }
}

test('clean twin: an env URL that really names the maintenance DB still selects it', async () => {
  const live = appConn('app')
  const expanded = await expandPostgresSiblingDatabases(
    [live],
    pgServer,
    AbortSignal.timeout(5_000),
  )
  const env = { ...ENV_BASE, ADMIN_URL: 'postgres://app:pw@db:5432/postgres' }
  const selected = selectForkDbConnections(expanded.conns, env, {})
  assert.equal(selected.kind, 'selected')
  assert.deepEqual(
    selected.kind === 'selected'
      ? selected.live.map(c => (c.engine === 'sqlite' ? c.file : c.database))
      : [],
    ['app', 'postgres'],
  )
})
