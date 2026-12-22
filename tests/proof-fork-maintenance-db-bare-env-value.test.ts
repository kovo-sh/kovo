/**
 * Fork discovery expands each Postgres server to its sibling databases, which always include the image's `postgres`
 * maintenance DB. An env value that merely equals `postgres` outside spec syntax (an ORM dialect, a client name, a
 * compose service host, or a database name under a non-slot key: indistinguishable without key-name guessing) can
 * neither be attested to name the maintenance DB nor to not name it, so the selection fails closed
 * (`db_connections_ambiguous`, post-merge P0 pmr-94ea79b975f8): it never rewrites the value into a fork name and never
 * drops the maintenance DB. Clean twin: an env that names the maintenance DB through a real postgres URL selects it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { expandPostgresSiblingDatabases } from '../src/server/runtime/lab/lab-db-postgres-siblings.ts'
import { selectForkDbConnections } from '../src/server/runtime/lab/lab-fork-router.ts'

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
    test(`fork of app DB (user=${user}) refuses an ambiguous maintenance-DB value ${key}=${value}`, async () => {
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
      assert.deepEqual(selectForkDbConnections(expanded.conns, env, {}), {
        kind: 'unavailable',
        reason: 'db_connections_ambiguous',
      })
      assert.deepEqual(selectForkDbConnections(expanded.conns, ENV_BASE, extra), {
        kind: 'unavailable',
        reason: 'db_connections_ambiguous',
      })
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
