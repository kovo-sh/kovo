/**
 * Post-merge P0 pmr-94ea79b975f8: the maintenance `postgres` DB is reached only through spec syntax, but a value
 * touching it outside spec syntax (a bare `postgres` under a non-slot key, a driver-suffixed URL scheme the postgres
 * URL parser rejects) used to report it unreached, so a multi-DB fork dropped it and left it live. Such values are
 * `ambiguous` and the selection fails closed; spec-syntax values still reach it, and unrelated values do not.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { envReachesPostgres } from '../src/server/runtime/lab/lab-fork-pg-env-rewrite.ts'
import { selectForkDbConnections } from '../src/server/runtime/lab/lab-fork-router.ts'

const conn = (database: string): Extract<DbConnection, { readonly user: string }> => ({
  engine: 'postgres',
  container: 'kovo-lab-db-0011aabbcc',
  user: 'app',
  database,
  auth: { kind: 'container_local' },
})
const APP = conn('app')
const MAINT = conn('postgres')
const BASE = { DATABASE_URL: 'postgres://app:pw@db:5432/app' }

for (const [key, value] of [
  ['APP_DB_NAME', 'postgres'],
  ['ADMIN_DSN', 'postgresql+psycopg://app:pw@db:5432/postgres'],
] as const) {
  test(`maintenance DB touched outside spec syntax is ambiguous: ${key}=${value}`, () => {
    assert.equal(envReachesPostgres({ ...BASE, [key]: value }, MAINT), 'ambiguous')
    assert.deepEqual(selectForkDbConnections([APP, MAINT], { ...BASE, [key]: value }, {}), {
      kind: 'unavailable',
      reason: 'db_connections_ambiguous',
    })
  })
}

test('spec-syntax maintenance DB reach is reached; unrelated env is unreached', () => {
  assert.equal(envReachesPostgres(BASE, MAINT), 'unreached')
  assert.equal(envReachesPostgres(BASE, APP), 'reached')
  const env = { ...BASE, PGDATABASE: 'postgres' }
  assert.equal(envReachesPostgres(env, MAINT), 'reached')
  assert.deepEqual(
    selectForkDbConnections(
      [APP, MAINT],
      { ...BASE, ADMIN_URL: 'postgres://app:pw@db/postgres' },
      {},
    ),
    { kind: 'selected', live: [APP, MAINT] },
  )
  assert.deepEqual(selectForkDbConnections([APP, MAINT], BASE, {}), {
    kind: 'selected',
    live: [APP],
  })
})
