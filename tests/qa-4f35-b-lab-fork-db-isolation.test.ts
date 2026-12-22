/**
 * QA-4F35-B: fail-closed lab fork DB isolation (hermetic, < 1s, no Docker).
 *
 * libpq connects to the database named like the user whenever no database slot (`PGDATABASE` / `POSTGRES_DB`) is set,
 * so a `PGUSER` / `POSTGRES_USER` equal to a discovered DB's name reaches that DB with no database component anywhere.
 * - Several discovered DBs: one reached that way beside the env-selected one keeps the stack ambiguous (no fork that
 *   could still write to the other, canonical DB).
 * - The live DB itself reached that way cannot be redirected (the user is a credential): the rewrite refuses.
 * - A strictly unreferenced secondary DB, or a database slot overriding the default, still forks cleanly.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import {
  rewriteForkDbEnv,
  selectPrimaryDbConnection,
} from '../src/server/runtime/lab/lab-fork-router.ts'

const LIVE: DbConnection = {
  engine: 'postgres',
  container: 'b'.repeat(64),
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
}
const CANONICAL: DbConnection = { ...LIVE, container: 'e'.repeat(64), database: 'shared' }
const URL_ENV = { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }
const AMBIGUOUS = { kind: 'unavailable', reason: 'db_connections_ambiguous' } as const

test('a second discovered DB reached through the libpq user-named default fails closed', () => {
  for (const slot of ['PGUSER', 'POSTGRES_USER']) {
    assert.deepEqual(
      selectPrimaryDbConnection([LIVE, CANONICAL], { ...URL_ENV, [slot]: 'shared' }, {}),
      AMBIGUOUS,
      slot,
    )
    // The default slot may arrive through the launch's extra env just the same.
    assert.deepEqual(
      selectPrimaryDbConnection([CANONICAL, LIVE], URL_ENV, { [slot]: 'shared' }),
      AMBIGUOUS,
      `${slot} (extraEnv)`,
    )
  }
  // A URL naming the canonical DB beside the live one stays ambiguous too.
  assert.deepEqual(
    selectPrimaryDbConnection(
      [LIVE, CANONICAL],
      { ...URL_ENV, REPORTS_URL: 'postgresql://ro@db2/shared' },
      {},
    ),
    AMBIGUOUS,
  )
})

test('a strictly unreferenced secondary DB, or a database slot overriding the default, still selects the live DB', () => {
  assert.deepEqual(selectPrimaryDbConnection([CANONICAL, LIVE], URL_ENV, {}), {
    kind: 'selected',
    live: LIVE,
  })
  // `PGDATABASE` set: libpq never falls back to the user name, so `PGUSER=shared` reaches no `shared` DB.
  assert.deepEqual(
    selectPrimaryDbConnection(
      [LIVE, CANONICAL],
      { ...URL_ENV, PGDATABASE: 'appdb', PGUSER: 'shared' },
      {},
    ),
    { kind: 'selected', live: LIVE },
  )
  // A password equal to the canonical DB name selects nothing.
  assert.deepEqual(
    selectPrimaryDbConnection([LIVE, CANONICAL], { ...URL_ENV, PGPASSWORD: 'shared' }, {}),
    { kind: 'selected', live: LIVE },
  )
  assert.deepEqual(selectPrimaryDbConnection([LIVE], URL_ENV, {}), { kind: 'selected', live: LIVE })
})

test('the live DB reached only through the user-named default cannot be redirected: the rewrite refuses', () => {
  const shared: DbConnection = { ...LIVE, user: 'app', database: 'app' }
  const rewrite = (env: Record<string, string>, extraEnv: Record<string, string> = {}) =>
    rewriteForkDbEnv({
      env,
      extraEnv,
      live: shared,
      fork: { ...shared, database: 'kovo_fork_00112233aabbccdd' },
      primaryData: { kind: 'none' },
      primaryContainer: { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) },
    })
  const refused = { kind: 'refused', reason: 'db_env_unrewritable' } as const
  // The URL is redirected, but a libpq client reading `PGUSER` alone would still open the live `app` DB.
  assert.deepEqual(rewrite({ DATABASE_URL: 'postgres://app:pw@db/app', PGUSER: 'app' }), refused)
  assert.deepEqual(
    rewrite({ DATABASE_URL: 'postgres://app:pw@db/app' }, { POSTGRES_USER: 'app' }),
    refused,
  )
  // A database slot pins the database explicitly and is itself redirected: admitted.
  const pinned = rewrite({ PGDATABASE: 'app', PGUSER: 'app' })
  assert.equal(pinned.kind, 'rewritten', JSON.stringify(pinned))
})
