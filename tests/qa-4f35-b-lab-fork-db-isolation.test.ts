/**
 * QA-4F35-B: fail-closed lab fork DB isolation (hermetic, < 1s, no Docker).
 *
 * libpq connects to the database named like the user whenever no non-empty `PGDATABASE` is set (`POSTGRES_DB` is a
 * server-image init var no client reads; an empty `PGDATABASE` is unset to libpq), so a `PGUSER` / `POSTGRES_USER` equal to a discovered DB's name reaches that DB with no database component anywhere.
 * - Several discovered DBs: every reached DB is selected and redirected; one reached only that way cannot be
 *   redirected, so the multi-DB rewrite refuses (no fork that could still write to the other, canonical DB).
 * - The live DB itself reached that way cannot be redirected (the user is a credential): the rewrite refuses.
 * - A strictly unreferenced secondary DB, or a database slot overriding the default, still forks cleanly.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import {
  rewriteForkDbEnv,
  selectForkDbConnections,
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
const REFUSED = { kind: 'refused', reason: 'db_env_unrewritable' } as const
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) }

/** Selection, then the multi-DB env rewrite over synthetic forks: every reached DB is redirected or the fork refuses. */
function forkOutcome(
  conns: readonly DbConnection[],
  env: Record<string, string>,
  extraEnv: Record<string, string>,
) {
  const selected = selectForkDbConnections(conns, env, extraEnv)
  if (selected.kind === 'unavailable') return selected
  const forkOf = (live: DbConnection, at: number): DbConnection =>
    live.engine === 'sqlite' ? live : { ...live, database: `kovo_fork_${at}` }
  const [head, ...rest] = selected.live
  return rewriteForkDbEnv({
    env,
    extraEnv,
    pairs: [
      { live: head, fork: forkOf(head, 0) },
      ...rest.map((live, at) => ({ live, fork: forkOf(live, at + 1) })),
    ],
    primaryData: { kind: 'none' },
    primaryContainer: PRIMARY,
  })
}

test('a second discovered DB reached through the libpq user-named default fails closed', () => {
  for (const slot of ['PGUSER', 'POSTGRES_USER']) {
    assert.deepEqual(
      forkOutcome([LIVE, CANONICAL], { ...URL_ENV, [slot]: 'shared' }, {}),
      REFUSED,
      slot,
    )
    // The default slot may arrive through the launch's extra env just the same.
    assert.deepEqual(
      forkOutcome([CANONICAL, LIVE], URL_ENV, { [slot]: 'shared' }),
      REFUSED,
      `${slot} (extraEnv)`,
    )
  }
  // A URL naming the canonical DB beside the live one selects both: each is redirected to its own fork.
  const both = forkOutcome(
    [LIVE, CANONICAL],
    { ...URL_ENV, REPORTS_URL: 'postgresql://ro@db2/shared' },
    {},
  )
  assert.equal(both.kind, 'rewritten', JSON.stringify(both))
  if (both.kind === 'rewritten')
    assert.deepEqual(both.env, {
      DATABASE_URL: 'postgres://app:pw@db:5432/kovo_fork_0',
      REPORTS_URL: 'postgresql://ro@db2/kovo_fork_1',
    })
})

test('a strictly unreferenced secondary DB, or a database slot overriding the default, still selects the live DB', () => {
  assert.deepEqual(selectForkDbConnections([CANONICAL, LIVE], URL_ENV, {}), {
    kind: 'selected',
    live: [LIVE],
  })
  // `PGDATABASE` set: libpq never falls back to the user name, so `PGUSER=shared` reaches no `shared` DB.
  assert.deepEqual(
    selectForkDbConnections(
      [LIVE, CANONICAL],
      { ...URL_ENV, PGDATABASE: 'appdb', PGUSER: 'shared' },
      {},
    ),
    { kind: 'selected', live: [LIVE] },
  )
  // A password equal to the canonical DB name selects nothing.
  assert.deepEqual(
    selectForkDbConnections([LIVE, CANONICAL], { ...URL_ENV, PGPASSWORD: 'shared' }, {}),
    { kind: 'selected', live: [LIVE] },
  )
  assert.deepEqual(selectForkDbConnections([LIVE], URL_ENV, {}), { kind: 'selected', live: [LIVE] })
})

test('the live DB reached only through the user-named default cannot be redirected: the rewrite refuses', () => {
  const shared: DbConnection = { ...LIVE, user: 'app', database: 'app' }
  const rewrite = (env: Record<string, string>, extraEnv: Record<string, string> = {}) =>
    rewriteForkDbEnv({
      env,
      extraEnv,
      pairs: [{ live: shared, fork: { ...shared, database: 'kovo_fork_00112233aabbccdd' } }],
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

test('POSTGRES_DB or a blank PGDATABASE never names the client DB: the user-named default still fails closed', () => {
  const overrides: Record<string, string>[] = [
    { POSTGRES_DB: 'appdb' },
    { PGDATABASE: '' },
    { PGDATABASE: '  ' },
    { POSTGRES_DB: 'appdb', PGDATABASE: '' },
  ]
  for (const slots of overrides) {
    const label = JSON.stringify(slots)
    // Several discovered DBs: `PGUSER=shared` still reaches the canonical `shared` DB.
    assert.deepEqual(
      forkOutcome([LIVE, CANONICAL], { ...URL_ENV, ...slots, PGUSER: 'shared' }, {}),
      REFUSED,
      label,
    )
    assert.deepEqual(
      forkOutcome([LIVE, CANONICAL], { ...URL_ENV, PGUSER: 'shared' }, slots),
      REFUSED,
      `${label} (extraEnv)`,
    )
  }
  // A blank `PGDATABASE` in either map may win at launch: a non-empty one in the other map does not pin the DB.
  assert.deepEqual(
    forkOutcome(
      [LIVE, CANONICAL],
      { ...URL_ENV, PGDATABASE: 'appdb', PGUSER: 'shared' },
      { PGDATABASE: '' },
    ),
    REFUSED,
  )
  // The live DB reached through the default: `POSTGRES_DB` / blank `PGDATABASE` cannot pin it, so the rewrite refuses.
  const shared: DbConnection = { ...LIVE, user: 'app', database: 'app' }
  const refused = { kind: 'refused', reason: 'db_env_unrewritable' } as const
  for (const slots of [{ POSTGRES_DB: 'app' }, { PGDATABASE: '' }] as Record<string, string>[]) {
    const out = rewriteForkDbEnv({
      env: { DATABASE_URL: 'postgres://app:pw@db/app', ...slots, PGUSER: 'app' },
      extraEnv: {},
      pairs: [{ live: shared, fork: { ...shared, database: 'kovo_fork_00112233aabbccdd' } }],
      primaryData: { kind: 'none' },
      primaryContainer: { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) },
    })
    assert.deepEqual(out, refused, JSON.stringify(slots))
  }
})
