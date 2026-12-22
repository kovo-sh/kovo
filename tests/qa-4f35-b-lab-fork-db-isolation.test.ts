/**
 * QA-4F35-B: fail-closed lab fork DB isolation (hermetic, < 1s, no Docker).
 *
 * libpq connects to the database named like the user whenever no non-empty `PGDATABASE` is set, so a `PGUSER` /
 * `POSTGRES_USER` equal to a discovered DB's name reaches that DB with no database component anywhere. The env is never
 * read to redirect a Postgres fork any more: every discovered Postgres DB is forked as one tuple, the env rides
 * verbatim, and each live server's per-fork wire proxy resolves the effective database exactly as the server does
 * (`database`, else `user`) and rewrites it to its fork, so the user-named default lands on the fork too.
 * - Several discovered DBs (any servers): all are selected; each server gets its own `{ liveDb -> forkDb }` map.
 * - A SQLite DB among several stays ambiguous (a code-configured file is reachable without any env value).
 * - A database name or fork name shared within one server cannot be routed: the rewrite refuses.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { pgStartupStep } from '../src/server/runtime/lab/lab-fork-pg-wire-proxy.ts'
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

/** Selection, then the env rewrite over synthetic forks (`live_i -> kovo_fork_i` on the live server). */
function forkOutcome(
  conns: readonly DbConnection[],
  env: Record<string, string>,
  extraEnv: Record<string, string>,
) {
  const selected = selectForkDbConnections(conns)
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

/** A v3 `StartupMessage` with `params` in order. */
function startupPacket(params: Readonly<Record<string, string>>): Buffer {
  const nul = Buffer.alloc(1)
  const body = Buffer.concat([
    ...Object.entries(params).flatMap(([k, v]) => [Buffer.from(k), nul, Buffer.from(v), nul]),
    nul,
  ])
  const head = Buffer.alloc(8)
  head.writeUInt32BE(body.length + 8, 0)
  head.writeUInt32BE(196608, 4)
  return Buffer.concat([head, body])
}

test('a second DB reached through the libpq user-named default is forked and routed on its own server', () => {
  for (const slot of ['PGUSER', 'POSTGRES_USER']) {
    for (const [env, extraEnv] of [
      [{ ...URL_ENV, [slot]: 'shared' }, {}],
      [URL_ENV, { [slot]: 'shared' }],
    ] as const) {
      const out = forkOutcome([LIVE, CANONICAL], { ...env }, { ...extraEnv })
      assert.equal(out.kind, 'pg_wire_proxy', `${slot}: ${JSON.stringify(out)}`)
      if (out.kind !== 'pg_wire_proxy') continue
      assert.deepEqual(out.env, env, 'env rides verbatim')
      assert.deepEqual(out.extraEnv, extraEnv)
      assert.deepEqual(
        out.servers.map(s => [s.live.container, Object.fromEntries(s.dbMap)]),
        [
          [LIVE.container, { appdb: 'kovo_fork_0' }],
          [CANONICAL.container, { shared: 'kovo_fork_1' }],
        ],
      )
      // The libpq default (no `database` parameter, `user=shared`) reaches the canonical server's fork.
      const [, canonical] = out.servers
      const step = pgStartupStep(
        startupPacket({ user: 'shared' }),
        Object.fromEntries(canonical!.dbMap),
        [],
      )
      assert.equal(step.kind, 'forward')
      if (step.kind === 'forward') assert.equal(step.forkDatabase, 'kovo_fork_1')
    }
  }
})

test('every discovered Postgres DB is selected, whatever the env names; a lone DB is itself', () => {
  assert.deepEqual(selectForkDbConnections([CANONICAL, LIVE]), {
    kind: 'selected',
    live: [CANONICAL, LIVE],
  })
  assert.deepEqual(selectForkDbConnections([LIVE]), { kind: 'selected', live: [LIVE] })
  assert.deepEqual(selectForkDbConnections([]), { kind: 'unavailable', reason: 'no_lab_db' })
  const sqlite: DbConnection = { engine: 'sqlite', container: 'a'.repeat(64), file: '/data/app.db' }
  assert.deepEqual(selectForkDbConnections([LIVE, sqlite]), {
    kind: 'unavailable',
    reason: 'db_connections_ambiguous',
  })
  assert.deepEqual(selectForkDbConnections([LIVE, { ...LIVE }]), {
    kind: 'unavailable',
    reason: 'db_connections_ambiguous',
  })
})

test('the live DB reached only through the user-named default is routed by the proxy, env verbatim', () => {
  const shared: DbConnection = { ...LIVE, user: 'app', database: 'app' }
  for (const [env, extraEnv] of [
    [{ DATABASE_URL: 'postgres://app:pw@db/app', PGUSER: 'app' }, {}],
    [{ DATABASE_URL: 'postgres://app:pw@db/app' }, { POSTGRES_USER: 'app' }],
    [{ PGDATABASE: '', PGUSER: 'app', POSTGRES_DB: 'app' }, {}],
  ] as const) {
    const out = rewriteForkDbEnv({
      env: { ...env },
      extraEnv: { ...extraEnv },
      pairs: [{ live: shared, fork: { ...shared, database: 'kovo_fork_00112233aabbccdd' } }],
      primaryData: { kind: 'none' },
      primaryContainer: PRIMARY,
    })
    assert.equal(out.kind, 'pg_wire_proxy', JSON.stringify(env))
    if (out.kind !== 'pg_wire_proxy') continue
    assert.deepEqual(out.env, env)
    const dbMap = Object.fromEntries(out.servers[0].dbMap)
    const step = pgStartupStep(startupPacket({ user: 'app' }), dbMap, [])
    assert.equal(step.kind, 'forward')
    if (step.kind === 'forward') assert.equal(step.forkDatabase, 'kovo_fork_00112233aabbccdd')
  }
})

test('pairs the proxy cannot route fail closed: fork off its server, shared or live-named fork names', () => {
  const rewrite = (
    pairs: readonly [
      { live: DbConnection; fork: DbConnection },
      ...{ live: DbConnection; fork: DbConnection }[],
    ],
  ) =>
    rewriteForkDbEnv({
      env: URL_ENV,
      extraEnv: {},
      pairs,
      primaryData: { kind: 'none' },
      primaryContainer: PRIMARY,
    })
  const other: DbConnection = { ...LIVE, database: 'other' }
  // A fork database on another server than its live one: the proxy dials the live server only.
  assert.deepEqual(
    rewrite([{ live: LIVE, fork: { ...CANONICAL, database: 'kovo_fork_0' } }]),
    REFUSED,
  )
  // Two live DBs of one server sharing a fork name, or a fork named like a live DB of its server.
  assert.deepEqual(
    rewrite([
      { live: LIVE, fork: { ...LIVE, database: 'kovo_fork_0' } },
      { live: other, fork: { ...other, database: 'kovo_fork_0' } },
    ]),
    REFUSED,
  )
  assert.deepEqual(
    rewrite([
      { live: LIVE, fork: { ...LIVE, database: 'other' } },
      { live: other, fork: { ...other, database: 'kovo_fork_1' } },
    ]),
    REFUSED,
  )
  // The same names on two different servers route independently.
  const twin = rewrite([
    { live: LIVE, fork: { ...LIVE, database: 'kovo_fork_0' } },
    { live: { ...CANONICAL, database: 'appdb' }, fork: { ...CANONICAL, database: 'kovo_fork_0' } },
  ])
  assert.equal(twin.kind, 'pg_wire_proxy')
})
