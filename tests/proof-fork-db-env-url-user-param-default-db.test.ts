/**
 * Proof: a postgres URL with neither a path nor `?dbname=` selects libpq's default database, the user name, which may
 * arrive as the `?user=` query parameter. The fork never parses such a URL: the env rides verbatim and the fork runs on
 * its own bridge against a whole-server clone of the live server, which holds every live database under its live name
 * (`pgForkConnections`: the same identity and database, on the clone). Whatever database the session defaults to, it
 * is the clone's own copy; the live server is not on the fork's network at all. Clean twin: a Postgres member whose
 * fork is not Postgres cannot be isolated by a server clone, so it is refused. Hermetic, no Docker.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { pgForkConnections } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { rewriteForkDbEnv } from '../src/server/runtime/lab/lab-fork-db-env.ts'

/** The live DB and its owner role share one name (the stock postgres image default). */
const LIVE = {
  engine: 'postgres',
  container: 'kovo-lab-db-0011aabbcc',
  user: 'app',
  database: 'app',
  auth: { kind: 'container_local' },
} as const
const FORK_DB = 'kovo_fork_00112233aabbccdd'
const CLONE = 'kovo-lab-forkpg-0011aabbccdd'
const BASE = {
  primaryData: { kind: 'none' },
  primaryContainer: { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) },
} as const

const rewrite = (env: Record<string, string>) =>
  rewriteForkDbEnv({
    ...BASE,
    pairs: [{ live: LIVE, fork: { ...LIVE, database: FORK_DB } }],
    env,
    extraEnv: {},
  })

test('a postgres URL whose default DB comes from `?user=` rides verbatim; the fork reaches its clone of that DB', () => {
  for (const value of [
    'postgresql://db:5432?user=app',
    'postgres://db?user=app&password=pw',
    'jdbc:postgresql://db:5432?user=app',
    'postgresql://other@db:5432?user=app',
    'postgresql://%E0%A4%A@db:5432?user=app',
  ]) {
    assert.deepEqual(
      rewrite({ READ_URL: value }),
      { kind: 'cloned_server', env: { READ_URL: value }, extraEnv: {} },
      'the URL is never parsed or rewritten',
    )
  }
  // The fork's connection: the live identity and database name, on the clone (never the live container).
  const isolation = {
    network: 'kovo-lab-forknet-0011aabbccdd',
    subnet: '10.220.0.16/28',
    clones: [{ live: LIVE, container: CLONE }],
    siblings: [],
    resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
  } as const
  assert.deepEqual(pgForkConnections([LIVE], isolation), [{ ...LIVE, container: CLONE }])
  assert.throws(
    () => pgForkConnections([{ ...LIVE, container: 'kovo-lab-db2-0011aabbcc' }], isolation),
    /has no clone/,
    'a live server without a clone is never handed out',
  )
})

test('clean twin: a Postgres member whose fork is not Postgres is refused, whatever the URL', () => {
  const out = rewriteForkDbEnv({
    ...BASE,
    pairs: [
      {
        live: LIVE,
        fork: { engine: 'sqlite', container: BASE.primaryContainer.id, file: '/d.db' },
      },
    ],
    env: { READ_URL: 'postgresql://db:5432?user=app' },
    extraEnv: {},
  })
  assert.deepEqual(out, { kind: 'refused', reason: 'db_env_unrewritable' })
})
