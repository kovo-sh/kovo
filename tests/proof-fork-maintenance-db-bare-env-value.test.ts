/**
 * Fork discovery expands each Postgres server to its sibling databases, which always include the image's `postgres`
 * maintenance DB. An env value that merely equals `postgres` outside spec syntax (an ORM dialect, a client name, a
 * compose service host, a libpq host, a driver-suffixed URL scheme, a database name under a non-slot key) is never
 * read to choose: the fork forks every sibling as ONE tuple, keeps the env verbatim and routes the server's wire through
 * its per-fork proxy, which rewrites whichever database the `StartupMessage` names (formerly `db_connections_ambiguous`,
 * post-merge P0 pmr-94ea79b975f8). Negative: an env value carrying the live server's IPv4 would bypass every
 * `/etc/hosts` pin, so the fork refuses (`db_env_unrewritable`) and drops its DB fork before anything launches.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { expandPostgresSiblingDatabases } from '../src/server/runtime/lab/lab-db-postgres-siblings.ts'
import { planPgForkRoutes } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { pgStartupStep } from '../src/server/runtime/lab/lab-fork-pg-wire-proxy.ts'
import {
  rewriteForkDbEnv,
  selectForkDbConnections,
} from '../src/server/runtime/lab/lab-fork-router.ts'

const SERVER = 'kovo-lab-db-0011aabbcc'
const SERVER_ID = 'c0ffee0123456789'.repeat(4)
const LIVE_IP = '172.18.0.2'

const appConn = (user: string): Extract<DbConnection, { readonly user: string }> => ({
  engine: 'postgres',
  container: SERVER,
  user,
  database: 'app',
  auth: { kind: 'container_local' },
})

/**
 * The engine boundary: a stub psql (the server holds `app` (POSTGRES_DB) and the always-present `postgres`
 * maintenance DB, listening on 5432) and the engine's inspect of the server on the app network.
 */
const engine: DbPlantExecutor = {
  async run(argv) {
    if (argv[0] === 'inspect') {
      const networks = {
        app_default: {
          NetworkID: 'n1',
          IPAddress: LIVE_IP,
          Aliases: ['postgres', 'db'],
          DNSNames: ['app-db-1', 'postgres', 'db', SERVER_ID.slice(0, 12)],
        },
      }
      return JSON.stringify([SERVER_ID, '/app-db-1', networks])
    }
    if (argv.includes('--command=SHOW port')) return '5432\n'
    const database = argv.find(a => a.startsWith('--dbname='))?.slice('--dbname='.length)
    const sql = argv.at(-1) ?? ''
    assert.ok(sql.includes('pg_catalog.pg_database'), sql)
    return JSON.stringify(['app', 'postgres'].filter(n => n !== database).map(n => ({ n })))
  },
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

const ENV_BASE = { DATABASE_URL: 'postgres://app:pw@db:5432/app' }
const BARE_POSTGRES_VALUES: readonly Readonly<Record<string, string>>[] = [
  { DB_DIALECT: 'postgres' },
  { DB_CLIENT: 'postgres' },
  { DB_HOST: 'postgres' },
  { PGHOST: 'postgres' },
  { SQLALCHEMY_URL: 'postgresql+psycopg://u:p@postgres:5432/app' },
  { APP_DB_NAME: 'postgres' },
]

/** Discover, select and pair the server's siblings with synthetic forks (`app -> kovo_fork_0`, ...). */
async function forkTuple(user: string) {
  const expanded = await expandPostgresSiblingDatabases(
    [appConn(user)],
    engine,
    AbortSignal.timeout(5_000),
  )
  assert.deepEqual(expanded.gaps, [])
  const selected = selectForkDbConnections(expanded.conns)
  assert.equal(selected.kind, 'selected')
  if (selected.kind !== 'selected') throw new Error('unreachable')
  const [head, ...rest] = selected.live
  const forkOf = (live: DbConnection, at: number): DbConnection =>
    live.engine === 'sqlite' ? live : { ...live, database: `kovo_fork_${at}` }
  return {
    live: selected.live,
    pairs: [
      { live: head, fork: forkOf(head, 0) },
      ...rest.map((live, at) => ({ live, fork: forkOf(live, at + 1) })),
    ] as const,
  }
}

function wireRewrite(
  pairs: Awaited<ReturnType<typeof forkTuple>>['pairs'],
  env: Record<string, string>,
  extraEnv: Record<string, string>,
) {
  return rewriteForkDbEnv({
    env,
    extraEnv,
    pairs,
    primaryData: { kind: 'none' },
    primaryContainer: { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) },
  })
}

for (const user of ['postgres', 'app']) {
  for (const extra of BARE_POSTGRES_VALUES) {
    const [[key, value]] = Object.entries(extra) as [[string, string]]
    test(`fork of app DB (user=${user}) routes ${key}=${value} through the wire proxy, env verbatim`, async () => {
      const { live, pairs } = await forkTuple(user)
      assert.deepEqual(
        live.map(c => (c.engine === 'sqlite' ? c.file : c.database)),
        ['app', 'postgres'],
        'the fork tuple is every sibling of the server, maintenance DB included',
      )
      for (const [env, extraEnv] of [
        [{ ...ENV_BASE, ...extra }, {}],
        [ENV_BASE, { ...extra }],
      ] as const) {
        const rewrite = wireRewrite(pairs, { ...env }, { ...extraEnv })
        assert.equal(rewrite.kind, 'pg_wire_proxy', JSON.stringify(rewrite))
        if (rewrite.kind !== 'pg_wire_proxy') return
        assert.deepEqual(rewrite.env, env, 'env rides verbatim')
        assert.deepEqual(rewrite.extraEnv, extraEnv, 'extra env rides verbatim')
        assert.equal(rewrite.servers.length, 1)
        const [server] = rewrite.servers
        assert.deepEqual(Object.fromEntries(server.dbMap), {
          app: 'kovo_fork_0',
          postgres: 'kovo_fork_1',
        })
        let drops = 0
        const planned = await planPgForkRoutes({
          rewrite,
          exec: engine,
          networkName: 'app_default',
          fronts: () => [],
          signal: AbortSignal.timeout(5_000),
          drop: async () => void drops++,
        })
        assert.equal(planned.kind, 'routed')
        assert.equal(drops, 0)
        if (planned.kind !== 'routed') return
        const [route] = planned.routes
        assert.ok(route !== undefined)
        assert.deepEqual(route.endpoint.aliases, ['app-db-1', 'c0ffee012345', 'db', 'postgres'])
        assert.equal(route.endpoint.upstreamHost, LIVE_IP)
        // Wire level: whichever database the client names (or its user, libpq's default) reaches its fork.
        const dbMap = Object.fromEntries(route.server.dbMap)
        for (const [params, fork] of [
          [{ user, database: 'postgres' }, 'kovo_fork_1'],
          [{ user, database: 'app' }, 'kovo_fork_0'],
          [{ user: 'postgres' }, 'kovo_fork_1'],
          [{ user: 'app' }, 'kovo_fork_0'],
        ] as const) {
          const step = pgStartupStep(startupPacket(params), dbMap, [])
          assert.equal(step.kind, 'forward', JSON.stringify(params))
          if (step.kind === 'forward') assert.equal(step.forkDatabase, fork)
        }
        const direct = pgStartupStep(startupPacket({ user, database: 'kovo_fork_0' }), dbMap, [])
        assert.equal(direct.kind, 'refuse', 'a fork database is never a live name')
      }
    })
  }
}

test('negative: an env value carrying the live server IPv4 fails closed before launch', async () => {
  const { pairs } = await forkTuple('app')
  for (const [env, extraEnv] of [
    [{ ...ENV_BASE, DB_HOST: LIVE_IP }, {}],
    [{ DATABASE_URL: `postgres://u:p@${LIVE_IP}:5432/app` }, {}],
    [ENV_BASE, { DB_HOST: LIVE_IP }],
  ] as const) {
    const rewrite = wireRewrite(pairs, { ...env }, { ...extraEnv })
    assert.equal(rewrite.kind, 'pg_wire_proxy')
    if (rewrite.kind !== 'pg_wire_proxy') return
    let drops = 0
    const planned = await planPgForkRoutes({
      rewrite,
      exec: engine,
      networkName: 'app_default',
      fronts: () => [],
      signal: AbortSignal.timeout(5_000),
      drop: async () => void drops++,
    })
    assert.deepEqual(
      planned,
      { kind: 'refused', reason: 'db_env_unrewritable' },
      JSON.stringify(env),
    )
    assert.equal(drops, 1, 'the checked-out DB fork is dropped')
  }
  // Clean twin: a longer dotted number sharing the prefix is not the live server.
  const twin = wireRewrite(pairs, { ...ENV_BASE, DB_HOST: `${LIVE_IP}0` }, {})
  assert.equal(twin.kind, 'pg_wire_proxy')
  if (twin.kind !== 'pg_wire_proxy') return
  const routed = await planPgForkRoutes({
    rewrite: twin,
    exec: engine,
    networkName: 'app_default',
    fronts: () => [],
    signal: AbortSignal.timeout(5_000),
    drop: async () => assert.fail('a routed fork keeps its DB fork'),
  })
  assert.equal(routed.kind, 'routed')
})

test('negative (pmr-058b0d710e9f): a Postgres connection form naming a host outside the pinned aliases fails closed', async () => {
  const { pairs } = await forkTuple('app')
  const plan = async (env: Record<string, string>, extraEnv: Record<string, string>) => {
    const rewrite = wireRewrite(pairs, { ...env }, { ...extraEnv })
    assert.equal(rewrite.kind, 'pg_wire_proxy')
    if (rewrite.kind !== 'pg_wire_proxy') throw new Error('unreachable')
    let drops = 0
    const planned = await planPgForkRoutes({
      rewrite,
      exec: engine,
      networkName: 'app_default',
      fronts: () => [],
      signal: AbortSignal.timeout(5_000),
      drop: async () => void drops++,
    })
    return { planned, drops }
  }
  // A pooler / forwarder service, the network gateway, a unix socket dir or `hostaddr` reaches the live server
  // without ever resolving through the fork's `/etc/hosts` pins.
  const unpinned: readonly Readonly<Record<string, string>>[] = [
    { DATABASE_URL: 'postgres://app:pw@pgbouncer:6432/app' },
    { DATABASE_URL: 'postgresql://app:pw@db:5432,pooler:6432/app' },
    { DATABASE_URL: 'postgres://app:pw@172.18.0.1:5432/app' },
    { DATABASE_URL: 'postgres://app:pw@db/app?host=pooler' },
    { DATABASE_URL: 'postgres://app:pw@db/app?hostaddr=10.0.0.9' },
    { DATABASE_URL: 'postgres:///app?host=%2Fvar%2Frun%2Fpostgresql' },
    { JDBC_URL: 'jdbc:postgresql://pooler:5432/app' },
    { ASYNC_URL: 'postgresql+asyncpg://app:pw@pooler/app' },
    { PG_DSN: "host=pooler port=6432 dbname='app' user=app" },
    { PG_DSN: 'host=db hostaddr=172.18.0.1 dbname=app' },
    { PGHOST: 'pooler' },
    { PGHOSTADDR: '172.18.0.1' },
  ]
  for (const extra of unpinned) {
    for (const [env, extraEnv] of [
      [{ ...ENV_BASE, ...extra }, {}],
      [ENV_BASE, extra],
    ]) {
      const { planned, drops } = await plan({ ...env }, { ...extraEnv })
      assert.deepEqual(
        planned,
        { kind: 'refused', reason: 'db_env_unrewritable' },
        JSON.stringify(extra),
      )
      assert.equal(drops, 1, 'the checked-out DB fork is dropped')
    }
  }
  // Clean twins: every named host is a pinned alias (any case, any port, multi-host), or the form names no host.
  const pinned: readonly Readonly<Record<string, string>>[] = [
    { DATABASE_URL: 'postgresql://app:pw@DB:5433,app-db-1/app?host=postgres' },
    { PG_DSN: "host='db,postgres' dbname=app" },
    { PGHOST: 'c0ffee012345' },
    { JDBC_OPAQUE: 'jdbc:postgresql:app' },
    { API_URL: 'http://pooler:8080/api' },
  ]
  for (const extra of pinned) {
    const { planned, drops } = await plan({ ...ENV_BASE, ...extra }, {})
    assert.equal(planned.kind, 'routed', JSON.stringify(extra))
    assert.equal(drops, 0)
  }
})
