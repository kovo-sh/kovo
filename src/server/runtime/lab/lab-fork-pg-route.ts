/**
 * Per-fork PostgreSQL routing (`layer: runtime`, shared by `lab-fork-router.ts` and `lab-attach-fork.ts`): a fork
 * keeps the primary's env verbatim and reaches its own copy of every live database through one per-fork wire proxy per
 * live server (`lab-fork-pg-wire-proxy.ts`), never by guessing which env value names which database.
 *
 *   - {@link pgForkServers}: the fork tuple's `(live_i -> fork_i)` pairs grouped per live server container into one
 *     `{ liveDb -> forkDb }` map each (every fork database on its live server, names distinct, never a live name).
 *   - {@link planPgForkRoutes}: each server's engine-attested endpoint on the fork's network, folded with every
 *     host-known front of it (a booted lab's `kovo-db-tap`, which answers the server's service aliases). An env value
 *     carrying any of those IPv4s would bypass every `/etc/hosts` pin, and so would a Postgres URL / conninfo /
 *     `PGHOST` naming any host outside the pinned aliases ({@link envNamesUnpinnedPgHost}: a pooler, a gateway, a
 *     socket dir): `db_env_unrewritable`, nothing is launched.
 *   - {@link startPgForkProxies}: one hardened sidecar per server, each named write-ahead before it is created and
 *     pushed onto the caller's teardown list as soon as it runs; the fork's `--add-host` pins come back.
 */
import { LAB_PROXY_IMAGE_ENV } from './lab-proxy-spec.ts'
import { envNamesUnpinnedPgHost } from './lab-fork-pg-env-hosts.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import {
  envContainsLivePgIp,
  inspectPgServerEndpoint,
  startPgWireProxySidecar,
  stopPgWireProxySidecar,
  withPgServerFront,
} from './lab-fork-pg-wire-proxy.ts'
import type { LabForkDbEnvLaunch } from './lab-fork-router.ts'
import type {
  PgServerEndpoint,
  PgWireProxyImage,
  PgWireProxySupervisor,
} from './lab-fork-pg-wire-proxy.ts'

/** A live PostgreSQL connection (the server's admitted client identity). */
export type PgLiveConnection = Extract<
  DbConnection,
  { engine: 'postgres' | 'mysql' | 'mariadb' }
> & {
  readonly engine: 'postgres'
}

/** One live PostgreSQL server of a fork tuple and its databases' forks on that same server. */
export interface PgForkServer {
  /** A live connection to the server (its container and client identity: `SHOW port` runs through it). */
  readonly live: PgLiveConnection
  /** Live database name -> its fork's database name on the same server. */
  readonly dbMap: ReadonlyMap<string, string>
}

/**
 * Group a fork tuple's pairs per live server, or null when any pair is not Postgres on both sides, a fork database is
 * not on its live server, a live database repeats on one server, or a fork name is shared or names a live database.
 */
export function pgForkServers(
  pairs: readonly { readonly live: DbConnection; readonly fork: DbConnection }[],
): readonly [PgForkServer, ...PgForkServer[]] | null {
  const servers = new Map<string, { live: PgLiveConnection; dbMap: Map<string, string> }>()
  for (const { live, fork } of pairs) {
    if (live.engine !== 'postgres' || fork.engine !== 'postgres') return null
    if (fork.container !== live.container) return null
    const server = servers.get(live.container) ?? {
      live: { ...live, engine: 'postgres' },
      dbMap: new Map<string, string>(),
    }
    if (server.dbMap.has(live.database)) return null
    server.dbMap.set(live.database, fork.database)
    servers.set(live.container, server)
  }
  for (const { dbMap } of servers.values()) {
    const names = new Set([...dbMap.keys(), ...dbMap.values()])
    if (names.size !== dbMap.size * 2) return null
  }
  const [head, ...rest] = servers.values()
  return head === undefined ? null : [head, ...rest]
}

/**
 * The host-known fronts of a live server on the fork's network: container names that answer DNS names for it and
 * forward to it, given the server's own attested names (`[]` when nothing fronts it, e.g. an attached stack).
 */
export type PgServerFronts = (serverNames: readonly string[]) => readonly string[]

/** One server's route: its databases' forks and its endpoint (fronts folded in). */
export interface PgForkRoute {
  readonly server: PgForkServer
  readonly endpoint: PgServerEndpoint
}

export type PgForkRoutePlan =
  | { readonly kind: 'routed'; readonly routes: readonly PgForkRoute[] }
  | { readonly kind: 'refused'; readonly reason: 'db_env_unrewritable' }

/**
 * A checked-out fork's Postgres routes: none unless the launch is `pg_wire_proxy`, else every server (and its fronts)
 * inspected on `networkName`. Any env value carrying one of their IPv4s, or naming by Postgres syntax a host outside
 * their pinned aliases, is refused. A refusal or failure drops the
 * checked-out DB fork (`drop`) before it returns / rejects.
 */
export async function planPgForkRoutes(input: {
  readonly rewrite: LabForkDbEnvLaunch
  readonly exec: DbPlantExecutor
  readonly networkName: string
  readonly fronts: PgServerFronts
  readonly signal: AbortSignal
  readonly drop: () => Promise<void>
}): Promise<PgForkRoutePlan> {
  const { rewrite, exec, networkName, signal } = input
  if (rewrite.kind !== 'pg_wire_proxy') return { kind: 'routed', routes: [] }
  const envs = [rewrite.env, rewrite.extraEnv]
  try {
    const routes: PgForkRoute[] = []
    for (const server of rewrite.servers) {
      let endpoint = await inspectPgServerEndpoint(exec, networkName, server.live, signal)
      for (const front of input.fronts(endpoint.aliases))
        endpoint = await withPgServerFront(exec, networkName, endpoint, front, signal)
      routes.push({ server, endpoint })
    }
    const pinned = routes.flatMap(route => route.endpoint.aliases)
    const ipv4s = routes.flatMap(route => route.endpoint.ipv4s)
    if (envs.some(env => envContainsLivePgIp(env, ipv4s)) || envNamesUnpinnedPgHost(envs, pinned)) {
      await input.drop()
      return { kind: 'refused', reason: 'db_env_unrewritable' }
    }
    return { kind: 'routed', routes }
  } catch (err) {
    await input.drop().catch((dropErr: unknown) => {
      throw new AggregateError([err, dropErr], 'lab fork: pg routing and DB fork drop both failed')
    })
    throw err
  }
}

/** The proxy sidecar's image: the run's lab proxy image override (`KOVO_LAB_PROXY_IMAGE`), else the default. */
export function labPgWireProxyImage(
  env: Readonly<Record<string, string | undefined>>,
): PgWireProxyImage {
  const image = env[LAB_PROXY_IMAGE_ENV]
  return image !== undefined && image !== ''
    ? { kind: 'override', image }
    : { kind: 'lab_proxy_default' }
}

/**
 * Start one proxy per route in front of its live server. Every started sidecar is pushed onto `started` at once, so
 * the caller's teardown reaps it whatever fails later; a sidecar that fails to start reaps itself. Resolves the fork's
 * `--add-host` pins (every server's names -> its proxy's IPv4).
 */
export async function startPgForkProxies(
  docker: DockerRunner,
  supervisor: PgWireProxySupervisor,
  input: {
    readonly runId: string
    readonly forkContainerName: string
    readonly networkName: string
    readonly routes: readonly PgForkRoute[]
    readonly proxyImage: PgWireProxyImage
    readonly signal: AbortSignal
  },
  started: string[],
): Promise<readonly string[]> {
  const addHosts: string[] = []
  for (const { server, endpoint } of input.routes) {
    const sidecar = await startPgWireProxySidecar(docker, supervisor, {
      runId: input.runId,
      forkContainerName: input.forkContainerName,
      networkName: input.networkName,
      endpoint,
      dbMap: server.dbMap,
      proxyImage: input.proxyImage,
      signal: input.signal,
    })
    started.push(sidecar.containerName)
    addHosts.push(...sidecar.addHosts)
  }
  return addHosts
}

/** Reap every started proxy sidecar (after the fork container is gone), rejecting with every failure. */
export async function stopPgForkProxies(
  supervisor: PgWireProxySupervisor,
  runId: string,
  started: readonly string[],
): Promise<void> {
  const settled = await Promise.allSettled(
    started.map(name => stopPgWireProxySidecar(supervisor, runId, name)),
  )
  const failures = settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1)
    throw new AggregateError(failures, `lab fork: reaping pg wire proxies of run ${runId} failed`)
}
