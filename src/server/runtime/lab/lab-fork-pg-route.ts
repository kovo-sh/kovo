/**
 * Per-fork PostgreSQL isolation glue (`layer: runtime`, shared by `lab-fork-router.ts` and `lab-attach-fork.ts`): a
 * PostgreSQL-backed fork keeps the primary's env verbatim and runs on its own `--internal` bridge, where a clone of every
 * live server's `S_0` answers that server's names (`lab-fork-pg-server.ts`). The env is never read to route: whatever
 * host, IP form or config file it names, the live servers are not on the fork's network.
 *
 *   - {@link freezePgForkServers}: once per run, before any DB fork is minted, each live server of the universe is
 *     inspected on the live network (its host-known fronts folded in) and frozen into its `S_0` volume;
 *     {@link dropPgForkServers} removes them when the run is disposed.
 *   - {@link admitPgFork}: a primary mounting a PostgreSQL socket dir, or a writable mount source (as the host stores
 *     it: canonical paths, inspected volumes; `lab-fork-pg-mounts.ts`) of a live server or of ANY other running
 *     container (whatever its env or network; this run's own forks aside), is refused (`db_env_unrewritable`), as is
 *     one whose engine cannot attest every running container's mounts; and
 *     so is one whose live network holds a peer the fork bridge can never carry (`fork_peers_unreachable`,
 *     `lab-fork-pg-peers.ts`); otherwise the fork is admitted with the live peers its bridge carries.
 *   - {@link pgForkConnections}: the fork's DB connections, each live member's own database on its server's clone.
 */
import { LAB_PROXY_IMAGE_ENV } from './lab-proxy-spec.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { hasSharedPgMount, otherContainerMounts } from './lab-fork-pg-mounts.ts'
import { attestPgForkPeers } from './lab-fork-pg-peers.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import { dropPgServerS0, freezePgServerS0, inspectPgServerSpec } from './lab-fork-pg-server.ts'
import type {
  ForkPgIsolation,
  LabForkRelayImage,
  PgForkIo,
  PgLiveConnection,
  PgServerS0,
} from './lab-fork-pg-server.ts'
import type { LabUniverseMembers } from './lab-runner-types.ts'

/**
 * The host-known fronts of a live server on the live network: container names that answer DNS names for it and
 * forward to it, given the server's own attested names (`[]` when nothing fronts it, e.g. an attached stack).
 */
export type PgServerFronts = (serverNames: readonly string[]) => readonly string[]

/** A run's frozen PostgreSQL servers: none (a SQLite universe), or one `S_0` per live server. */
export type PgForkRunServers =
  | { readonly kind: 'none' }
  | { readonly kind: 'frozen'; readonly servers: readonly [PgServerS0, ...PgServerS0[]] }

/**
 * Freeze every live server of a selected universe (each grouped by container, inspected through its first member's
 * identity, every member's identity attested to the freeze): none unless every member is PostgreSQL. A failure drops
 * every `S_0` frozen so far before it rejects.
 */
export async function freezePgForkServers(
  io: PgForkIo,
  input: {
    readonly runId: string
    readonly live: LabUniverseMembers
    readonly networkName: string
    readonly fronts: PgServerFronts
    readonly signal: AbortSignal
  },
): Promise<PgForkRunServers> {
  const servers = new Map<string, [PgLiveConnection, ...PgLiveConnection[]]>()
  for (const conn of input.live) {
    if (conn.engine !== 'postgres') return { kind: 'none' }
    const identity: PgLiveConnection = { ...conn, engine: 'postgres' }
    const group = servers.get(conn.container)
    if (group === undefined) servers.set(conn.container, [identity])
    else group.push(identity)
  }
  const frozen: PgServerS0[] = []
  try {
    for (const identities of servers.values()) {
      const spec = await inspectPgServerSpec(io.exec, { ...input, live: identities[0] })
      const { runId, signal } = input
      frozen.push(await freezePgServerS0(io, { runId, spec, identities, signal }))
    }
  } catch (err) {
    await dropAll(io, input.runId, frozen).catch((dropErr: unknown) => {
      throw new AggregateError([err, dropErr], 'lab fork: pg S_0 freeze and its drop both failed')
    })
    throw err
  }
  const [head, ...rest] = frozen
  return head === undefined ? { kind: 'none' } : { kind: 'frozen', servers: [head, ...rest] }
}

/** Remove every frozen `S_0` volume of a run (after its forks are gone), rejecting with every failure. */
export async function dropPgForkServers(
  io: PgForkIo,
  runId: string,
  servers: PgForkRunServers,
): Promise<void> {
  if (servers.kind === 'frozen') await dropAll(io, runId, servers.servers)
}

async function dropAll(io: PgForkIo, runId: string, frozen: readonly PgServerS0[]): Promise<void> {
  const settled = await Promise.allSettled(frozen.map(s0 => dropPgServerS0(io, runId, s0)))
  const failures = settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1)
    throw new AggregateError(failures, `lab fork: removing pg S_0 volumes of run ${runId} failed`)
}

/** A cloned-server fork's admission: the live peers its bridge carries, or the typed reason it is refused. */
export type PgForkAdmission =
  | { readonly kind: 'admitted'; readonly peers: readonly PgForkBridgePeer[] }
  | {
      readonly kind: 'unavailable'
      readonly reason: 'db_env_unrewritable' | 'fork_peers_unreachable'
    }

/**
 * Admit an isolated fork of `primary` (mounting `primaryMounts`) over the frozen `servers`: refused when the primary
 * shares a socket dir or a writable mount source with a live server or any other running container (or the engine
 * cannot attest their mounts), or when its live network `networkName` holds any peer the fork bridge can never carry;
 * else admitted with every bridgeable peer.
 */
export async function admitPgFork(
  io: PgForkIo,
  input: {
    readonly runId: string
    readonly networkName: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly primaryMounts: readonly AttachMount[]
    readonly servers: readonly PgServerS0[]
    readonly signal: AbortSignal
  },
): Promise<PgForkAdmission> {
  if (await pgForkSharesLiveMount(io, input))
    return { kind: 'unavailable', reason: 'db_env_unrewritable' }
  const { bridgeable, unreachable } = await attestPgForkPeers(io.exec, input)
  return unreachable.length > 0
    ? { kind: 'unavailable', reason: 'fork_peers_unreachable' }
    : { kind: 'admitted', peers: bridgeable }
}

/**
 * Whether a fork primary could reach a live server over a shared mount or socket dir: the frozen servers' mounts and
 * socket dirs unioned with every other running container's mounts; an unattestable container shares everything.
 */
async function pgForkSharesLiveMount(
  io: PgForkIo,
  input: {
    readonly runId: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly primaryMounts: readonly AttachMount[]
    readonly servers: readonly PgServerS0[]
    readonly signal: AbortSignal
  },
): Promise<boolean> {
  const { primaryMounts, signal } = input
  const others = await otherContainerMounts(io.exec, input)
  if (others.kind === 'unattested') {
    console.warn(`[lab] pg fork of ${input.primary.name} refused: ${others.detail}`)
    return true
  }
  const live = input.servers.map(s0 => s0.spec)
  return hasSharedPgMount(io.exec, {
    primaryMounts,
    livePgMounts: [...live.flatMap(spec => spec.mounts), ...others.mounts],
    unixSocketDirs: live.flatMap(spec => spec.socketDirs),
    signal,
  })
}

/**
 * A booted primary's `--mount` / `--volume` argv as mounts (tmpfs and other kinds own no shared source). An argv
 * value this cannot read is returned as a bind of `/` (shares everything), so the mount check fails closed on it.
 */
export function primaryMountsOfArgs(mountArgs: readonly string[]): AttachMount[] {
  const unreadable: AttachMount = { kind: 'bind', source: '/', target: '/', readOnly: false }
  const mounts: AttachMount[] = []
  for (const [at, flag] of mountArgs.entries()) {
    const value = mountArgs[at + 1] ?? ''
    if (flag === '--mount') {
      const fields = new Map(
        value.split(',').map(field => {
          const eq = field.indexOf('=')
          return eq < 0 ? [field, 'true'] : [field.slice(0, eq), field.slice(eq + 1)]
        }),
      )
      const type = fields.get('type')
      const source = fields.get('source') ?? fields.get('src') ?? ''
      const target = fields.get('target') ?? fields.get('dst') ?? fields.get('destination') ?? ''
      const readOnly = fields.has('readonly') || fields.has('ro')
      if (type === 'volume' && source !== '')
        mounts.push({ kind: 'volume', name: source, target, readOnly })
      else if (type === 'bind' && source !== '')
        mounts.push({ kind: 'bind', source, target, readOnly })
      else if (type !== 'tmpfs') mounts.push(unreadable)
    } else if (flag === '--volume' || flag === '-v') {
      const [source = '', target = ''] = value.split(':')
      if (source.startsWith('/')) mounts.push({ kind: 'bind', source, target, readOnly: false })
      else if (source !== '' && target !== '')
        mounts.push({ kind: 'volume', name: source, target, readOnly: false })
      else mounts.push(unreadable)
    }
  }
  return mounts
}

/** The fork's DB connections: each live member's own database (same identity) on its server's clone. */
export function pgForkConnections(
  live: LabUniverseMembers,
  isolation: ForkPgIsolation,
): LabUniverseMembers {
  const cloneOf = (container: string): string => {
    const clone = isolation.clones.find(c => c.live.container === container)
    if (clone === undefined) throw new Error(`lab fork: live server ${container} has no clone`)
    return clone.container
  }
  const [head, ...rest] = live.map(conn => ({ ...conn, container: cloneOf(conn.container) }))
  if (head === undefined) throw new Error('lab fork: a universe has no members')
  return [head, ...rest]
}

/** The relay sidecar's image: the run's lab proxy image override (`KOVO_LAB_PROXY_IMAGE`), else the default. */
export function labForkRelayImage(
  env: Readonly<Record<string, string | undefined>>,
): LabForkRelayImage {
  const image = env[LAB_PROXY_IMAGE_ENV]
  return image !== undefined && image !== ''
    ? { kind: 'override', image }
    : { kind: 'lab_proxy_default' }
}
