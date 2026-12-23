/**
 * Per-fork cloned-server isolation glue (`layer: runtime`, shared by `lab-fork-router.ts` and `lab-attach-fork.ts`): a
 * server-backed fork (PostgreSQL, MySQL, MariaDB) keeps the primary's env verbatim and runs on its own `--internal`
 * bridge, where a clone of every live server's `S_0` answers that server's names (`lab-fork-pg-server.ts`,
 * `lab-fork-mysql-server.ts`). The env is never read to route: whatever
 * host, IP form or config file it names, the live servers are not on the fork's network.
 *
 *   - {@link freezeClonedForkServers}: once per run, before any DB fork is minted, each live server of the universe is
 *     inspected on the live network (its host-known fronts folded in) and frozen into its `S_0` volume through its
 *     engine's registered `ClonedServerAdapter` (`lab-fork-cloned-server.ts`); {@link dropClonedForkServers}
 *     removes them when the run is disposed.
 *   - {@link admitIsolatedFork}: the ONE admission of every fork, whatever its engine (a SQLite / pool universe passes
 *     no servers): a primary mounting a socket dir (live server or packaged, by target or host source), or a writable
 *     mount source (as the host stores it: canonical paths, inspected volumes; `lab-fork-pg-mounts.ts`) of a live server
 *     or of ANY other container, running or stopped (whatever its env or network; this run's own forks and their helpers aside), is refused
 *     (`db_env_unrewritable`), as is one whose engine cannot attest every container's mounts, one whose read-only
 *     mount the primary itself can write through another mount, and one whose primary no longer is the inspected
 *     container with those mounts; and so is one with a live peer, on any network of the primary, the fork bridge can never carry
 *     (`fork_peers_unreachable`) or could not attest (`fork_peers_unattested`, `lab-fork-pg-peers.ts`); otherwise the fork is admitted with the live peers its bridge
 *     carries. {@link readmitIsolatedFork} asks the same again right before a fork runs and before a standby is handed over.
 *   - {@link pgForkConnections}: the fork's DB connections, each live member's own database on its server's clone.
 */
import { isDeepStrictEqual } from 'node:util'
import { LAB_PROXY_IMAGE_ENV } from './lab-proxy-spec.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import {
  clonedServerAdapterFor,
  dropServerS0,
  FORK_RELAY_ROLE,
  freezeServerS0,
  inspectClonedServerSpec,
} from './lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerLive,
  ClonedServerS0,
  ForkIo,
  ForkIsolation,
  LabForkRelayImage,
} from './lab-fork-cloned-server.ts'
import {
  hasSharedServerMount,
  otherContainerMounts,
  primaryMountDrift,
} from './lab-fork-pg-mounts.ts'
import { attestPgForkPeers, refusedOtherNetworkPeers } from './lab-fork-pg-peers.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import { MARIADB_ADAPTER, MYSQL_ADAPTER } from './lab-fork-mysql-server.ts'
import { PG_ADAPTER } from './lab-fork-pg-server.ts'
import type { LabUniverseMembers } from './lab-runner-types.ts'

/** Every engine whose live servers a fork can clone (one adapter per connection engine). */
const CLONED_SERVER_ADAPTERS: readonly ClonedServerAdapter[] = [
  PG_ADAPTER,
  MYSQL_ADAPTER,
  MARIADB_ADAPTER,
]

/**
 * The host-known fronts of a live server on the live network: container names that answer DNS names for it and
 * forward to it, given the server's own attested names (`[]` when nothing fronts it, e.g. an attached stack).
 */
export type PgServerFronts = (serverNames: readonly string[]) => readonly string[]

/** A run's frozen live servers: none (a SQLite universe, or an engine no adapter clones), or one `S_0` each. */
export type PgForkRunServers =
  | { readonly kind: 'none' }
  | { readonly kind: 'frozen'; readonly servers: readonly [ClonedServerS0, ...ClonedServerS0[]] }

/**
 * Freeze every live server of a selected universe through its engine's registered adapter (each grouped by container,
 * inspected through its first member's identity, every member's identity attested to the freeze): none unless every
 * member's engine has one. A failure drops every `S_0` frozen so far before it rejects.
 */
export async function freezeClonedForkServers(
  io: ForkIo,
  input: {
    readonly runId: string
    readonly live: LabUniverseMembers
    readonly networkName: string
    readonly fronts: PgServerFronts
    readonly signal: AbortSignal
  },
): Promise<PgForkRunServers> {
  const servers = new Map<
    string,
    { readonly adapter: ClonedServerAdapter; readonly identities: ClonedServerLive[] }
  >()
  for (const conn of input.live) {
    const found = clonedServerAdapterFor(CLONED_SERVER_ADAPTERS, conn)
    if (found.kind === 'none') return { kind: 'none' }
    const { adapter } = found
    const identity = adapter.liveOf(found.live)
    const group = servers.get(conn.container)
    if (group === undefined) servers.set(conn.container, { adapter, identities: [identity] })
    else if (group.adapter !== adapter)
      throw new Error(
        `lab fork: ${conn.container} answers as ${group.adapter.engine} and ${adapter.engine}`,
      )
    else group.identities.push(identity)
  }
  const frozen: ClonedServerS0[] = []
  const { runId, signal } = input
  try {
    for (const { adapter, identities } of servers.values()) {
      const [live] = identities
      if (live === undefined) continue
      const spec = await inspectClonedServerSpec(adapter, io.exec, { ...input, live })
      frozen.push(await freezeServerS0(adapter, io, { runId, spec, identities, signal }))
    }
  } catch (err) {
    await dropAll(io, input.runId, frozen).catch((dropErr: unknown) => {
      throw new AggregateError([err, dropErr], 'lab fork: S_0 freeze and its drop both failed')
    })
    throw err
  }
  const [head, ...rest] = frozen
  return head === undefined ? { kind: 'none' } : { kind: 'frozen', servers: [head, ...rest] }
}

/** Remove every frozen `S_0` volume of a run (after its forks are gone), rejecting with every failure. */
export async function dropClonedForkServers(
  io: ForkIo,
  runId: string,
  servers: PgForkRunServers,
): Promise<void> {
  if (servers.kind === 'frozen') await dropAll(io, runId, servers.servers)
}

async function dropAll(
  io: ForkIo,
  runId: string,
  frozen: readonly ClonedServerS0[],
): Promise<void> {
  const settled = await Promise.allSettled(frozen.map(s0 => dropServerS0(io, runId, s0)))
  const failures = settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1)
    throw new AggregateError(failures, `lab fork: removing S_0 volumes of run ${runId} failed`)
}

/** An isolated fork's admission: the live peers its bridge carries, or the typed reason it is refused. */
export type IsolatedForkAdmission =
  | { readonly kind: 'admitted'; readonly peers: readonly PgForkBridgePeer[] }
  | {
      readonly kind: 'unavailable'
      readonly reason: 'db_env_unrewritable' | 'fork_peers_unreachable' | 'fork_peers_unattested'
    }

/** Everything one fork admission reads; a re-admission asks the engine the same again. */
export interface IsolatedForkInput {
  readonly runId: string
  readonly networkName: string
  /** The primary's networks the fork mirrors none of (booted mode: empty). */
  readonly otherNetworks: readonly string[]
  readonly primary: { readonly name: string; readonly id: string }
  /**
   * The primary's mounts, as it holds them, but the ones in `replacedMounts` and the host-minted FS sentinel: each
   * launches as the fork's own clone, a read-only one still `readonly` (a writer-free read-only volume is shared).
   */
  readonly primaryMounts: readonly AttachMount[]
  /** The primary's mounts the fork never shares because its DB fork replaces them (the cloned SQLite data volume). */
  readonly replacedMounts: readonly AttachMount[]
  readonly servers: readonly ClonedServerS0[]
  /** Engine ids the host-only sensors descriptor attests as bridgeable external sidecars (booted mode: empty). */
  readonly externalBridgePeerIds: ReadonlySet<string>
  readonly signal: AbortSignal
}

/**
 * Admit an isolated fork of `primary` over the frozen `servers` (`[]` for a SQLite / pool universe: the same admission,
 * engine-blind): refused when a mount could reach a live process ({@link forkReachesLiveMount}), or
 * when any network of the primary holds a peer the fork bridge can never carry; else admitted with every bridgeable
 * peer of `networkName`. Peers this admission could not settle (`unattested`) outrank the ones no bridge carries: the
 * refusal then says nothing standing about the target. Every fork, whatever its engine, then runs only on its own `--internal` bridge.
 */
export async function admitIsolatedFork(
  io: ForkIo,
  input: IsolatedForkInput,
): Promise<IsolatedForkAdmission> {
  const reach = await forkReachesLiveMount(io, input)
  if (reach !== null) {
    console.warn(`[lab] fork of ${input.primary.name} refused: ${reach}`)
    return { kind: 'unavailable', reason: 'db_env_unrewritable' }
  }
  const here = await attestPgForkPeers(io.exec, input)
  const elsewhere = await refusedOtherNetworkPeers(io.exec, input)
  const unattested = [...here.unattested, ...elsewhere.unattested]
  const lost = [...unattested, ...here.unreachable, ...elsewhere.unreachable]
  if (lost.length === 0) return { kind: 'admitted', peers: here.bridgeable }
  const why = `its bridge cannot carry ${lost.join(', ')}`
  console.warn(`[lab] fork of ${input.primary.name} refused: ${why}`)
  const reason = unattested.length > 0 ? 'fork_peers_unattested' : 'fork_peers_unreachable'
  return { kind: 'unavailable', reason }
}

/** Whether an admitted fork still holds: the same admission, with exactly the peers its bridge already carries. */
export type ForkReadmission =
  | { readonly kind: 'admitted' }
  | Extract<IsolatedForkAdmission, { readonly kind: 'unavailable' }>

/**
 * Re-run {@link admitIsolatedFork} for a fork admitted with `peers`. Any peer it now refuses arrived after that
 * admission, so a changed peer set is always `fork_peers_unattested`: the topology moved, it did not answer.
 */
export async function readmitIsolatedFork(
  io: ForkIo,
  input: IsolatedForkInput,
  peers: readonly PgForkBridgePeer[],
): Promise<ForkReadmission> {
  const again = await admitIsolatedFork(io, input)
  const drifted = { kind: 'unavailable', reason: 'fork_peers_unattested' } as const
  if (again.kind === 'unavailable') return again.reason === 'db_env_unrewritable' ? again : drifted
  return isDeepStrictEqual(again.peers, peers) ? { kind: 'admitted' } : drifted
}

/** Every registered engine's packaged socket dirs: a fork of ANY universe refuses a mount at or from one of them. */
const PACKAGED_SOCKET_DIRS: readonly string[] = [
  ...new Set(CLONED_SERVER_ADAPTERS.flatMap(adapter => adapter.packagedSocketDirs)),
]

/**
 * Every role label this run's own forks and their helpers carry (the fork, its ingress relay, every registered engine's
 * `S_0` init and cloned server): none of them ever counts as a live container.
 */
export const OWN_FORK_ROLES: ReadonlySet<string> = new Set([
  'fork',
  FORK_RELAY_ROLE,
  ...CLONED_SERVER_ADAPTERS.flatMap(({ names }) => [names.s0Role, names.cloneRole]),
])

/**
 * How a fork could reach a live process over its mounts, or null when it cannot: the frozen servers' mounts and socket
 * dirs unioned with every other container's mounts (an unattestable container shares everything); then a read-only mount
 * the primary also writes through another one (the fork's two clones would diverge where the live mounts agree); then a
 * primary recreated since its mounts were read. A socket inside a mount never matters: the fork holds a copy of every
 * mount, where it has no listener, whenever the live one appears; the one kind it shares, a read-only volume, has no
 * writer to serve one (and a writer that appears later is a writable pair here, refused on re-admission).
 */
async function forkReachesLiveMount(io: ForkIo, input: IsolatedForkInput): Promise<string | null> {
  const { runId, primary, primaryMounts, signal } = input
  const protectedIds = new Set([primary.id, ...input.servers.map(s0 => s0.spec.liveId)])
  const others = await otherContainerMounts(io.exec, {
    ...{ runId, primary, protectedIds, signal },
    ownForkRoles: OWN_FORK_ROLES,
  })
  if (others.kind === 'unattested') return others.detail
  const live = input.servers.map(s0 => s0.spec)
  const shared = {
    primaryMounts,
    livePgMounts: live.flatMap(spec => spec.mounts),
    otherMounts: others.mounts,
    unixSocketDirs: live.flatMap(spec => spec.socketDirs),
    signal,
  }
  if (await hasSharedServerMount(io.exec, shared, PACKAGED_SOCKET_DIRS))
    return 'it shares a socket dir or a writable mount with a live container'
  const held = [...primaryMounts, ...input.replacedMounts]
  const own = {
    primaryMounts: primaryMounts.filter(m => m.readOnly),
    livePgMounts: held.filter(m => !m.readOnly),
    otherMounts: [],
    unixSocketDirs: [],
    signal,
  }
  if (await hasSharedServerMount(io.exec, own, []))
    return 'the primary can write a mount it also holds read-only'
  return primaryMountDrift(io.exec, { primary, mounts: held, signal })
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
      const [source = '', target = '', opts = ''] = value.split(':')
      const readOnly = opts.split(',').includes('ro')
      if (source.startsWith('/')) mounts.push({ kind: 'bind', source, target, readOnly })
      else if (source !== '' && target !== '')
        mounts.push({ kind: 'volume', name: source, target, readOnly })
      else mounts.push(unreadable)
    }
  }
  return mounts
}

/** The fork's DB connections: each live member's own database (same identity) on its server's clone. */
export function pgForkConnections(
  live: LabUniverseMembers,
  isolation: ForkIsolation,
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
