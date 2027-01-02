/**
 * One run's frozen `S_0` (`layer: runtime`, made once by `lab-fork-coordinator.ts`): its database servers, the live siblings
 * no driver asks for a dump, the app's own mounts (each with the SQLite files in it), every database a fork is read
 * through, and the one digest over all of them. Every fork of the run, a VM clone or an independent boot, is made from
 * this record alone.
 */
import { channel } from 'node:diagnostics_channel'
import { LOCAL_CONTAINER_HOST } from './lab-container-processes.ts'
import type { AttachMount, PrimaryUser } from './lab-attach-fork-launch.ts'
import { forkVolumeIo } from './lab-fork-cloned-server.ts'
import type { ClonedServerS0, ForkIo } from './lab-fork-cloned-server.ts'
import { limitBytes } from './lab-fork-memory.ts'
import { freezeStackS0 } from './lab-fork-opaque-sibling.ts'
import type {
  FreezeInput,
  FrozenApp,
  HeldOpaqueS0,
  OpaqueSiblingS0,
} from './lab-fork-opaque-sibling.ts'
import type { StandingDbRefusal } from './lab-fork-db-rebind.ts'
import type {
  CanonicalMount,
  FrozenSource,
  LiveNetworkId,
  PhysicalDbObserver,
  SourceKey,
} from './lab-fork-stack-closure.ts'
import { heldMountOf } from './lab-fork-stack-mounts.ts'
import { DEFAULT_LAB_MEMORY_LIMIT, mirrorContainerQuotas } from './lab-runner-boot.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { UnsettledFinding } from './lab-s0-forkability.ts'
import { sha256OfParts } from './lab-s0-universe.ts'
import type { FrozenStateDigest, LabForkBackend, Sha256Hex } from './lab-s0-universe.ts'

/** What a run's forks are made from. */
export interface RunS0 {
  /** Every live database server's frozen volume. */
  readonly servers: readonly ClonedServerS0[]
  /** Every database of the stack, on a server or in a SQLite file, each once (none: a stack without one). */
  readonly observers: readonly PhysicalDbObserver[]
  readonly siblings: readonly OpaqueSiblingS0[]
  readonly app: FrozenApp
  /** Everything the app and its siblings mount, each source once: a fork makes one copy of each for all of them. */
  readonly sources: ReadonlyMap<SourceKey, FrozenSource>
  /** The live networks the app is on, its first one first; none on rootless Podman's `pasta`. */
  readonly appNetworks: readonly LiveNetworkId[]
  /** Minted by the freeze: a template sealed under another one is not of this run's `S_0`. */
  readonly s0StateDigest: FrozenStateDigest
}

/**
 * One message per freeze: `{ by, runId, siblings, appRootfs, appMounts, sharedSources, pausedMs }` (`appRootfs`: whether
 * the app had changed its own image; `sharedSources`: the sources several of the app and its siblings mount, each copied once).
 */
const opaqueFrozen = channel('lab.fork.opaque_s0_frozen')

/** How a fork of `s0` is made. */
export function backendOf({
  servers,
  observers,
  siblings,
}: Pick<RunS0, 'servers' | 'observers' | 'siblings'>): LabForkBackend {
  if (observers.length === 0) return 'opaque_s0'
  const holdsFiles = observers.some(({ kind }) => kind === 'sqlite')
  if (siblings.length > 0 || (servers.length > 0 && holdsFiles)) return 'hybrid_sql_opaque'
  return holdsFiles ? 'sqlite_s0' : 'cloned_server'
}

/** What a fork of `s0` may use at most: its app, every database server and every sibling, each at its own limit. */
export function limitEstimateBytes(
  primaryLimit: string,
  { servers, siblings }: Pick<RunS0, 'servers' | 'siblings'>,
  env: NodeJS.ProcessEnv,
): number {
  const beside = siblings.map(({ launch }) =>
    limitBytes(mirrorContainerQuotas(launch.quotas, env).memoryLimit),
  )
  const dumped = servers.length * limitBytes(DEFAULT_LAB_MEMORY_LIMIT)
  return beside.reduce((sum, bytes) => sum + bytes, limitBytes(primaryLimit) + dumped)
}

/** The parts of `S_0` no driver dumped, and what they hold on the engine. */
interface FrozenOpaque extends Omit<RunS0, 'servers' | 's0StateDigest'> {
  readonly kind: 'frozen'
  /** `null`: nothing was copied. */
  readonly digest: Sha256Hex | null
  readonly held: HeldOpaqueS0
}

/**
 * Freeze the app of the closed `stack` with its rootfs and `mounts`, its siblings and every SQLite file of `databases` as
 * one instant.
 */
export async function freezeOpaqueS0(
  io: ForkIo,
  input: Omit<FreezeInput, 'app' | 'host'> & {
    readonly primaryUser: PrimaryUser
    readonly mounts: readonly AttachMount[]
  },
): Promise<FrozenOpaque | StandingDbRefusal | UnsettledFinding> {
  const { primaryUser, mounts: live, ...rest } = input
  const { runId, stack } = input
  const [primary] = stack.members
  if (primary === undefined) throw new Error('lab fork: a closed stack has no primary')
  const mounts: CanonicalMount[] = []
  for (const mount of live) {
    const held = heldMountOf(primary.mounts, mount)
    if (held === undefined) {
      const access = mount.readOnly ? 'read-only' : 'writable'
      const detail = `primary ${primary.name} holds no ${access} mount at ${mount.target}`
      return unsettled('fork_mounts_unattested', detail)
    }
    mounts.push(held)
  }
  const outcome = await freezeStackS0(forkVolumeIo(io), {
    ...{ ...rest, app: { primaryUser, mounts }, host: LOCAL_CONTAINER_HOST },
  })
  if (outcome.kind === 'refused') {
    const { reason, detail } = outcome
    // The closed stack was running and unpaused: only a move since then breaks the quiesce.
    return reason === 's0_quiesce_broken'
      ? unsettled(reason, detail)
      : unsettled('s0_freeze_refused', `${reason}: ${detail}`)
  }
  if (outcome.kind === 'database_refused') return outcome.refusal
  if (outcome.kind === 'unsettled') return unsettled(outcome.fault, outcome.detail)
  const { siblings, app, observers, sources, digest, pausedMs, held } = outcome.s0
  const { netns } = primary
  const appNetworks = netns.kind === 'segments' ? netns.endpoints.map(({ network }) => network) : []
  const shared = [...sources.keys()].filter(
    key => (stack.sources.get(key)?.holders.length ?? 0) > 1,
  )
  opaqueFrozen.publish({
    ...{
      by: 1,
      runId,
      siblings: siblings.map(({ live }) => live.name),
      appRootfs: app.rootfs.kind,
    },
    ...{ appMounts: mounts.length, sharedSources: shared.length, pausedMs },
  })
  return { kind: 'frozen', siblings, app, observers, sources, appNetworks, digest, held }
}

/** The run's whole `S_0`. */
export function composeRunS0(
  servers: readonly ClonedServerS0[],
  { siblings, app, observers, sources, appNetworks, digest }: Omit<FrozenOpaque, 'kind' | 'held'>,
): RunS0 {
  const s0StateDigest = stateDigestOf(servers, digest)
  return { servers, observers, siblings, app, sources, appNetworks, s0StateDigest }
}

/** The SQLite files are in the copies that `manifestDigest` covers. */
function stateDigestOf(
  servers: readonly ClonedServerS0[],
  manifestDigest: Sha256Hex | null,
): FrozenStateDigest {
  if (servers.length === 0)
    return { kind: 'opaque_only', manifestDigest: manifestDigest ?? sha256OfParts([]) }
  const sqlDigest = sha256OfParts(servers.map(({ spec, digest }) => [spec.liveId, digest]))
  return manifestDigest === null
    ? { kind: 'sql_only', sqlDigest }
    : { kind: 'sql_and_opaque', sqlDigest, manifestDigest }
}
