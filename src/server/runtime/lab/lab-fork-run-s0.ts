/**
 * One run's frozen `S_0` (`layer: runtime`, made once by `lab-fork-coordinator.ts`): its SQL databases, if it has any, the
 * live siblings no driver asks for a dump, the app's own mounts, and the one digest over all of them. Every fork of the
 * run, a VM clone or an independent boot, is made from this record alone.
 */
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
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
import { splitDatabaseOf } from './lab-fork-shared-mounts.ts'
import type {
  CanonicalMount,
  FrozenSource,
  LiveNetworkId,
  SourceKey,
} from './lab-fork-stack-closure.ts'
import { heldMountOf } from './lab-fork-stack-mounts.ts'
import type { FrozenSqliteS0 } from './lab-fork-sqlite-s0.ts'
import { DEFAULT_LAB_MEMORY_LIMIT, mirrorContainerQuotas } from './lab-runner-boot.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { UnsettledFinding } from './lab-s0-forkability.ts'
import type { LabDbGap } from './lab-db-anchor.ts'
import { sha256OfParts } from './lab-s0-universe.ts'
import type {
  FrozenStateDigest,
  LabForkBackend,
  NonEmptySqlMembers,
  Sha256Hex,
} from './lab-s0-universe.ts'

/** The live databases of cloned servers, beside those left out of every fork. */
export interface LiveSqlMembers {
  readonly live: NonEmptySqlMembers
  readonly gaps: readonly LabDbGap[]
}

/** The SQL part of `S_0`: every live server's frozen volume, the one frozen SQLite file, or no database at all. */
export type SqlS0 =
  | { readonly kind: 'none' }
  | (LiveSqlMembers & {
      readonly kind: 'cloned_server'
      readonly servers: readonly [ClonedServerS0, ...ClonedServerS0[]]
    })
  | { readonly kind: 'sqlite'; readonly s0: FrozenSqliteS0 }

/** What a run's forks are made from. */
export interface RunS0 {
  readonly sql: SqlS0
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
 * One message per freeze that copied siblings or app mounts: `{ by, runId, siblings, appMounts, sharedSources, pausedMs }`
 * (`sharedSources`: the sources several of the app and its siblings mount, each copied once).
 */
const opaqueFrozen = channel('lab.fork.opaque_s0_frozen')

export const serversOf = (sql: SqlS0): readonly ClonedServerS0[] =>
  sql.kind === 'cloned_server' ? sql.servers : []

/** How a fork of `s0` is made. */
export function backendOf({ sql, siblings }: Pick<RunS0, 'sql' | 'siblings'>): LabForkBackend {
  switch (sql.kind) {
    case 'none':
      return 'opaque_s0'
    case 'sqlite':
      return siblings.length > 0 ? 'hybrid_sql_opaque' : 'sqlite_s0'
    case 'cloned_server':
      return siblings.length > 0 ? 'hybrid_sql_opaque' : 'cloned_server'
    default:
      return assertNever(sql)
  }
}

/** What a fork of `s0` may use at most: its app, every database server and every sibling, each at its own limit. */
export function limitEstimateBytes(
  primaryLimit: string,
  { sql, siblings }: Pick<RunS0, 'sql' | 'siblings'>,
  env: NodeJS.ProcessEnv,
): number {
  const beside = siblings.map(({ launch }) =>
    limitBytes(mirrorContainerQuotas(launch.quotas, env).memoryLimit),
  )
  const servers = serversOf(sql).length * limitBytes(DEFAULT_LAB_MEMORY_LIMIT)
  return beside.reduce((sum, bytes) => sum + bytes, limitBytes(primaryLimit) + servers)
}

/** The parts of `S_0` no driver dumped, and what they hold on the engine. */
interface FrozenOpaque extends Pick<RunS0, 'siblings' | 'app' | 'sources' | 'appNetworks'> {
  readonly kind: 'frozen'
  /** `null`: neither a sibling nor a mount was copied. */
  readonly digest: Sha256Hex | null
  readonly held: HeldOpaqueS0
}

/**
 * Freeze the siblings of the closed `stack` and the app's `mounts` as one instant; nothing is paused when there is
 * neither. `replacedMounts` are the app's own that its SQLite fork copies apart.
 */
export async function freezeOpaqueS0(
  io: ForkIo,
  input: Omit<FreezeInput, 'app' | 'host'> & {
    readonly forkUser: string
    readonly primaryUser: PrimaryUser
    readonly mounts: readonly AttachMount[]
    readonly replacedMounts: readonly AttachMount[]
  },
): Promise<FrozenOpaque | UnsettledFinding> {
  const { forkUser, primaryUser, mounts: live, replacedMounts, ...rest } = input
  const { runId, stack } = input
  const [primary, ...others] = stack.members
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
  const split = splitDatabaseOf(stack, replacedMounts)
  if (split !== null) return unsettled('fork_mounts_unattested', split)
  const { netns } = primary
  const appNetworks = netns.kind === 'segments' ? netns.endpoints.map(({ network }) => network) : []
  if (mounts.length === 0 && !others.some(({ role }) => role === 'sibling')) {
    const app = { user: forkUser, mounts }
    const held = { volumes: [], images: [] }
    return {
      ...{ kind: 'frozen', siblings: [], app, sources: new Map(), appNetworks, digest: null, held },
    }
  }
  const outcome = await freezeStackS0(forkVolumeIo(io), {
    ...{ ...rest, app: { primaryUser, mounts }, host: LOCAL_CONTAINER_HOST },
  })
  if (outcome.kind === 'refused')
    return unsettled('s0_freeze_refused', `${outcome.reason}: ${outcome.detail}`)
  const { siblings, app, sources, digest, pausedMs, held } = outcome.s0
  const shared = [...sources.keys()].filter(
    key => (stack.sources.get(key)?.holders.length ?? 0) > 1,
  )
  if (digest !== null)
    opaqueFrozen.publish({
      ...{ by: 1, runId, siblings: siblings.map(({ live }) => live.name) },
      ...{ appMounts: mounts.length, sharedSources: shared.length, pausedMs },
    })
  return { kind: 'frozen', siblings, app, sources, appNetworks, digest, held }
}

/** The run's whole `S_0`. */
export function composeRunS0(
  sql: SqlS0,
  { siblings, app, sources, appNetworks, digest }: Omit<FrozenOpaque, 'kind' | 'held'>,
): RunS0 {
  return { sql, siblings, app, sources, appNetworks, s0StateDigest: stateDigestOf(sql, digest) }
}

function stateDigestOf(sql: SqlS0, manifestDigest: Sha256Hex | null): FrozenStateDigest {
  if (sql.kind === 'none')
    return { kind: 'opaque_only', manifestDigest: manifestDigest ?? sha256OfParts([]) }
  const sqlDigest = sqlDigestOf(sql)
  return manifestDigest === null
    ? { kind: 'sql_only', sqlDigest }
    : { kind: 'sql_and_opaque', sqlDigest, manifestDigest }
}

function sqlDigestOf(sql: Exclude<SqlS0, { readonly kind: 'none' }>): Sha256Hex {
  switch (sql.kind) {
    case 'cloned_server':
      return sha256OfParts(sql.servers.map(({ spec, digest }) => [spec.liveId, digest]))
    case 'sqlite':
      return sha256OfParts([sql.s0.live.file, sql.s0.digest])
    default:
      return assertNever(sql)
  }
}
