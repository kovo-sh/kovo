/**
 * The databases of a frozen stack and their places in a fork (`layer: runtime`): any mix of SQL servers and SQLite files, in
 * the primary or beside it. Nothing here reads or changes a connection setting of the app: every clone keeps its env, and
 * finds each database where its live container did.
 *
 *   - {@link planPhysicalObservers} names each database once, before the freeze. A SQLite file is known by where its bytes
 *     are ({@link PhysicalDbObserver} `physicalKey`): two containers that mount one volume hold one database, under
 *     whatever paths. The freeze copies volumes in any case; it has to commit the root file system of the primary only when
 *     a database is in it, since a commit also carries stale files (a PID file, say) into every fork.
 *   - It refuses a file no fork gets a true copy of: one in memory (`sqlite_tmpfs_unshareable`), one in the root file system of
 *     a container that runs as root (`sqlite_root_owned`: its clone does not), one on a host path a container may write, one
 *     whose journals lie elsewhere, and one whose app turned the journal on disk off.
 *   - {@link checkFrozenSqlite} has SQLite look over the frozen copies, once per run. {@link rebindForkSql} names the same
 *     databases in the containers of one fork, with none left out.
 *
 * A path is compared as discovery names it: one that leads through a symlink of the app counts as a file of its own.
 */
import { posix } from 'node:path'
import { SQLITE_SIDE_FILES, sqliteCheckOf } from '../lab-copy-gate/databases.ts'
import { namesUnsafeJournal } from '../lab-copy-gate/sqlite-files.ts'
import type { DbConnection } from './db-plant.ts'
import type { PrimaryUser } from './lab-attach-fork-launch.ts'
import type { ContainerLaunchSpec } from './lab-attach-fork-template.ts'
import { isClonedServerEngine } from './lab-fork-cloned-server-contracts.ts'
import { covers } from './lab-fork-pg-mounts.ts'
import { sourceKeyOfMount } from './lab-fork-host-paths.ts'
import type {
  CanonicalMount,
  ClosedStack,
  ClosedStackMember,
  LiveContainerId,
  PhysicalDbObserver,
} from './lab-fork-stack-closure.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { StandingRefusal, UnsettledFinding } from './lab-s0-forkability.ts'
import { forkSqlStateOf } from './lab-s0-universe.ts'
import type { ForkSqlState } from './lab-s0-universe.ts'

export type SqliteObserver = Extract<PhysicalDbObserver, { readonly kind: 'sqlite' }>

/** What a member was started with, as far as it decides about a SQLite file in it. */
export interface DbHolderLaunch {
  readonly launch: Pick<ContainerLaunchSpec, 'env' | 'entrypoint' | 'cmd' | 'tmpfs'>
  readonly user: PrimaryUser
}

/** A refusal the target's own setup proves; `standingOnPrimary` attests it (`lab-s0-forkability.ts`). */
export interface StandingDbRefusal {
  readonly kind: 'refused'
  readonly refusal: Extract<StandingRefusal, { readonly proof: 'primary' }> & {
    readonly reason: 'sqlite_tmpfs_unshareable' | 'sqlite_root_owned'
  }
  readonly detail: string
}
type DbRefusal = StandingDbRefusal | UnsettledFinding

export type PhysicalDbPlan =
  | {
      readonly kind: 'planned'
      readonly observers: readonly PhysicalDbObserver[]
      /** `commit` only when a SQLite database is in the root file system of the primary. */
      readonly primaryRootfs: 'commit' | 'keep_image'
    }
  | DbRefusal

const standing = (
  reason: StandingDbRefusal['refusal']['reason'],
  detail: string,
): StandingDbRefusal => ({ kind: 'refused', refusal: { proof: 'primary', reason }, detail })

/** Where a container keeps a file: on the deepest thing mounted over it, else in its own root file system. */
type Place =
  | { readonly kind: 'memory' }
  | { readonly kind: 'rootfs' }
  | { readonly kind: 'mounted'; readonly mount: CanonicalMount }

/** The engine mounts it in memory in every container, and `/dev/shm` below it. */
const DEVICES = '/dev'

/** The deepest of `mounts` over `file`, or `null`: it is in the root file system, or in memory. */
export function mountOver(mounts: readonly CanonicalMount[], file: string): CanonicalMount | null {
  let deepest: CanonicalMount | null = null
  for (const mount of mounts)
    if (covers(mount.target, file) && mount.target.length > (deepest?.target.length ?? 0))
      deepest = mount
  return deepest
}

function placeOf(file: string, { mounts }: ClosedStackMember, { launch }: DbHolderLaunch): Place {
  const memory = [DEVICES, ...launch.tmpfs.map(({ target }) => posix.resolve(target))]
  const mount = mountOver(mounts, file)
  const place: Place = mount === null ? { kind: 'rootfs' } : { kind: 'mounted', mount }
  const depth = mount?.target.length ?? 0
  // Of a mount and a tmpfs at one path the engine shows one, and no document says which: the tmpfs counts.
  return memory.some(target => covers(target, file) && target.length >= depth)
    ? { kind: 'memory' }
    : place
}

/** The key of what a mount shows at its target: its source, and the subpath of it. */
const rootKeyOf = (mount: CanonicalMount): string =>
  posix.join(sourceKeyOfMount(mount), mount.kind === 'volume' ? (mount.subpath ?? '') : '')

/** Whether a mount of `root` shows the file `key`. */
const holdsKey = (root: string, key: string): boolean =>
  key === root || key.startsWith(root.endsWith('/') ? root : `${root}/`)

/** Whether both are one place: the same mount, or the root file system. */
const samePlace = (a: Place, b: Place): boolean =>
  a.kind === 'mounted' ? b.kind === 'mounted' && a.mount === b.mount : a.kind === b.kind

/** Whether the settings of a member turn off the journal that makes a paused SQLite file safe to copy. */
const writesUnsafely = ({ launch: { env, entrypoint, cmd } }: DbHolderLaunch): boolean =>
  namesUnsafeJournal({
    env: new Map(Object.entries(env)),
    config: {
      Entrypoint: entrypoint.kind === 'argv' ? [entrypoint.head, ...entrypoint.args] : [],
      Cmd: cmd,
    },
  })

/** One SQLite file as one member finds it. */
interface FoundSqlite {
  readonly kind: 'found'
  readonly observer: SqliteObserver
  readonly place: Exclude<Place, { readonly kind: 'memory' }>
}

function findSqlite(
  live: SqliteObserver['live'],
  owner: ClosedStackMember,
  { members }: ClosedStack,
  launchOf: (member: ClosedStackMember) => DbHolderLaunch,
): FoundSqlite | DbRefusal {
  const { id: ownerId, name } = owner
  const mounts = (detail: string) => unsettled('fork_mounts_unattested', detail)
  if (!posix.isAbsolute(live.file)) return mounts(`${name}: ${live.file} is no absolute path`)
  const file = posix.normalize(live.file)
  const at = `SQLite file ${file} of ${name}`
  const launch = launchOf(owner)
  const place = placeOf(file, owner, launch)
  if (place.kind === 'memory') return standing('sqlite_tmpfs_unshareable', `${at} is in memory`)
  if (place.kind === 'rootfs' && launch.user.kind === 'root')
    return standing('sqlite_root_owned', `${at} is in the root file system of a root container`)

  // Behind a read-only mount SQLite leaves no journal of its own.
  if (place.kind === 'rootfs' || !place.mount.readOnly)
    for (const side of SQLITE_SIDE_FILES) {
      const beside = placeOf(`${file}${side}`, owner, launch)
      if (beside.kind === 'memory')
        return standing('sqlite_tmpfs_unshareable', `${at} keeps its ${side} file in memory`)
      if (!samePlace(place, beside)) return mounts(`${at} keeps its ${side} file on another mount`)
    }

  const physicalKey =
    place.kind === 'rootfs'
      ? posix.join(ownerId, file)
      : posix.join(rootKeyOf(place.mount), posix.relative(place.mount.target, file))
  const writers = members.filter(member =>
    member.mounts.some(mount => !mount.readOnly && holdsKey(rootKeyOf(mount), physicalKey)),
  )
  const [writer] = writers
  if (place.kind === 'mounted' && place.mount.kind === 'bind' && writer !== undefined)
    return mounts(`${at} is on a host path ${writer.name} may write`)
  const unsafe = (place.kind === 'rootfs' ? [owner] : writers).find(member =>
    writesUnsafely(launchOf(member)),
  )
  if (unsafe !== undefined)
    return unsettled(
      's0_freeze_refused',
      `${at}: ${unsafe.name} turns the SQLite journal on disk off, so no moment is safe to copy it`,
    )
  return { kind: 'found', place, observer: { kind: 'sqlite', live, ownerId, physicalKey } }
}

/** Whether a file is better read through `a` than through `b`: SQLite may need to write beside a file even to read it. */
const readsBetter = (a: FoundSqlite, b: FoundSqlite): boolean => {
  const isReadOnly = ({ place }: FoundSqlite) => place.kind === 'mounted' && place.mount.readOnly
  return !isReadOnly(a) && isReadOnly(b)
}

/**
 * Every database among `databases` once, or why no fork can have them all. Of the containers that hold one SQLite file, it is
 * read through the first that may write it, the primary before any other.
 */
export function planPhysicalObservers(input: {
  readonly stack: ClosedStack
  /** Every database discovered in the stack; its container by id or by name. */
  readonly databases: readonly DbConnection[]
  readonly holders: ReadonlyMap<LiveContainerId, DbHolderLaunch>
}): PhysicalDbPlan {
  const { stack, databases, holders } = input
  const { members } = stack
  const launchOf = ({ id, name }: ClosedStackMember): DbHolderLaunch => {
    const launch = holders.get(id)
    if (launch === undefined) throw new Error(`lab fork: nobody read how ${name} was started`)
    return launch
  }
  const servers = new Map<string, PhysicalDbObserver>()
  const files: { readonly rank: number; readonly found: FoundSqlite }[] = []
  for (const live of databases) {
    const rank = members.findIndex(({ id, name }) => [id, name].includes(live.container))
    const holder = members[rank]
    if (holder === undefined || (holder.role === 'server') !== isClonedServerEngine(live))
      return unsettled(
        'fork_peers_unattested',
        `no fork clones ${live.container} with its ${live.engine} database`,
      )
    if (isClonedServerEngine(live)) {
      const key = JSON.stringify([holder.id, live.database])
      if (!servers.has(key)) servers.set(key, { kind: 'server', live, serverId: holder.id })
      continue
    }
    const found = findSqlite(live, holder, stack, launchOf)
    if (found.kind !== 'found') return found
    files.push({ rank, found })
  }
  const sqlite = new Map<string, FoundSqlite>()
  for (const { found } of files.sort((a, b) => a.rank - b.rank)) {
    const { physicalKey } = found.observer
    const known = sqlite.get(physicalKey)
    if (known === undefined || readsBetter(found, known)) sqlite.set(physicalKey, found)
  }
  const inPrimary = [...sqlite.values()].some(
    ({ place, observer }) => place.kind === 'rootfs' && observer.ownerId === members[0]?.id,
  )
  return {
    kind: 'planned',
    observers: [...servers.values(), ...[...sqlite.values()].map(({ observer }) => observer)],
    primaryRootfs: inPrimary ? 'commit' : 'keep_image',
  }
}

/** A frozen SQLite file, copied with its journals into a container where no code of the target runs. */
export interface SqliteReaderCopy {
  readonly observer: SqliteObserver
  readonly reader: string
  readonly file: string
}

/**
 * What SQLite says of the frozen copies. One it calls damaged refuses the freeze. `notChecked`: those it could not look at
 * whole, for want of something only the app has (`SqliteCheck`); it found nothing wrong in the rest.
 */
export async function checkFrozenSqlite(
  engine: Parameters<typeof sqliteCheckOf>[0],
  copies: readonly SqliteReaderCopy[],
  signal: AbortSignal,
): Promise<
  { readonly kind: 'checked'; readonly notChecked: readonly SqliteObserver[] } | UnsettledFinding
> {
  const notChecked: SqliteObserver[] = []
  for (const { observer, reader, file } of copies) {
    const said = await sqliteCheckOf(engine, reader, file, signal)
    if (said === 'damaged')
      return unsettled('s0_freeze_refused', `the copy of ${observer.live.file} is damaged`)
    if (said === 'not_checked') notChecked.push(observer)
  }
  return { kind: 'checked', notChecked }
}

/** The databases of one fork, in the order of `observers`: each where it was, in the clone of the container that held it. */
export function rebindForkSql(
  observers: readonly PhysicalDbObserver[],
  clones: ReadonlyMap<LiveContainerId, string>,
): ForkSqlState {
  const connections = observers.map((observer): DbConnection => {
    const holder = observer.kind === 'server' ? observer.serverId : observer.ownerId
    const container = clones.get(holder)
    if (container === undefined)
      throw new Error(`lab fork: no clone runs of ${observer.live.container}`)
    return { ...observer.live, container }
  })
  return forkSqlStateOf(connections, [])
}
