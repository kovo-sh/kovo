/**
 * What a frozen stack copies of the data its members mount (`layer: runtime`), and as whom. {@link planStackMounts} decides
 * it before the pause, {@link copyStackSource} carries one copy out inside it, and {@link stackMountValue} is what a clone
 * then mounts.
 *
 *   - One source is one copy, however many members mount it: a volume is keyed and copied whole ({@link sourceKeyOfMount}),
 *     and each member's own subpath is applied to that copy, so one clone's write is seen by the others as live.
 *   - No clone may open what its live container could not. A copy is made as the unprivileged user its clones run as. A
 *     volume is read as root only when every live container that mounts it ran as uid 0; its clones, unprivileged too, own
 *     the copy. An entry a non-root holder was denied live refuses the stack: root never reads it for them.
 *   - The holders of a copied volume run as one uid, since one user owns the copy. A root container takes the uid of the
 *     non-root ones it shares a volume with; two non-root uids refuse. A volume that is written, or read under several
 *     groups, must also belong to that uid entry by entry (`foreignOwnerOf`): the copy would otherwise hand its
 *     clones another user's entries to write. A volume the primary alone mounts is exempt: images seed theirs as root.
 *   - A read-only host path is copied, never as root. Read by several users, it is copied as a user that is none of them, so
 *     only what everyone may read is copied. A writable one refuses, but for the primary's own, which no other member
 *     mounts: no pause stops a host process writing it.
 *   - A volume nothing on the engine can write is not copied: clones mount it live, read-only.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, isOk } from '../../core/fx/result.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { createForkCloneVolume } from './lab-attach-fork-launch.ts'
import type {
  AttachForkVolumeClone,
  AttachForkVolumeIo,
  AttachMount,
} from './lab-attach-fork-launch.ts'
import { forkUserOf } from './lab-attach-fork-template.ts'
import { canonicalHostPath, sourceKeyOfMount } from './lab-fork-host-paths.ts'
import type { FreezeRefusalReason } from './lab-fork-opaque-sibling.ts'
import { endingItsHelper, foreignOwnerOf } from './lab-fork-opaque-volumes.ts'
import type { VolumeReadInput } from './lab-fork-opaque-volumes.ts'
import { inspectVolume } from './lab-fork-pg-mounts.ts'
import type {
  CanonicalMount,
  ClosedStack,
  ClosedStackMember,
  ForkVolumeName,
  FrozenSource,
  LiveContainerId,
  NonRootUidGid,
  S0VolumeName,
  SourceKey,
} from './lab-fork-stack-closure.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  atVolumeSubpath,
  copyMountIntoLabVolumeClone,
  isMountField,
  mountCloneValue,
} from './lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { copyRootOnlyVolume } from './lab-volume-tar-stream.ts'
import { checkMount } from './sandbox-rule-mounts.ts'

/** The user of a clone whose live container ran as root, and of a copy that belongs to none of its readers. */
const UNPRIVILEGED = '65532:65532' as NonRootUidGid

/** Set by {@link planStackMounts} alone: nothing else may say that a volume can be read as root. */
const PLANNED: unique symbol = Symbol('planned')

type VolumeCopy = Extract<FrozenSource, { readonly kind: 'copied_volume' }>
type BindCopy = Extract<FrozenSource, { readonly kind: 'copied_bind' }>

/** A source to copy once, while everything that writes it is paused. */
export type PlannedCopy =
  | (Pick<VolumeCopy, 'kind' | 'key' | 'liveVolume' | 'ownerUser' | 'allHoldersRoot'> & {
      /** Whether `ownerUser` has to own every entry of the live volume, or the stack is refused. */
      readonly ownerAudit: 'every_entry' | 'none'
      readonly [PLANNED]: true
    })
  | (Pick<BindCopy, 'kind' | 'key' | 'canonicalSource' | 'ownerUser'> & {
      readonly [PLANNED]: true
    })

export type PlannedSource = PlannedCopy | Extract<FrozenSource, { readonly kind: 'writer_free_ro' }>

/** Every planned source but one that nobody writes. */
export const isPlannedCopy = (source: PlannedSource): source is PlannedCopy =>
  source.kind !== 'writer_free_ro'

/** Why a stack's mounts have no copy its clones could own. */
export interface StackMountRefusal {
  readonly kind: 'refused'
  readonly reason: Extract<
    FreezeRefusalReason,
    'sibling_multi_uid' | 'sibling_host_bind_unquiesced' | 'sibling_mount_unsupported'
  >
  readonly detail: string
}

export type StackMountPlan =
  | {
      readonly kind: 'planned'
      readonly sources: ReadonlyMap<SourceKey, PlannedSource>
      /** Who the clone of each member runs as (a server is cloned from a dump and has none here). */
      readonly cloneUsers: ReadonlyMap<LiveContainerId, NonRootUidGid>
    }
  | StackMountRefusal

/** Who a live container's processes run as. */
export interface LiveUser {
  readonly uid: number
  readonly gid: number
}

type Holder = Omit<ClosedStackMember, 'netns' | 'labels'> & { readonly user: LiveUser }

/** One source as the members that need a copy of it mount it. */
interface HeldSource {
  readonly key: SourceKey
  readonly mount: CanonicalMount
  readonly holders: readonly [Holder, ...Holder[]]
  readonly written: boolean
}

const refused = (reason: StackMountRefusal['reason'], detail: string): StackMountRefusal => ({
  ...{ kind: 'refused', reason, detail },
})

const isRoot = ({ user }: Holder): boolean => user.uid === 0
const unprivileged = ({ user }: Holder): NonRootUidGid => forkUserOf(user) as NonRootUidGid
/** Whether only the app itself mounts the source. */
const isPrimaryAlone = ({ holders: [first, ...others] }: HeldSource): boolean =>
  first.role === 'primary' && others.length === 0

/** Every member whose clone gets a copy of what it mounts: a server's is filled from a dump. */
const copiedMembers = (
  { members }: ClosedStack,
  users: ReadonlyMap<LiveContainerId, LiveUser>,
): Holder[] =>
  members.flatMap(({ id, name, role, mounts }) => {
    if (role === 'server') return []
    const user = users.get(id)
    if (user === undefined) throw new Error(`lab stack mounts: nobody read who ${name} runs as`)
    return [{ id, name, role, mounts, user }]
  })

/** Every source `members` mount, in the order they do. */
function heldSources(members: readonly Holder[], { sources }: ClosedStack): HeldSource[] {
  const held = new Map<SourceKey, HeldSource>()
  for (const holder of members)
    for (const mount of holder.mounts) {
      const key = sourceKeyOfMount(mount)
      const seen = held.get(key)
      const written = sources.get(key)?.written ?? true
      if (seen === undefined) held.set(key, { key, mount, holders: [holder], written })
      else if (!seen.holders.includes(holder))
        held.set(key, { ...seen, holders: [...seen.holders, holder] })
    }
  return [...held.values()]
}

/**
 * Who each member's clone runs as, once the holders of every one of `copied` share one uid: a root container takes its
 * neighbour's, over any number of volumes. Two non-root uids that meet are refused.
 */
function solveCloneUsers(
  members: readonly Holder[],
  copied: readonly HeldSource[],
): ReadonlyMap<LiveContainerId, NonRootUidGid> | StackMountRefusal {
  const users = new Map<LiveContainerId, NonRootUidGid>()
  for (const member of members) if (!isRoot(member)) users.set(member.id, unprivileged(member))
  for (let settled = false; !settled;) {
    settled = true
    for (const { holders } of copied) {
      const user = holders.map(({ id }) => users.get(id)).find(known => known !== undefined)
      const open = holders.filter(({ id }) => !users.has(id))
      if (user === undefined || open.length === 0) continue
      for (const { id } of open) users.set(id, user)
      settled = false
    }
  }
  for (const { id } of members) if (!users.has(id)) users.set(id, UNPRIVILEGED)
  for (const { key, holders } of copied) {
    const uids = new Set(holders.map(({ id }) => users.get(id)?.split(':')[0]))
    if (uids.size === 1) continue
    const names = holders.map(({ name, user }) => `${name} (uid ${user.uid})`).join(', ')
    return refused(
      'sibling_multi_uid',
      `${key} is shared by ${names}: no one user can own its copy`,
    )
  }
  return users
}

function planVolumeCopy(
  source: HeldSource,
  liveVolume: string,
  userOf: (holder: Holder) => NonRootUidGid,
): PlannedCopy {
  const { key, holders, written } = source
  const nonRoot = holders.filter(holder => !isRoot(holder))
  const allHoldersRoot = nonRoot.length === 0
  const severalGroups = new Set(nonRoot.map(unprivileged)).size > 1
  const audited = !allHoldersRoot && !isPrimaryAlone(source) && (written || severalGroups)
  return {
    ...{ kind: 'copied_volume', key, liveVolume, allHoldersRoot, [PLANNED]: true },
    ownerUser: userOf(nonRoot[0] ?? holders[0]),
    ownerAudit: audited ? 'every_entry' : 'none',
  }
}

/** Why no helper can copy the host path of `source`, or `null`. */
function bindRefusalOf(source: HeldSource, path: string): StackMountRefusal | null {
  const [{ name }] = source.holders
  if (source.written && !isPrimaryAlone(source))
    return refused(
      'sibling_host_bind_unquiesced',
      `${name} binds host path ${path}, which no container pause stops writes to`,
    )
  const inadmissible = checkMount(`type=bind,source=${path},target=${source.mount.target},readonly`)
  return inadmissible === null
    ? null
    : refused('sibling_host_bind_unquiesced', `${name}: no helper may copy it: ${inadmissible}`)
}

/** A mount no `--mount` value can describe, or `null`. */
function unspeakableMount(members: readonly Holder[]): StackMountRefusal | null {
  for (const { name, mounts } of members)
    for (const mount of mounts) {
      const subpath = mount.kind === 'volume' ? (mount.subpath ?? '') : ''
      if (isMountField(mount.target) && isMountField(subpath)) continue
      const at = JSON.stringify([mount.target, subpath])
      return refused('sibling_mount_unsupported', `${name} has a mount no clone can name: ${at}`)
    }
  return null
}

/**
 * How every source of `stack` reaches its clones, and who those run as, from who each live member runs as (`users`: all
 * but the servers). Decides only; what it cannot know before the pause, {@link copyStackSource} checks. An engine fault
 * rejects.
 */
export async function planStackMounts(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: {
    readonly stack: ClosedStack
    readonly users: ReadonlyMap<LiveContainerId, LiveUser>
    readonly signal: AbortSignal
  },
): Promise<StackMountPlan> {
  const { stack, users, signal } = input
  const members = copiedMembers(stack, users)
  const unspeakable = unspeakableMount(members)
  if (unspeakable !== null) return unspeakable
  /** A stopped container that writes a volume may start again while forks still mount it. */
  const mayBeWritten = new Set(stack.stoppedWriters.flatMap(writer => writer.sources))
  const sources = new Map<SourceKey, PlannedSource>()
  const volumes: { readonly source: HeldSource; readonly name: string }[] = []
  const binds: { readonly source: HeldSource; readonly path: string }[] = []
  for (const source of heldSources(members, stack)) {
    const { key, mount, written } = source
    if (mount.kind === 'bind') {
      const refusal = bindRefusalOf(source, mount.canonicalSource)
      if (refusal !== null) return refusal
      binds.push({ source, path: mount.canonicalSource })
      continue
    }
    const { name } = mount
    const volume = await inspectVolume(exec, name, signal)
    const plain = volume.kind === 'local' && volume.device === 'none'
    if (!plain && !isPrimaryAlone(source))
      return volume.kind === 'local'
        ? refused('sibling_host_bind_unquiesced', `volume ${name} is a host path`)
        : refused('sibling_mount_unsupported', `volume ${name} is not a local volume`)
    if (plain && !written && !mayBeWritten.has(key))
      sources.set(key, { kind: 'writer_free_ro', key, liveVolume: name })
    else volumes.push({ source, name })
  }
  const solved = solveCloneUsers(
    members,
    volumes.map(({ source }) => source),
  )
  if ('kind' in solved) return solved
  const userOf = ({ id }: Holder): NonRootUidGid => solved.get(id) ?? UNPRIVILEGED
  for (const { source, name } of volumes)
    sources.set(source.key, planVolumeCopy(source, name, userOf))
  for (const { source, path } of binds) {
    const [reader = UNPRIVILEGED, ...others] = new Set(source.holders.map(userOf))
    sources.set(source.key, {
      ...{ kind: 'copied_bind', key: source.key, canonicalSource: path, [PLANNED]: true },
      ownerUser: others.length === 0 ? reader : UNPRIVILEGED,
    })
  }
  return { kind: 'planned', sources, cloneUsers: solved }
}

export type StackSourceCopy =
  | { readonly kind: 'copied'; readonly s0Volume: S0VolumeName }
  | StackMountRefusal
  /** The engine made no copy this time. */
  | VolumeCloneFault

/**
 * Copy one planned source into a fresh `S_0` volume its clones' user owns; every container that writes the source is
 * paused. The volume is claimed, and appended to `held`, before it exists: the caller drops it whatever this answers.
 */
export async function copyStackSource(
  io: AttachForkVolumeIo,
  input: VolumeReadInput,
  source: PlannedCopy,
  held: AttachForkVolumeClone[],
): Promise<StackSourceCopy> {
  const { runId, helperImage: imageName, signal } = input
  const { key, ownerUser: user } = source
  if (source.kind === 'copied_volume' && source.ownerAudit === 'every_entry') {
    const audited = { name: source.liveVolume, uid: Number(user.split(':')[0]), user }
    const foreign = await foreignOwnerOf(io, input, audited)
    if (foreign !== null) return refused('sibling_multi_uid', foreign)
  }
  const volumeName = labDataVolumeName(runId, 'opaques0', randomBytes(4).toString('hex'))
  const into = {
    ...({ kind: 'volume', volumeName, volumeNonce: '', baselineVolume: null } as const),
    ...{ dataDir: LAB_MOUNT_CLONE_ROOT, user },
  }
  const made = await createForkCloneVolume(io, { runId, into }, held, signal)
  if (isErr(made)) return made.error
  const from =
    source.kind === 'copied_volume'
      ? `type=volume,source=${source.liveVolume}`
      : `type=bind,source=${source.canonicalSource}`
  const context = `lab stack freeze of ${key}`
  const copy = { volumeName, user, source: from, imageName, labels: made.value, context }
  const copied = { kind: 'copied', s0Volume: volumeName as S0VolumeName } as const
  const byUser = await copyMountIntoLabVolumeClone(endingItsHelper(io.docker), copy, signal)
  if (isOk(byUser)) return copied
  const { because } = byUser.error
  switch (because) {
    case 'engine_failed':
      return byUser.error
    case 'source_denied': {
      if (source.kind === 'copied_bind' || !source.allHoldersRoot)
        return refused('sibling_multi_uid', `${key} holds an entry ${user} may not read`)
      // It ends its own helpers on an abort.
      const from = { ...copy, volume: source.liveVolume }
      const byRoot = await copyRootOnlyVolume(io.docker, from, signal)
      return isErr(byRoot) ? byRoot.error : copied
    }
    default:
      return assertNever(because)
  }
}

/** Mount `live` of the primary as the engine attested it among `held`, or `undefined` when it holds none like it. */
export function heldMountOf(
  held: readonly CanonicalMount[],
  live: AttachMount,
): CanonicalMount | undefined {
  const plain = (path: string): string => posix.join('/', path, '.')
  const target = plain(live.target)
  const isHeld = (mount: CanonicalMount): boolean => {
    if (mount.target !== target || mount.readOnly !== live.readOnly) return false
    if (mount.kind === 'volume') return live.kind === 'volume' && live.name === mount.name
    if (live.kind !== 'bind') return false
    const { canonicalSource, locality } = mount
    const source =
      locality === 'local_realpath' ? canonicalHostPath(live.source) : plain(live.source)
    return source === canonicalSource
  }
  return held.find(isHeld)
}

/** What a clone mounts a source from: the fork's own copy of it, or the live volume nothing can write. */
export type StackMountSource =
  | { readonly kind: 'fork_copy'; readonly volume: ForkVolumeName }
  | Extract<PlannedSource, { readonly kind: 'writer_free_ro' }>

/** The `--mount` value that gives a clone `mount` out of `source`, down to the subpath its live container was given. */
export function stackMountValue(source: StackMountSource, mount: CanonicalMount): string {
  const subpath = mount.kind === 'volume' ? mount.subpath : null
  switch (source.kind) {
    case 'fork_copy': {
      const value = atVolumeSubpath(mountCloneValue(source.volume, mount.target), subpath)
      return mount.readOnly ? `${value},readonly` : value
    }
    case 'writer_free_ro': {
      const value = `type=volume,source=${source.liveVolume},target=${mount.target}`
      return `${atVolumeSubpath(value, subpath)},readonly`
    }
    default:
      return assertNever(source)
  }
}
