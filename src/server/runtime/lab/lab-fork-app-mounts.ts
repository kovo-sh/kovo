/**
 * The mounts a fork owns in place of the live primary's (`layer: runtime`, launched by
 * `lab-fork-coordinator.ts`). A unix socket connects through a read-only mount, and any writer (a container, or a host process
 * behind a bind) can create one at any time, so the fork launches with its own clone of each mount, where a copied socket
 * has no listener and a later one never appears.
 *
 *   - The one live mount shared, `readonly`: a named volume the primary holds read-only and no container on the engine
 *     can write (`writerFreeVolumes`, `lab-fork-pg-mounts.ts`). Nothing can serve a socket there, and an unprivileged
 *     copy of it would fail on content only its owner reads (a `0711` / `0400` secrets volume).
 *   - Any other named or anonymous volume, or a host bind (a directory or one file), is copied into `S_0` once per run
 *     ({@link copyAppMount}, while the primary is paused: `lab-fork-opaque-sibling.ts`), and every fork clones that copy
 *     ({@link cloneFrozenAppMounts}): all forks of a run start from the same bytes, whatever the live app wrote since.
 *     Both copies are made on the fork's relay image, under a subpath of a fresh volume owned by the fork user
 *     (`lab-fork-volume-clone.ts`), so a root-owned source or a primary image without `cp` clones alike. A mount the
 *     primary holds read-only is `readonly` in the fork too.
 *     A root primary reads its own `0600` entries of a named volume, which the fork user's copy is denied: that volume
 *     is copied through a read-only root reader (`copyRootOnlyVolume`). A non-root primary may not read them either, so
 *     its copy still fails, and a host bind is never read as root.
 *   - Both launch paths resolve a live mount through `ownMountFor` (`lab-attach-fork-launch.ts`): one with no replacement
 *     throws.
 *   - Every volume is named in the run's write-ahead record before it exists; {@link reapForkClones} drops them.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { createForkCloneVolume, isSameMount } from './lab-attach-fork-launch.ts'
import type {
  AttachForkVolumeClone,
  AttachForkVolumeIo,
  AttachMount,
  ForkOwnMount,
  PrimaryUser,
} from './lab-attach-fork-launch.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { endingItsHelper } from './lab-fork-opaque-volumes.ts'
import { writerFreeVolumes } from './lab-fork-pg-mounts.ts'
import { OWN_FORK_ROLES } from './lab-fork-pg-route.ts'
import {
  LAB_MOUNT_CLONE_SUBPATH,
  copyMountIntoLabVolumeClone,
  isCloneSourceDenied,
  mountCloneValue,
  removeForkVolume,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import { copyRootOnlyVolume } from './lab-volume-tar-stream.ts'

type LiveVolume = Extract<AttachMount, { readonly kind: 'volume' }>

/** One mount of the primary as `S_0` holds it: copied into a volume, or live, because nothing can write it. */
export type FrozenAppMount =
  | { readonly kind: 'copied'; readonly live: AttachMount; readonly volume: string }
  | { readonly kind: 'shared'; readonly live: LiveVolume }

/** The primary's `mounts` in two: the volumes every fork shares with it, and the mounts `S_0` needs a copy of. */
export async function splitAppMounts(
  exec: DbPlantExecutor,
  input: {
    readonly runId: string
    /** The live primary holding `mounts`: every other container on the engine is a possible writer. */
    readonly primary: { readonly name: string; readonly id: string }
    readonly mounts: readonly AttachMount[]
    readonly mountCache: LabForkMountCache
    readonly signal: AbortSignal
  },
): Promise<{
  readonly shared: readonly Extract<FrozenAppMount, { readonly kind: 'shared' }>[]
  readonly toCopy: readonly AttachMount[]
}> {
  const { mounts, primary } = input
  const free = await writerFreeVolumes(exec, {
    ...input,
    ownForkRoles: OWN_FORK_ROLES,
    protectedIds: new Set([primary.id]),
  })
  const isShared = (m: AttachMount): m is LiveVolume =>
    m.kind === 'volume' && m.readOnly && free.has(m.name)
  return {
    shared: mounts.filter(isShared).map(live => ({ kind: 'shared', live })),
    toCopy: mounts.filter(mount => !isShared(mount)),
  }
}

/** What becomes of a source its new owner may not read: refused, or a root primary's named volume, read as root. */
type DeniedSource =
  | { readonly kind: 'refused' }
  | { readonly kind: 'read_as_root'; readonly volume: string }

/** Copy the mount `source` into a fresh `purpose` volume that `user` owns, appended to `clones`; answers its name. */
async function copyIntoFreshVolume(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly purpose: 'fork' | 'apps0'
    /** Its `type=...,source=...`. */
    readonly source: string
    readonly target: string
    readonly user: string
    readonly imageName: string
    readonly denied: DeniedSource
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<string> {
  const { runId, purpose, source, target, user, imageName, denied } = input
  const volumeName = labDataVolumeName(runId, purpose, randomBytes(4).toString('hex'))
  const into: LabPrimaryVolume = {
    kind: 'volume',
    ...{ volumeName, volumeNonce: '', baselineVolume: null },
    ...{ dataDir: posix.normalize(target), user },
  }
  // Runs up to its first engine call before the next mount starts: `clones` and the run record keep mount order.
  const labels = await createForkCloneVolume(io, { runId, into }, clones, signal)
  const context = `lab fork clone of ${target}`
  const copy = { volumeName, user, source, imageName, labels, context }
  try {
    await copyMountIntoLabVolumeClone(io.docker, copy, signal)
  } catch (err) {
    if (denied.kind === 'refused' || !isCloneSourceDenied(err)) throw err
    await copyRootOnlyVolume(io.docker, { ...copy, volume: denied.volume }, signal)
  }
  return volumeName
}

/** Copy one live mount of the paused primary into its `S_0` volume. */
export async function copyAppMount(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly user: string
    /** Who the live primary runs as: root reads entries `user` may not. */
    readonly primaryUser: PrimaryUser
    readonly imageName: string
  },
  live: AttachMount,
  held: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<Extract<FrozenAppMount, { readonly kind: 'copied' }>> {
  const source =
    live.kind === 'volume' ? `type=volume,source=${live.name}` : `type=bind,source=${live.source}`
  const { primaryUser, ...owned } = input
  const denied: DeniedSource =
    live.kind === 'volume' && primaryUser.kind === 'root'
      ? { kind: 'read_as_root', volume: live.name }
      : { kind: 'refused' }
  const into = { ...owned, purpose: 'apps0', source, target: live.target, denied } as const
  // Its helper is gone before the primary runs again.
  const ending = { ...io, docker: endingItsHelper(io.docker) }
  return { kind: 'copied', live, volume: await copyIntoFreshVolume(ending, into, held, signal) }
}

/** The `S_0` of the primary's mount `live`, or `undefined` when it held none like it at the freeze. */
export const frozenMountOf = (
  frozen: readonly FrozenAppMount[],
  live: AttachMount,
): FrozenAppMount | undefined =>
  frozen.find(mount => isSameMount(mount.live, live) && mount.live.readOnly === live.readOnly)

/** What a fork mounts at `live` once the copy of it is in `volume`. */
export const ownMountIn = (volume: string, live: AttachMount): ForkOwnMount => {
  const value = mountCloneValue(volume, live.target)
  return { live, value: live.readOnly ? `${value},readonly` : value }
}

/**
 * One fork's own replacement of every one of `mounts`: a volume nothing can write as itself, any other mount as a clone
 * of its `S_0` copy, whose volume is appended to `clones`. All are copied at once, each by its own helper; a failure
 * rejects only after every copy ended, so the caller reaps volumes no helper still fills.
 */
export async function cloneFrozenAppMounts(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly mounts: readonly AttachMount[]
    readonly frozen: readonly FrozenAppMount[]
    readonly forkUser: string
    /** The image whose `cp` copies every mount (the fork's relay image: always present, whatever the primary ships). */
    readonly imageName: string
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<ForkOwnMount[]> {
  const { runId, mounts, frozen, forkUser: user, imageName } = input
  const ownOf = async (live: AttachMount): Promise<ForkOwnMount> => {
    const s0 = frozenMountOf(frozen, live)
    if (s0 === undefined) throw new Error(`lab fork: S_0 holds no mount at ${live.target}`)
    switch (s0.kind) {
      case 'shared':
        return {
          live,
          value: `type=volume,source=${s0.live.name},target=${live.target},readonly`,
        }
      case 'copied': {
        const source = `type=volume,source=${s0.volume},volume-subpath=${LAB_MOUNT_CLONE_SUBPATH}`
        const into = {
          runId,
          purpose: 'fork',
          source,
          target: live.target,
          user,
          imageName,
          denied: { kind: 'refused' },
        } as const
        return ownMountIn(await copyIntoFreshVolume(io, into, clones, signal), live)
      }
      default:
        return assertNever(s0)
    }
  }
  return settleForkSteps(mounts.map(ownOf), 'lab fork app mount clones', signal)
}

/**
 * Remove a gone fork's clone volumes side by side, each through `step` (one failure never keeps the rest). Every named one is
 * removed, also when its `volume create` rejected: an abort can land after the engine made it. A removed one leaves
 * `clones`, so a retry sees only what is left.
 */
export async function reapForkClones(
  io: AttachForkVolumeIo,
  runId: string,
  clones: AttachForkVolumeClone[],
  step: (run: () => Promise<void>) => Promise<void>,
  signal: AbortSignal,
): Promise<void> {
  const reap = (clone: AttachForkVolumeClone): Promise<void> =>
    step(async () => {
      const { volumeName } = clone.volume
      await removeForkVolume(io.docker, clone.volume, signal)
      const artifact = { kind: 'volume', name: volumeName, scope: 'fork' } as const
      io.supervisor.releaseArtifact(runId, artifact, 'removed')
      clones.splice(clones.indexOf(clone), 1)
    })
  await settleForkSteps(clones.map(reap), 'lab fork clone volume removals', signal)
}
