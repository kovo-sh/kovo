/**
 * The mounts a fork owns in place of the live primary's (`layer: runtime`, launched by
 * `lab-fork-coordinator.ts`). A unix socket connects through a read-only mount, and any writer (a container, or a host process
 * behind a bind) can create one at any time, so the fork launches with its own clone of each mount, where a copied socket
 * has no listener and a later one never appears.
 *
 *   - The one live mount shared, `readonly`: a named volume the primary holds read-only and no container on the engine
 *     can write (`writerFreeVolumes`, `lab-fork-pg-mounts.ts`). Nothing can serve a socket there, and an unprivileged
 *     copy of it would fail on content only its owner reads (a `0711` / `0400` secrets volume).
 *   - {@link cloneForkAppMounts}: any other named or anonymous volume, or a host bind (a directory or one file), is copied under
 *     a subpath of a fresh volume, on the fork's relay image and owned by the fork user (`lab-fork-volume-clone.ts`): a
 *     root-owned source or a primary image without `cp` clones alike.
 *     A mount the primary holds read-only is `readonly` in the fork too.
 *   - Both launch paths resolve a live mount through `ownMountFor` (`lab-attach-fork-launch.ts`): one with no replacement
 *     throws.
 *   - Every clone volume is named in the run's write-ahead record before it exists; {@link reapForkClones} drops them.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import { createForkCloneVolume } from './lab-attach-fork-launch.ts'
import type {
  AttachForkVolumeClone,
  AttachForkVolumeIo,
  AttachMount,
  ForkOwnMount,
} from './lab-attach-fork-launch.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { writerFreeVolumes } from './lab-fork-pg-mounts.ts'
import { OWN_FORK_ROLES } from './lab-fork-pg-route.ts'
import {
  copyMountIntoLabVolumeClone,
  mountCloneValue,
  removeForkVolume,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'

type LiveVolume = Extract<AttachMount, { readonly kind: 'volume' }>

const sharedVolumeValue = ({ name, target }: LiveVolume): string =>
  `type=volume,source=${name},target=${target},readonly`

/** The live volume `own` shares with the primary, or `null` when it is a clone of its own. */
export const sharedLiveVolumeOf = ({ live, value }: ForkOwnMount): LiveVolume | null =>
  live.kind === 'volume' && value === sharedVolumeValue(live) ? live : null

/**
 * The fork's own replacement of every one of `mounts`, for one fork running as `forkUser`: a writer-free read-only volume
 * as itself, any other mount as a clone, whose volume is appended to `clones`. Every mount is copied at once, each by its
 * own helper; a failure rejects only after every copy ended, so the caller reaps volumes no helper still fills.
 */
export async function cloneForkAppMounts(
  io: AttachForkVolumeIo & { readonly exec: DbPlantExecutor },
  input: {
    readonly runId: string
    /** The live primary holding `mounts`: every other container on the engine is a possible writer. */
    readonly primary: { readonly name: string; readonly id: string }
    readonly mounts: readonly AttachMount[]
    readonly forkUser: string
    /** The image whose `cp` copies every mount (the fork's relay image: always present, whatever the primary ships). */
    readonly bindImage: string
    readonly mountCache: LabForkMountCache
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<ForkOwnMount[]> {
  const { runId, primary, mounts, mountCache, forkUser: user, bindImage: imageName } = input
  const shareable = await writerFreeVolumes(io.exec, {
    ...{ runId, primary, mounts, mountCache, signal },
    ownForkRoles: OWN_FORK_ROLES,
    protectedIds: new Set([primary.id]),
  })
  const ownOf = async (live: AttachMount): Promise<ForkOwnMount> => {
    if (live.kind === 'volume' && live.readOnly && shareable.has(live.name))
      return { live, value: sharedVolumeValue(live) }
    const volumeName = labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex'))
    const into: LabPrimaryVolume = {
      kind: 'volume',
      volumeName,
      volumeNonce: '',
      dataDir: posix.normalize(live.target),
      baselineVolume: null,
      user,
    }
    // Runs up to its first engine call before the next mount starts: `clones` and the run record keep mount order.
    const labels = await createForkCloneVolume(io, { runId, into }, clones, signal)
    const source =
      live.kind === 'volume' ? `type=volume,source=${live.name}` : `type=bind,source=${live.source}`
    const context = `lab fork clone of ${live.target}`
    const copy = { volumeName, user, source, imageName, labels, context }
    await copyMountIntoLabVolumeClone(io.docker, copy, signal)
    const value = mountCloneValue(volumeName, live.target)
    return { live, value: live.readOnly ? `${value},readonly` : value }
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
