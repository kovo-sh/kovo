/**
 * The mounts a fork owns in place of the live primary's (`layer: runtime`, shared by `lab-fork-router.ts` and
 * `lab-attach-fork.ts`). A unix socket connects through a read-only mount, and a host process can create one at any time,
 * so no live mount is ever shared, not even `readonly`: the fork launches with its own clone of each, where a copied
 * socket has no listener and a later one never appears.
 *
 *   - {@link cloneForkAppMounts}: a named or anonymous volume, or a host bind (a directory or one file), is copied under
 *     a subpath of a fresh volume, on the fork's relay image and owned by the fork user (`lab-fork-volume-clone.ts`): a
 *     root-owned source or a primary image without `cp` clones alike.
 *     A mount the primary holds read-only is `readonly` in the fork too.
 *   - Both launch paths resolve a live mount through `ownMountFor` (`lab-attach-fork-launch.ts`): one with no replacement
 *     throws.
 *   - Every clone volume is named in the run's write-ahead record before it exists; {@link reapForkClones} drops them.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { createForkCloneVolume, forgetAttachForkArtifact } from './lab-attach-fork-launch.ts'
import type {
  AttachForkVolumeClone,
  AttachForkVolumeIo,
  AttachMount,
  ForkOwnMount,
} from './lab-attach-fork-launch.ts'
import {
  copyMountIntoLabVolumeClone,
  mountCloneValue,
  removeForkVolume,
} from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'

/** Clones every one of `mounts` for one fork running as `forkUser`, appending each clone volume to `clones`. */
export async function cloneForkAppMounts(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly mounts: readonly AttachMount[]
    readonly forkUser: string
    /** The image whose `cp` copies every mount (the fork's relay image: always present, whatever the primary ships). */
    readonly bindImage: string
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<ForkOwnMount[]> {
  const { runId, forkUser: user, bindImage: imageName } = input
  const own: ForkOwnMount[] = []
  for (const live of input.mounts) {
    const volumeName = labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex'))
    const into: LabPrimaryVolume = {
      kind: 'volume',
      volumeName,
      volumeNonce: '',
      dataDir: posix.normalize(live.target),
      baselineVolume: null,
      user,
    }
    const labels = await createForkCloneVolume(io, { runId, into }, clones, signal)
    const source =
      live.kind === 'volume' ? `type=volume,source=${live.name}` : `type=bind,source=${live.source}`
    const context = `lab fork clone of ${live.target}`
    const copy = { volumeName, user, source, imageName, labels, context }
    await copyMountIntoLabVolumeClone(io.docker, copy, signal)
    const value = mountCloneValue(volumeName, live.target)
    own.push({ live, value: live.readOnly ? `${value},readonly` : value })
  }
  return own
}

/**
 * Remove a gone fork's clone volumes, each through `step` (one failure never keeps the rest). Every named one is
 * removed, also when its `volume create` rejected: an abort can land after the engine made it.
 */
export async function reapForkClones(
  io: AttachForkVolumeIo,
  runId: string,
  clones: readonly AttachForkVolumeClone[],
  step: (run: () => Promise<void>) => Promise<void>,
  signal: AbortSignal,
): Promise<void> {
  for (const { volume } of clones)
    await step(async () => {
      await removeForkVolume(io.docker, volume, signal)
      const artifact = { kind: 'volume', name: volume.volumeName } as const
      forgetAttachForkArtifact(io.supervisor, runId, artifact)
    })
}
