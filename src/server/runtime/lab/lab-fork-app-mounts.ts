/**
 * The mounts a fork owns in place of the live primary's writable ones (`layer: runtime`, shared by `lab-fork-router.ts`
 * and `lab-attach-fork.ts`). A unix socket connects through a read-only mount, so a mount the primary can write is never
 * shared, not even `readonly`: the fork launches with its own clone of it, where a copied socket has no listener.
 *
 *   - {@link cloneForkAppMounts}: a named or anonymous volume is copied into a fresh volume at the same target; a host
 *     bind (a directory or one file) is copied under a subpath of a fresh volume (`lab-fork-volume-clone.ts`).
 *   - {@link ownMountFor}: the ONE lookup both launch paths resolve a writable live mount through; a writable mount with
 *     no replacement throws.
 *   - Every clone volume is named in the run's write-ahead record before it exists; {@link reapForkClones} drops them.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { cloneAttachForkVolume, createForkCloneVolume } from './lab-attach-fork-launch.ts'
import { forgetAttachForkArtifact } from './lab-attach-fork-launch.ts'
import type {
  AttachForkVolumeClone,
  AttachForkVolumeIo,
  AttachMount,
} from './lab-attach-fork-launch.ts'
import {
  bindCloneMount,
  copyBindIntoLabVolumeClone,
  removeForkVolume,
} from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'

/** One writable live mount and the `--mount` value a fork launches with instead. */
export interface ForkOwnMount {
  readonly live: AttachMount
  readonly value: string
}

/** Whether two mounts are the same source at the same (normalized) target, whatever their access. */
export function isSameMount(a: AttachMount, b: AttachMount): boolean {
  if (posix.normalize(a.target) !== posix.normalize(b.target)) return false
  if (a.kind === 'volume') return b.kind === 'volume' && a.name === b.name
  return b.kind === 'bind' && a.source === b.source
}

/** The fork's own `--mount` value for writable live mount `live` (throws when nothing replaces it: never shared). */
export function ownMountFor(own: readonly ForkOwnMount[], live: AttachMount): string {
  const found = own.find(o => isSameMount(o.live, live))
  if (found !== undefined) return found.value
  const source = live.kind === 'volume' ? `volume ${live.name}` : `bind ${live.source}`
  throw new Error(`lab fork: writable ${source} at ${live.target} has no per-fork clone`)
}

/** Clones every mount of `writable` for one fork running as `forkUser`, appending each clone volume to `clones`. */
export async function cloneForkAppMounts(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly writable: readonly AttachMount[]
    readonly forkUser: string
    /** The primary's image: a volume clone inherits its ownership of the target. */
    readonly imageName: string
    /** The image whose `cp` copies a host bind (the fork's relay image: always present, whatever the primary ships). */
    readonly bindImage: string
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<ForkOwnMount[]> {
  const { runId, forkUser } = input
  const own: ForkOwnMount[] = []
  for (const live of input.writable) {
    const volumeName = labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex'))
    const into: LabPrimaryVolume = {
      kind: 'volume',
      volumeName,
      volumeNonce: '',
      dataDir: posix.normalize(live.target),
      baselineVolume: null,
      user: forkUser,
    }
    if (live.kind === 'volume') {
      const copy = { runId, imageName: input.imageName, fromVolume: live.name, into }
      await cloneAttachForkVolume(io, copy, clones, signal)
      own.push({ live, value: `type=volume,source=${volumeName},target=${live.target}` })
      continue
    }
    const labels = await createForkCloneVolume(io, { runId, into }, clones, signal)
    const context = 'lab fork bind clone'
    const { bindImage: imageName } = input
    const copy = { volumeName, user: forkUser, source: live.source, imageName, labels, context }
    await copyBindIntoLabVolumeClone(io.docker, copy, signal)
    own.push({ live, value: bindCloneMount(volumeName, live.target) })
  }
  return own
}

/** Remove a gone fork's clone volumes, each through `step` (one failure never keeps the rest). */
export async function reapForkClones(
  io: AttachForkVolumeIo,
  runId: string,
  clones: readonly AttachForkVolumeClone[],
  step: (run: () => Promise<void>) => Promise<void>,
  signal: AbortSignal,
): Promise<void> {
  for (const { volume, created } of clones)
    await step(async () => {
      if (created) await removeForkVolume(io.docker, volume, signal)
      const artifact = { kind: 'volume', name: volume.volumeName } as const
      forgetAttachForkArtifact(io.supervisor, runId, artifact)
    })
}
