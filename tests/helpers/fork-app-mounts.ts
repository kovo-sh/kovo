/** One fork's app mounts end to end, as a run makes them: what `S_0` shares, its copy of the rest, then the fork's clones. */
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import type {
  AttachForkVolumeClone,
  AttachForkVolumeIo,
  AttachMount,
  PrimaryUser,
} from '../../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  cloneFrozenAppMounts,
  copyAppMount,
  splitAppMounts,
} from '../../src/server/runtime/lab/lab-fork-app-mounts.ts'
import type { LabForkMountCache } from '../../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { settleForkSteps } from '../../src/server/runtime/lab/lab-fork-volume-clone.ts'

export async function freezeAndCloneMounts(
  io: AttachForkVolumeIo & { readonly exec: DbPlantExecutor },
  input: {
    readonly runId: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly mounts: readonly AttachMount[]
    readonly mountCache: LabForkMountCache
    readonly forkUser: string
    readonly primaryUser: PrimaryUser
    readonly imageName: string
  },
  /** The `S_0` volumes, then the fork's own. */
  { held, clones }: Readonly<Record<'held' | 'clones', AttachForkVolumeClone[]>>,
  signal: AbortSignal,
) {
  const { runId, forkUser, primaryUser, imageName, mounts } = input
  const { shared, toCopy } = await splitAppMounts(io.exec, { ...input, signal })
  const owned = { runId, user: forkUser, primaryUser, imageName }
  const copies = toCopy.map(mount => copyAppMount(io, owned, mount, held, signal))
  const copied = await settleForkSteps(copies, 'test S_0 mounts', signal)
  const frozen = [...shared, ...copied]
  const fork = { runId, mounts, frozen, forkUser, imageName }
  return cloneFrozenAppMounts(io, fork, clones, signal)
}
