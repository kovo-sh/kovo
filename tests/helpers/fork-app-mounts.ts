/** One fork's app mounts end to end, as a run makes them: the closed stack frozen, then the fork's one copy of each source. */
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import type {
  AttachForkVolumeClone,
  AttachMount,
  ForkOwnMount,
  PrimaryUser,
} from '../../src/server/runtime/lab/lab-attach-fork-launch.ts'
import type { ContainerHost } from '../../src/server/runtime/lab/lab-container-processes.ts'
import type { LabForkMountCache } from '../../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { cloneStackSources } from '../../src/server/runtime/lab/lab-fork-opaque-clone.ts'
import { freezeStackS0 } from '../../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import type { FreezeIo } from '../../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import { appOwnMounts } from '../../src/server/runtime/lab/lab-fork-shared-mounts.ts'
import { closeStack } from '../../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { heldMountOf } from '../../src/server/runtime/lab/lab-fork-stack-mounts.ts'
import { SCRIPTED_HOST } from './whole-inspect.ts'
import { clonedOrThrow } from './volume-clone-results.ts'
import { volumeCloneError } from '../../src/server/runtime/lab/lab-fork-volume-clone.ts'

/** No `S_0` came out of the stack: why, as its run would refuse the fork. */
export class StackNotFrozen extends Error {}

export async function freezeAndCloneMounts(
  io: FreezeIo & { readonly exec: DbPlantExecutor },
  input: {
    readonly runId: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly mounts: readonly AttachMount[]
    readonly mountCache: LabForkMountCache
    readonly primaryUser: PrimaryUser
    readonly imageName: string
    /** Where the siblings' processes are read (default: a scripted host). */
    readonly host?: ContainerHost
  },
  /** The `S_0` volumes, then the fork's own. */
  { held, clones }: Readonly<Record<'held' | 'clones', AttachForkVolumeClone[]>>,
  signal: AbortSignal,
): Promise<ForkOwnMount[]> {
  const { runId, primary, primaryUser, imageName: helperImage, mounts, mountCache } = input
  const attested = {
    ...{ runId, primary, mountCache, signal, hostOwnedMounts: [] },
    ...{ serverIds: new Set<string>(), externalBridgePeerIds: new Set<string>() },
  }
  const closure = await closeStack(io.exec, attested)
  if (closure.kind === 'unsettled') throw new StackNotFrozen(`${closure.fault}: ${closure.detail}`)
  const { stack } = closure
  const own = mounts.map(mount => {
    const mounted = heldMountOf(stack.members[0]?.mounts ?? [], mount)
    if (mounted === undefined) throw new Error(`the engine attests no mount at ${mount.target}`)
    return mounted
  })
  const frozen = await freezeStackS0(io, {
    ...{ ...attested, stack, app: { primaryUser, mounts: own }, databases: [], helperImage },
    host: input.host ?? SCRIPTED_HOST,
  })
  if (frozen.kind === 'refused') throw new StackNotFrozen(`${frozen.reason}: ${frozen.detail}`)
  if (frozen.kind === 'database_refused') throw new StackNotFrozen(frozen.refusal.detail)
  if (frozen.kind === 'unsettled') throw volumeCloneError(frozen)
  const { app, sources, held: made } = frozen.s0
  held.push(...made.volumes)
  const fork = { runId, sources, helperImage }
  return appOwnMounts(mounts, app, clonedOrThrow(await cloneStackSources(io, fork, clones, signal)))
}
