/**
 * The snapshot a kept explore fork's cloned mounts go back to (`layer: runtime`, a store of `lab-fork-warm-pod.ts`). A
 * fork's clone of a primary's volume or bind is its own, but no database reset restores the files its app writes there.
 *
 *   - Taken once, before the fork's first explore round reaches it: the mounts as its app booted on them, copied into one
 *     more volume of the fork that its app never mounts. A proof fork, or one no round may keep, takes none.
 *   - After every round, whatever its method, each mount is read whole against that snapshot and put back in place
 *     (`lab-fork-mount-snapshot-script.ts`). A mount that cannot be put back, or no snapshot, rejects: the fork goes cold.
 *   - The helper runs like every clone helper (`lab-fork-volume-clone.ts`): the relay image, as the fork's user, no
 *     network, no capability, a read-only rootfs. A reset mounts the snapshot `readonly`.
 *   - Both end with the fork: its teardown waits until no helper holds a volume it is about to remove.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { z } from 'zod'
import { createForkCloneVolume } from './lab-attach-fork-launch.ts'
import type { AttachForkVolumeClone, AttachForkVolumeIo } from './lab-attach-fork-launch.ts'
import { hold } from './lab-fork-lifetime.ts'
import { MOUNT_SNAPSHOT_SCRIPT } from './lab-fork-mount-snapshot-script.ts'
import type { MountSnapshotAnswer, MountSnapshotSpec } from './lab-fork-mount-snapshot-script.ts'
import type { ForkLifetime } from './lab-fork-pool-types.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  LAB_MOUNT_CLONE_SUBPATH,
  LAB_VOLUME_CLONE_TIMEOUT_MS,
  labVolumeCloneLabels,
  removeCloneHelper,
} from './lab-fork-volume-clone.ts'
import type { WarmPodResetPort, WarmPodSidecar } from './lab-fork-warm-pod.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { assertSafeLabImageReference, LAB_LABELS } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** One writable clone of a primary's mount, and where its content sits in the clone volume. */
export interface ClonedForkMount {
  readonly target: string
  readonly volumeName: string
  readonly content:
    | { readonly kind: 'subpath' }
    /** The SQLite data volume, mounted whole; its live file (absolute, in-container) has a reset of its own. */
    | { readonly kind: 'sqlite_volume'; readonly liveFile: string }
}

type ClonedMountsSidecar = Extract<WarmPodSidecar, { readonly kind: 'cloned_mounts' }>

const LIVE_ROOT = '/kovo-live'

const answerSchema: z.ZodType<MountSnapshotAnswer> = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('done') }),
  z.object({ kind: z.literal('refused'), reason: z.string() }),
])

function specOf(mounts: readonly ClonedForkMount[]): MountSnapshotSpec {
  return {
    store: LAB_MOUNT_CLONE_ROOT,
    mounts: mounts.map(({ target, content }, i) => {
      const root = `${LIVE_ROOT}/${i}`
      if (content.kind === 'subpath')
        return { live: `${root}/${LAB_MOUNT_CLONE_SUBPATH}`, except: [] }
      const file = `/${posix.relative(target, content.liveFile)}`
      return { live: root, except: [file, `${file}-wal`, `${file}-shm`, `${file}-journal`] }
    }),
  }
}

/** The snapshot store of one fork's writable `mounts`; its volume joins `clones`, which the fork's teardown removes. */
export function openForkMountSnapshot(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly imageName: string
    readonly user: string
    readonly mounts: readonly ClonedForkMount[]
    readonly clones: AttachForkVolumeClone[]
    readonly lifetime: ForkLifetime
  },
): ClonedMountsSidecar {
  const { runId, user, mounts, clones, lifetime } = input
  const volumeName = labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex'))
  const spec = JSON.stringify(specOf(mounts))
  const inflight = new Set<Promise<void>>()
  lifetime.onBeforeTeardown(async () => void (await Promise.all(inflight)))

  const helper = async (mode: 'snapshot' | 'reset', signal: AbortSignal): Promise<void> => {
    const labels = labVolumeCloneLabels(runId, {
      [LAB_LABELS.role]: 'fork',
      ...io.supervisor.ownerExtraLabels(),
    })
    const name = `kovo-lab-mountsnap-${volumeName}`
    const store = `type=volume,source=${volumeName},target=${LAB_MOUNT_CLONE_ROOT}`
    const access = mode === 'snapshot' ? ',readonly' : ''
    const argv = [
      ...['run', '--rm', '--pull=never', '--name', name, '--network', 'none', '--user', user],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', ...labels],
      ...['--entrypoint', 'node'],
      ...['--mount', mode === 'snapshot' ? store : `${store},readonly`],
      ...mounts.flatMap((m, i) => [
        '--mount',
        `type=volume,source=${m.volumeName},target=${LIVE_ROOT}/${i}${access}`,
      ]),
      ...['--', assertSafeLabImageReference(input.imageName, 'lab fork mount snapshot')],
      ...['-e', MOUNT_SNAPSHOT_SCRIPT, mode, spec],
    ]
    assertSandboxRuleArgv(argv, 'lab')
    const bound = AbortSignal.any([signal, AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS)])
    let out: string
    try {
      out = await io.docker(argv, bound)
    } catch (error) {
      // A cut-off CLI leaves its container running: only its removal releases the volumes.
      if (bound.aborted) await removeCloneHelper(io.docker, name, error)
      throw error
    }
    const answer = answerSchema.parse(JSON.parse(out))
    if (answer.kind === 'refused') throw new Error(`lab fork mount ${mode}: ${answer.reason}`)
  }

  const whileAlive = async (
    signal: AbortSignal,
    work: (bound: AbortSignal) => Promise<void>,
  ): Promise<void> => {
    const bound = AbortSignal.any([signal, lifetime.signal])
    bound.throwIfAborted()
    const running = work(bound)
    hold(inflight, running)
    return running
  }

  return {
    kind: 'cloned_mounts',
    targets: mounts.map(m => m.target),
    takeSnapshot: signal =>
      whileAlive(signal, async bound => {
        const into = {
          ...({ kind: 'volume', volumeName, volumeNonce: '', baselineVolume: null } as const),
          ...{ dataDir: LAB_MOUNT_CLONE_ROOT, user },
        }
        await createForkCloneVolume(io, { runId, into }, clones, bound)
        await helper('snapshot', bound)
      }),
    resetToSnapshot: signal => whileAlive(signal, bound => helper('reset', bound)),
  }
}

/** `port` that puts the cloned mounts back too, after its databases. */
export function withClonedMounts(
  port: WarmPodResetPort,
  mounts: ClonedMountsSidecar,
): WarmPodResetPort {
  return port.kind === 'bound' ? { ...port, sidecars: [...port.sidecars, mounts] } : port
}
