/**
 * The frozen `S_0` copy of one live database server (`lab-fork-cloned-server.ts`), and the labels, names and removal
 * of the containers and volumes that it and every fork cloned from it (`lab-fork-cloned-server-isolation.ts`) create.
 */
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { isErr, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import type {
  ClonedServerAdapter,
  ClonedServerLive,
  ClonedServerS0,
  ClonedServerSpec,
  ForkIo,
} from './lab-fork-cloned-server-contracts.ts'
import { assertPlainPath } from './lab-fork-cloned-server-inspect.ts'
import {
  createLabVolumeClone,
  labVolumeCloneLabels,
  removeForkVolume,
  volumeCloneError,
} from './lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from './lab-fork-volume-clone.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { sha256OfParts } from './lab-s0-universe.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { sha256OfFile } from './vm/vm-template-store.ts'

export const hex = (): string => randomBytes(6).toString('hex')

export function labelArgs(io: ForkIo, runId: string, role: string): string[] {
  return labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: role,
    ...io.supervisor.ownerExtraLabels(),
  })
}

export async function removeContainer(io: ForkIo, runId: string, name: string): Promise<void> {
  const removed = await io.supervisor.removeContainerOutcome(undefined, runId, name)
  if (removed === 'retained') throw new Error(`lab fork server: container ${name} was not removed`)
  io.supervisor.releaseArtifact(runId, { kind: 'container', name, scope: 'fork' }, removed)
}

export async function removeVolume(io: ForkIo, runId: string, name: string): Promise<void> {
  await removeForkVolume(io.pod.docker, { volumeName: name }, new AbortController().signal)
  io.supervisor.releaseArtifact(runId, { kind: 'volume', name, scope: 'fork' }, 'removed')
}

export const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

/**
 * Freeze one live server's `S_0`: the adapter stages its dump in a private staging dir under the run state dir, then a
 * fresh labelled volume is restored inside a `--rm --network none` init container on the server's image (as the data
 * directory owner), and the staging dir is removed in `finally`. Any failure reaps the init container and the volume; one
 * to create the volume is answered as such.
 */
export async function freezeServerS0<L extends ClonedServerLive, X extends object>(
  adapter: ClonedServerAdapter<L, X>,
  io: ForkIo,
  input: {
    readonly runId: string
    readonly spec: ClonedServerSpec<L, X>
    /** Every attested client identity of this server (the spec's own included). */
    readonly identities: readonly L[]
    readonly signal: AbortSignal
  },
): Promise<Result<ClonedServerS0<L, X>, VolumeCloneFault>> {
  const { runId, spec, signal } = input
  const { names } = adapter
  const stagingDir = mkdtempSync(join(io.supervisor.stateDir, names.s0Staging))
  const volume = `${names.s0Volume}${hex()}`
  const init = `${names.s0Init}${hex()}`
  /** How to remove each artifact claimed so far, the latest claim first. */
  const undo: (() => Promise<void>)[] = []
  const freeze = async (): Promise<Result<ClonedServerS0<L, X>, VolumeCloneFault>> => {
    const restore = await adapter.stageS0(io, {
      spec,
      identities: input.identities,
      stagingDir,
      signal,
    })
    const staged: string[] = []
    for (const { source } of restore.files) staged.push(await sha256OfFile(source, signal))
    const digest = sha256OfParts([spec.image, restore.script, staged])
    const labels = labelArgs(io, runId, names.s0Role)
    io.supervisor.claimArtifact(runId, { kind: 'volume', name: volume, scope: 'fork' })
    // Before `volume create`, which may fail after the engine made it: an abort can land that late.
    undo.unshift(() => removeVolume(io, runId, volume))
    const made = await createLabVolumeClone(io.pod.docker, { volumeName: volume, labels }, signal)
    if (isErr(made)) return made
    const binds = restore.files.flatMap(({ source, target }) => [
      '--mount',
      `type=bind,source=${assertPlainPath(source, 'S_0 staged file')},target=${target},readonly`,
    ])
    const argv = [
      ...['run', '--rm', '--pull=never', '--name', init, '--network', 'none', '--user', spec.user],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
      ...['--tmpfs', '/tmp', ...labels, ...UNLOGGED],
      ...restore.env.flatMap(entry => ['--env', entry]),
      ...['--mount', `type=volume,source=${volume},target=${spec.dataMount}`, ...binds],
      ...['--entrypoint', 'sh', '--', spec.image, '-c', restore.script],
    ]
    assertSandboxRuleArgv(argv, 'lab')
    io.supervisor.claimArtifact(runId, { kind: 'container', name: init, scope: 'fork' })
    undo.unshift(() => removeContainer(io, runId, init))
    await io.pod.docker(argv, signal)
    io.supervisor.releaseArtifact(
      runId,
      { kind: 'container', name: init, scope: 'fork' },
      'removed',
    )
    return ok({ spec, volume, layout: 'volume_root', digest, adapter })
  }
  /** Removes what a freeze that failed of `error` left; rejects with both when it cannot. */
  const undone = async (error: unknown): Promise<void> => {
    const failures: unknown[] = [error]
    for (const remove of undo) await remove().catch((e: unknown) => failures.push(e))
    if (failures.length === 1) return
    const who = spec.live.container
    throwAll(failures, `lab fork server: freezing S_0 of ${who} and its cleanup failed`)
  }
  try {
    const frozen = await freeze().catch(async (error: unknown) => {
      await undone(error)
      throw error
    })
    if (isErr(frozen)) await undone(volumeCloneError(frozen.error))
    return frozen
  } finally {
    rmSync(stagingDir, { recursive: true, force: true })
  }
}

/** Remove a frozen `S_0` volume (after every fork cloned from it is gone). */
export async function dropServerS0(io: ForkIo, runId: string, s0: ClonedServerS0): Promise<void> {
  await removeVolume(io, runId, s0.volume)
}
