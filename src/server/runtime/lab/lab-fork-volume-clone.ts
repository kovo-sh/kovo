/**
 * Per-fork data volumes for a booted lab primary's volume-backed SQLite (`layer: runtime`, `lab-fork-router.ts`
 * sibling). The fork never mounts the live data volume: it mounts its own clone (`LabPrimaryVolumePort.clone`), in
 * which the fork's `S_0` snapshot file (a `VACUUM INTO` sibling of the live file, so it rode the clone) is moved over
 * the live file path and the live file's `-wal` / `-shm` / `-journal` are removed, so the primary opens `S_0` at its
 * own (env- or code-configured) path and every journal it writes lands in the fork's volume.
 *
 *   - The mount swap is exact: the live data-volume `--mount` must appear exactly once in the primary's mount argv and
 *     no other argument may name the live volume, else it throws (the fork must never reach the live volume).
 *   - The in-volume steps run in unprivileged `--network none` `--read-only` helpers on the primary's own image and
 *     user, each argv admitted by `assertSandboxRuleArgv` (role `lab`).
 */
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSafeLabImageReference, LAB_LABELS } from './lab-proxy-spec.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const volumeMount = (volumeName: string, dataDir: string): string =>
  `type=volume,source=${volumeName},target=${dataDir}`

/** The primary's mount argv with its live data volume swapped for `forkVolume` (throws unless exactly one match). */
export function forkVolumeMountArgs(
  mountArgs: readonly string[],
  live: LabPrimaryVolume,
  forkVolume: string,
): string[] {
  const liveMount = volumeMount(live.volumeName, live.dataDir)
  let swapped = 0
  const next = mountArgs.map((arg, at) => {
    if (arg !== liveMount || mountArgs[at - 1] !== '--mount') return arg
    swapped++
    return volumeMount(forkVolume, live.dataDir)
  })
  const residual = next.filter(arg => arg.includes(live.volumeName))
  if (swapped !== 1 || residual.length > 0)
    throw new Error(
      `lab fork: the primary's data volume ${live.volumeName} is not mounted exactly once at ${live.dataDir}`,
    )
  return next
}

/** Moves the fork's `S_0` file over the live file path inside `forkVolume` and drops the live file's journals. */
export async function installForkSqliteSnapshot(
  docker: DockerRunner,
  input: {
    readonly runId: string
    readonly forkVolume: LabPrimaryVolume
    readonly imageName: string
    readonly liveFile: string
    readonly forkFile: string
  },
  signal: AbortSignal,
): Promise<void> {
  const { runId, forkVolume, imageName, liveFile, forkFile } = input
  const helper = (entrypoint: 'rm' | 'mv', args: readonly string[]): string[] => [
    'run',
    '--rm',
    '--pull=never',
    '--network',
    'none',
    '--user',
    forkVolume.user,
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--read-only',
    '--label',
    `${LAB_LABELS.lab}=1`,
    '--label',
    `${LAB_LABELS.run}=${runId}`,
    '--entrypoint',
    entrypoint,
    '--mount',
    volumeMount(forkVolume.volumeName, forkVolume.dataDir),
    assertSafeLabImageReference(imageName, 'lab fork volume helper'),
    ...args,
  ]
  const steps = [
    helper('rm', ['-f', '--', `${liveFile}-wal`, `${liveFile}-shm`, `${liveFile}-journal`]),
    helper('mv', ['-f', '--', forkFile, liveFile]),
  ]
  for (const argv of steps) {
    assertSandboxRuleArgv(argv, 'lab')
    await docker(argv, signal)
  }
}

/** Removes a fork's cloned data volume (after its container is reaped). */
export async function removeForkVolume(
  docker: DockerRunner,
  forkVolume: LabPrimaryVolume,
  signal: AbortSignal,
): Promise<void> {
  await docker(['volume', 'rm', '--', forkVolume.volumeName], signal)
}
