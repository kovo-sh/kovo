/**
 * Per-fork data volumes for a booted lab primary's volume-backed SQLite (`layer: runtime`, `lab-fork-router.ts`
 * sibling). The fork never mounts the live data volume: it mounts its own clone (`LabPrimaryVolumePort.clone`), in
 * which the fork's `S_0` snapshot file (a `VACUUM INTO` sibling of the live file, so it rode the clone) is moved over
 * the live file path and the live file's `-wal` / `-shm` / `-journal` are removed, so the primary opens `S_0` at its
 * own (env- or code-configured) path and every journal it writes lands in the fork's volume.
 *
 *   - The mount swap is exact: the live data-volume `--mount` must appear exactly once in the primary's mount argv and
 *     no other argument may name the live volume, else it throws (the fork must never reach the live volume).
 *   - The clone itself ({@link createLabVolumeClone} + {@link copyIntoLabVolumeClone}) is the one path both a booted
 *     lab's patch-swap / fork clone (`cloneLabPrimaryVolume`) and an attach-mode fork (`lab-attach-fork.ts`) use.
 *   - The in-volume steps run in unprivileged `--network none` `--read-only` helpers on the primary's own image and
 *     user, each argv admitted by `assertSandboxRuleArgv` (role `lab`).
 */
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSafeLabImageReference, LAB_LABELS } from './lab-proxy-spec.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const volumeMount = (volumeName: string, dataDir: string): string =>
  `type=volume,source=${volumeName},target=${dataDir}`

/** Wall-clock bound on the `cp -a` helper that copies a source data volume into a fresh clone. */
const LAB_VOLUME_CLONE_TIMEOUT_MS = 120_000
/** Read-only mount point of the source volume inside the clone helper. */
const LAB_VOLUME_CLONE_SOURCE = '/kovo-baseline'

/** The `--label` argv every lab data-volume clone and its copy helper carry. */
export function labVolumeCloneLabels(
  runId: string,
  extra: Readonly<Record<string, string>>,
): string[] {
  const labels = { [LAB_LABELS.lab]: '1', [LAB_LABELS.run]: runId, ...extra }
  return Object.entries(labels).flatMap(([key, value]) => ['--label', `${key}=${value}`])
}

/** Creates the labelled (still empty) clone volume `volumeName`. */
export async function createLabVolumeClone(
  docker: DockerRunner,
  input: { readonly volumeName: string; readonly labels: readonly string[] },
  signal: AbortSignal | undefined,
): Promise<void> {
  await docker(['volume', 'create', ...input.labels, input.volumeName], signal)
}

/**
 * Copies `fromVolume` into the clone `into` (`cp -a` in an unprivileged `--network none` `--read-only` helper on
 * `imageName`, run as `into.user`, the source mounted read-only). Mounting the fresh clone at the primary's data dir
 * seeds the image's ownership first. Never removes the clone: the caller owns its cleanup.
 */
export async function copyIntoLabVolumeClone(
  docker: DockerRunner,
  input: {
    readonly into: LabPrimaryVolume
    readonly fromVolume: string
    readonly imageName: string
    readonly labels: readonly string[]
    readonly context: string
  },
  signal: AbortSignal | undefined,
): Promise<void> {
  const { into, fromVolume, imageName, labels } = input
  const cloneSignal = AbortSignal.any([
    AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS),
    ...(signal ? [signal] : []),
  ])
  await docker(
    [
      'run',
      '--rm',
      '--pull=never',
      '--network',
      'none',
      '--user',
      into.user,
      '--cap-drop',
      'ALL',
      '--security-opt',
      'no-new-privileges',
      '--read-only',
      ...labels,
      '--entrypoint',
      'cp',
      '--mount',
      `type=volume,source=${fromVolume},target=${LAB_VOLUME_CLONE_SOURCE},readonly`,
      '--mount',
      volumeMount(into.volumeName, into.dataDir),
      '--',
      assertSafeLabImageReference(imageName, input.context),
      '-a',
      `${LAB_VOLUME_CLONE_SOURCE}/.`,
      `${into.dataDir}/`,
    ],
    cloneSignal,
  )
}

/**
 * Whether a mount argv entry names `name` as one whole component of `--mount` / `-v` syntax (`source=<name>,...`,
 * `<name>:/path`, a `/.../<name>/_data` path): `app_data_cache` never names `app_data`, `app_data` always does.
 */
const namesMountComponent = (arg: string, name: string): boolean =>
  // @syntactic-regex: wire-grammar OCI engine `--mount` / `-v` argv separators (`,` `=` `:` `/`) — not a semantic classifier.
  arg.split(/[,=:/]/).includes(name)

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
  const residual = next.filter(arg => namesMountComponent(arg, live.volumeName))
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
