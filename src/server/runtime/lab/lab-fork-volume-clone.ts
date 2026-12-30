/**
 * Volumes copied for lab forks (`layer: runtime`, `lab-fork-coordinator.ts` sibling): no fork ever mounts a live volume
 * something writes.
 *
 *   - A data volume's clone ({@link createLabVolumeClone} + {@link copyIntoLabVolumeClone}) holds its source at its root:
 *     a booted lab's patch swap (`cloneLabPrimaryVolume`) and a cloned server's `S_0` use it.
 *   - What an app or a sibling mounts, a volume or a host bind ({@link copyMountIntoLabVolumeClone}), is copied under one
 *     fixed subpath of a fresh volume, which the fork then mounts by `volume-subpath` ({@link mountCloneValue}). The
 *     fork user owns that copy whoever owns the source, and its helper image is the caller's (never the primary's, which
 *     may ship no `cp` and seeds a fresh volume with its own, possibly root, ownership).
 *     Where that user may not read a named volume of a root primary or of an opaque sibling,
 *     `lab-volume-tar-stream.ts` copies it instead.
 *   - Every helper is unprivileged (`--cap-drop ALL`, non-root, `--network none`, `--read-only`), and this module admits
 *     its argv through `assertSandboxRuleArgv` (role `lab`) before the engine sees it. A clone helper is named after the
 *     volume it fills, so one whose engine CLI was cut off (timeout or abort) is force-removed, never left holding it.
 *   - A file that vanishes while it is copied, and any other complaint of `cp`, fails the clone.
 *   - One helper fills one volume: only mounting it at the data dir of its own image (or at `/tmp`) seeds an empty volume
 *     writable for a non-root user. Several volumes are filled by helpers side by side ({@link settleForkSteps}).
 *   - Every copy shares blocks where the volume's filesystem can (`cp --reflink=auto`, {@link CLONE_SCRIPT}).
 *   - A refused `volume create` or copy (by the engine, or an engine-socket source by the sandbox rule) is a
 *     {@link LabVolumeCloneError}; the caller's own abort stays that abort.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_CONTAINER_RM_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import {
  isMissingContainerError,
  labContainerRmArgs,
} from '../sandbox/container-supervisor-reaper.ts'
import { EngineArgvExitError } from './container-engine-runner.ts'
import type { AttachForkVolumeClone, AttachForkVolumeIo } from './lab-attach-fork-launch.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSafeLabImageReference, LAB_LABELS } from './lab-proxy-spec.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

const volumeMount = (volumeName: string, dataDir: string): string =>
  `type=volume,source=${volumeName},target=${dataDir}`

/** Wall-clock bound on the `cp -a` helper that copies a source data volume into a fresh clone. */
export const LAB_VOLUME_CLONE_TIMEOUT_MS = 120_000
/** Read-only mount point of the source volume inside the clone helper. */
const LAB_VOLUME_CLONE_SOURCE = '/kovo-baseline'

/** The engine could not create or fill a clone volume (its own error is the `cause`), so no fork can own that data. */
export class LabVolumeCloneError extends Error {
  static {
    brandAcrossModuleCopies(this, 'LabVolumeCloneError')
  }

  constructor(context: string, cause: unknown) {
    super(`${context} failed: ${cause instanceof Error ? cause.message : String(cause)}`, { cause })
    this.name = 'LabVolumeCloneError'
  }
}

/** The `--label` argv every lab data-volume clone and its copy helper carry. */
export function labVolumeCloneLabels(
  runId: string,
  extra: Readonly<Record<string, string>>,
): string[] {
  const labels = { [LAB_LABELS.lab]: '1', [LAB_LABELS.run]: runId, ...extra }
  return Object.entries(labels).flatMap(([key, value]) => ['--label', `${key}=${value}`])
}

/**
 * Creates the labelled (still empty) clone volume `volumeName`. A rejection proves nothing about the engine (an abort
 * may land after it made the volume): the caller removes `volumeName` either way.
 */
export async function createLabVolumeClone(
  docker: DockerRunner,
  input: { readonly volumeName: string; readonly labels: readonly string[] },
  signal: AbortSignal | undefined,
): Promise<void> {
  try {
    await docker(['volume', 'create', ...input.labels, input.volumeName], signal)
  } catch (err) {
    if (signal?.aborted) throw err
    throw new LabVolumeCloneError(`lab volume clone create ${input.volumeName}`, err)
  }
}

/**
 * Copies `fromVolume` into the clone `into` (`cp -a` in an unprivileged `--network none` `--read-only` helper on
 * `imageName`, run as `into.user`, the source mounted read-only). Mounting the fresh clone at
 * the primary's data dir seeds the image's ownership first. Never removes the clone: the caller owns its cleanup.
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
  const { into, fromVolume, ...helper } = input
  const source = `type=volume,source=${fromVolume}`
  const copy = { from: `${LAB_VOLUME_CLONE_SOURCE}/.`, to: `${into.dataDir}/` }
  await runCloneHelper(docker, { ...helper, into, source, copy }, signal)
}

/** Where a mount clone's helper mounts the fresh volume: every image's `/tmp` seeds it world-writable (`1777`). */
export const LAB_MOUNT_CLONE_ROOT = '/tmp'
/** The volume subpath holding a mount's copy, so whatever else the image's `/tmp` seeded never reaches the fork. */
export const LAB_MOUNT_CLONE_SUBPATH = 'kovo-clone'

/** The `--mount` value of a mount's clone `volumeName` at `target`. */
export const mountCloneValue = (volumeName: string, target: string): string =>
  `${volumeMount(volumeName, target)},volume-subpath=${LAB_MOUNT_CLONE_SUBPATH}`

const VOLUME_SUBPATH_FIELD = 'volume-subpath='

/**
 * The volume `--mount` value `value` showing only `subpath` of what it shows (`null`: all of it). A volume is always
 * copied whole, so every container that mounts some part of it finds the others' writes in one copy.
 */
export function atVolumeSubpath(value: string, subpath: string | null): string {
  if (subpath === null) return value
  if (!isMountField(subpath))
    throw new Error(`lab fork: no --mount value can name volume subpath ${JSON.stringify(subpath)}`)
  const fields = value.split(',')
  const at = fields.findIndex(field => field.startsWith(VOLUME_SUBPATH_FIELD))
  if (at < 0) return [...fields, `${VOLUME_SUBPATH_FIELD}${subpath}`].join(',')
  return fields.with(at, `${fields[at]}/${subpath}`).join(',')
}

/** Whether `text` can stand in a `--mount` value as one field: the engine reads that value as a line of CSV. */
export const isMountField = (text: string): boolean =>
  // @syntactic-regex: wire-grammar OCI engine `--mount` value, one CSV record (quote, comma, line break)
  !/[",\r\n]/.test(text)

/**
 * Copies the mount `source` (its `type=...,source=...`: a volume, or a host file or directory; mounted read-only) into
 * the fresh volume `volumeName` as `user`, who owns the copy. Content `user` may not read fails the copy. A copied
 * socket inode has no listener: nothing live answers behind it.
 */
export async function copyMountIntoLabVolumeClone(
  docker: DockerRunner,
  input: {
    readonly volumeName: string
    readonly user: string
    readonly source: string
    readonly imageName: string
    readonly labels: readonly string[]
    readonly context: string
  },
  signal: AbortSignal | undefined,
): Promise<void> {
  const { volumeName, user, ...helper } = input
  const into = { volumeName, user, dataDir: LAB_MOUNT_CLONE_ROOT }
  const to = `${LAB_MOUNT_CLONE_ROOT}/${LAB_MOUNT_CLONE_SUBPATH}`
  const copy = { from: LAB_VOLUME_CLONE_SOURCE, to }
  await runCloneHelper(docker, { ...helper, into, copy }, signal)
}

/** `cp`'s status once it walked the whole source but could not copy some entry (a killed `cp` exits 128 + n). */
const CP_PARTIAL_EXIT_CODE = 1

/**
 * The clone helper's `sh` script; every path is an argument (`$1` from, `$2` to), nothing is spliced in.
 * `--reflink=auto` only where this `cp` lists it (BusyBox refuses the option).
 */
const CLONE_SCRIPT = [
  'case "$(cp --help 2>&1)" in',
  '  *--reflink*) exec cp -a --reflink=auto "$1" "$2" ;;',
  '  *) exec cp -a "$1" "$2" ;;',
  'esac',
].join('\n')

const CP_SOURCE_DENIED =
  // @syntactic-regex: wire-grammar coreutils / busybox `cp` stderr for a source entry it may not read (EACCES)
  /^cp: (?:cannot|can't) (?:access|stat|open) '\/kovo-baseline[^']*'(?: for reading)?: Permission denied\r?$/

/** Whether a mount clone failed because its user may not read an entry of the source. */
export function isCloneSourceDenied(err: unknown): boolean {
  if (!(err instanceof LabVolumeCloneError)) return false
  const { cause } = err
  return (
    cause instanceof EngineArgvExitError &&
    cause.exitCode === CP_PARTIAL_EXIT_CODE &&
    cause.stderr.split('\n').some(line => CP_SOURCE_DENIED.test(line))
  )
}

/** The one unprivileged `cp -a` helper: `source` read-only at {@link LAB_VOLUME_CLONE_SOURCE}, the clone writable. */
async function runCloneHelper(
  docker: DockerRunner,
  input: {
    readonly into: Pick<LabPrimaryVolume, 'volumeName' | 'dataDir' | 'user'>
    readonly source: string
    readonly copy: { readonly from: string; readonly to: string }
    readonly imageName: string
    readonly labels: readonly string[]
    readonly context: string
  },
  signal: AbortSignal | undefined,
): Promise<void> {
  const { into, source, copy, imageName, labels } = input
  const cloneSignal = AbortSignal.any([
    AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS),
    ...(signal ? [signal] : []),
  ])
  const name = `kovo-lab-volclone-${into.volumeName}`
  const argv = [
    ...['run', '--rm', '--pull=never', '--name', name, '--network', 'none', '--user', into.user],
    ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', ...labels],
    ...UNLOGGED,
    ...['--entrypoint', 'sh'],
    ...['--mount', `${source},target=${LAB_VOLUME_CLONE_SOURCE},readonly`],
    ...['--mount', volumeMount(into.volumeName, into.dataDir)],
    ...['--', assertSafeLabImageReference(imageName, input.context), '-c', CLONE_SCRIPT],
    ...['kovo-clone', copy.from, copy.to],
  ]
  try {
    assertSandboxRuleArgv(argv, 'lab')
    await docker(argv, cloneSignal)
  } catch (err) {
    // A cut-off CLI leaves its container running: only its removal releases the volume.
    if (cloneSignal.aborted) await removeCloneHelper(docker, name, err)
    if (signal?.aborted) throw err
    throw new LabVolumeCloneError(input.context, err)
  }
}

/** Force-removes the clone helper `name` after `copyErr` cut it off (one already gone is fine). */
export async function removeCloneHelper(
  docker: DockerRunner,
  name: string,
  copyErr: unknown,
): Promise<void> {
  try {
    await docker(labContainerRmArgs(name), AbortSignal.timeout(LAB_CONTAINER_RM_TIMEOUT_MS))
  } catch (err) {
    if (isMissingContainerError(err)) return
    throw new AggregateError([copyErr, err], `lab volume clone helper ${name} was not removed`)
  }
}

/**
 * Every value of the fork `steps` running side by side, in order, once ALL of them settled: a failed one never leaves a
 * sibling still creating what the caller's teardown is about to remove. A lone failure is thrown as it is (also when
 * several steps waited for the one that failed), and several
 * failed volume clones stay a {@link LabVolumeCloneError}. The caller's own abort stays that abort, unless a cut-off
 * helper was not removed ({@link removeCloneHelper}).
 */
export async function settleForkSteps<T extends readonly unknown[] | []>(
  steps: T,
  context: string,
  signal: AbortSignal,
): Promise<{ -readonly [K in keyof T]: Awaited<T[K]> }> {
  const seen = new Set<unknown>()
  for (const step of await Promise.allSettled(steps))
    if (step.status === 'rejected') seen.add(step.reason)
  const failures = [...seen]
  if (failures.length === 0) return Promise.all(steps) // every one settled above
  const unreaped = failures.some(err => err instanceof AggregateError)
  if (failures.length === 1 || (signal.aborted && !unreaped)) throw failures[0]
  const texts = failures.map(err => (err instanceof Error ? err.message : String(err)))
  const all = new AggregateError(failures, `${context}: ${texts.join('; ')}`)
  throw failures.every(err => err instanceof LabVolumeCloneError)
    ? new LabVolumeCloneError(context, all)
    : all
}

/** Where a data volume's clone holds the data: at its root, or under {@link LAB_MOUNT_CLONE_SUBPATH} as a mount's does. */
export type LabDataCloneLayout = 'volume_root' | 'clone_subpath'

/** The `--mount` value that puts the data `volumeName` holds, laid out as `layout`, at `dataDir`. */
export function dataCloneMount(
  volumeName: string,
  dataDir: string,
  layout: LabDataCloneLayout,
): string {
  switch (layout) {
    case 'volume_root':
      return volumeMount(volumeName, dataDir)
    case 'clone_subpath':
      return mountCloneValue(volumeName, dataDir)
    default:
      return assertNever(layout)
  }
}

/** Removes a fork's clone volume (after its container is reaped); `--force`: one never created is already gone. */
export async function removeForkVolume(
  docker: DockerRunner,
  forkVolume: Pick<LabPrimaryVolume, 'volumeName'>,
  signal: AbortSignal,
): Promise<void> {
  await docker(['volume', 'rm', '--force', '--', forkVolume.volumeName], signal)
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
