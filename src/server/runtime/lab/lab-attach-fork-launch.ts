/**
 * Attach-mode fork launch pieces (`layer: runtime`, `lab-fork-adapter-attach.ts` sibling): the template read from the running
 * primary, where its SQLite data lives, the fork's hardened `docker run` argv, and the fork's write-ahead ledger.
 *
 *   - Data placement: a SQLite file whose most specific covering primary mount (for the file and each of its
 *     `-wal` / `-shm` / `-journal` siblings) is ONE writable named volume is volume-backed primary data rooted at that
 *     volume's target (so `<volTarget>/sub/app.db` qualifies); the fork then mounts its own clone of the volume.
 *   - Run argv: the volume clone replaces the live volume's `--mount` exactly once ({@link forkVolumeMountArgs}),
 *     so the fork never mounts the live data volume; every other mount of the primary (its private cache / session /
 *     var volumes, anonymous image `VOLUME`s, host binds) is the fork's own clone (`lab-fork-app-mounts.ts`), `readonly`
 *     where the primary holds it read-only (a read-only volume with no writer is itself, `readonly`); every primary
 *     tmpfs is the fork's own fresh `--tmpfs` ({@link attachTmpfsMounts}, `nosuid,nodev`); a Postgres fork joins
 *     only its own bridge, unpublished.
 *     The fork runs under the live primary's own memory / CPU / PIDs limits, each clamped to the lab ceilings
 *     ({@link mirrorContainerQuotas}; an unlimited primary's fork runs at the ceiling).
 *   - Ledger: every fork container and cloned volume is named in the run's write-ahead record before it is created
 *     and dropped only once removed; an attach-only record left with nothing to reap is removed.
 *   - Health: {@link waitForForkHealthOrExit} races the fork's HTTP health wait against its container's liveness, so a
 *     fork that exits while booting fails at once with its state and a sanitized log tail, never at the deadline.
 */
import { posix } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { z } from 'zod'
import type { ForkOriginBase } from './lab-fork-origin.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { waitForHealthCheck } from '../../lab-proxy.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { DbConnection } from './db-plant.ts'
import { ATTACH_SQLITE_FORK_MOUNT } from './lab-attach-sqlite-stage.ts'
import type { LabForkDbEnvLaunch } from './lab-fork-db-env.ts'
import { withLabContainerExitDiagnostics } from './lab-container-exit-diagnostics.ts'
import {
  atVolumeSubpath,
  copyIntoLabVolumeClone,
  createLabVolumeClone,
  forkVolumeMountArgs,
  labVolumeCloneLabels,
} from './lab-fork-volume-clone.ts'
import type { LabDataCloneLayout, LabVolumeCloneContent } from './lab-fork-volume-clone.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { LabPrimaryData, LabPrimaryVolume } from './lab-runner-base.ts'
import { mirrorContainerQuotas } from './lab-runner-boot.ts'
import type { ContainerQuotas } from './lab-runner-boot.ts'
import { LOGGED } from './sandbox-rule-log-driver.ts'

export type AttachMount =
  | {
      readonly kind: 'volume'
      readonly name: string
      readonly target: string
      readonly readOnly: boolean
    }
  | {
      readonly kind: 'bind'
      readonly source: string
      readonly target: string
      readonly readOnly: boolean
    }

/** A mount as its container was launched with it: of a volume, also which part of it shows. */
export type LaunchedMount =
  | (Extract<AttachMount, { readonly kind: 'volume' }> & {
      /** `HostConfig.Mounts[*].VolumeOptions.Subpath`, normalized; `null` when the whole volume is mounted. */
      readonly subpath: string | null
    })
  | Extract<AttachMount, { readonly kind: 'bind' }>

/** A primary mount of a type no fork can own a copy of (`image`, `cluster`, `npipe`, ...): it refuses the fork. */
export interface UnsupportedAttachMount {
  readonly kind: 'unsupported'
  readonly type: string
  readonly target: string
  readonly readOnly: boolean
}

/** Every `.Mounts` entry of the inspected primary, whatever its type: none is ever skipped. */
export type InspectedAttachMount =
  | LaunchedMount
  | { readonly kind: 'tmpfs'; readonly target: string; readonly readOnly: boolean }
  | UnsupportedAttachMount

/** One live mount and the `--mount` value a fork launches with for it (its clone, or a writer-free volume itself). */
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

/** The fork's own `--mount` value for live mount `live` (throws when none was decided: never shared by default). */
export function ownMountFor(own: readonly ForkOwnMount[], live: AttachMount): string {
  const found = own.find(o => isSameMount(o.live, live))
  if (found !== undefined) return found.value
  const source = live.kind === 'volume' ? `volume ${live.name}` : `bind ${live.source}`
  throw new Error(`lab fork: ${source} at ${live.target} has no per-fork clone`)
}

/** A primary tmpfs the fork gets its own fresh copy of: its target and the safe subset of its mount options. */
export interface AttachTmpfsMount {
  readonly target: string
  readonly options: readonly string[]
}

export type PrimaryUser =
  | { readonly kind: 'non_root'; readonly user: string }
  | { readonly kind: 'root' }

/** The primary's entrypoint: `none` (cleared, or never set) still overrides the image's own with `--entrypoint ''`. */
export type PrimaryEntrypoint =
  | { readonly kind: 'none' }
  | { readonly kind: 'argv'; readonly head: string; readonly args: readonly string[] }

/** Everything one attach fork launch needs, read once from the running primary. */
export interface AttachForkTemplate {
  readonly image: string
  readonly primaryContainer: { readonly name: string; readonly id: string }
  readonly env: Readonly<Record<string, string>>
  readonly entrypoint: PrimaryEntrypoint
  readonly cmd: readonly string[]
  readonly workdir: string
  readonly user: PrimaryUser
  /** The primary's own cgroup limits, which every fork mirrors. */
  readonly quotas: ContainerQuotas
  readonly mounts: readonly LaunchedMount[]
  /** Every primary tmpfs (`Mounts` `Type: tmpfs` and `HostConfig.Tmpfs`, one per target). */
  readonly tmpfs: readonly AttachTmpfsMount[]
  readonly networks: readonly string[]
  readonly internalPort: number
  /** The attached origin's scheme and host: the run's proxy forwards bytes unchanged, so a fork answers as both. */
  readonly originBase: ForkOriginBase
}

/** The bare flags Docker's `run --tmpfs` takes. */
// @syntactic-regex: wire-grammar OCI engine CLI `--tmpfs` mount flags
const GUEST_TMPFS_FLAGS: ReadonlySet<string> = new Set([
  'rw',
  'ro',
  'nosuid',
  'nodev',
  'noexec',
  'exec',
])
/** Its options that need a value. */
// @syntactic-regex: wire-grammar OCI engine CLI `--tmpfs` mount `key=value` options
const GUEST_TMPFS_KEYS: ReadonlySet<string> = new Set([
  'size',
  'nr_inodes',
  'nr_blocks',
  'mode',
  'uid',
  'gid',
])

/**
 * A primary tmpfs's comma-separated options as the fork's: only those Docker's `--tmpfs` accepts, in their order, and
 * `nosuid,nodev` always ride. The primary's engine may not be the fork's: rootless Podman reports options of its own
 * (`tmpcopyup`), and one that a guest's Docker does not know fails the whole `run`.
 */
export function sanitizeGuestTmpfsOptions(raw: string): string[] {
  const accepted = raw.split(',').filter(option => {
    const eq = option.indexOf('=')
    if (eq === -1) return GUEST_TMPFS_FLAGS.has(option)
    return GUEST_TMPFS_KEYS.has(option.slice(0, eq)) && eq < option.length - 1
  })
  return [...new Set(accepted).add('nosuid').add('nodev')]
}

/**
 * The primary's tmpfs mounts, one per normalized target: `HostConfig.Tmpfs` (`--tmpfs`, with its options) first, then
 * any `Mounts` entry of `Type: tmpfs` (`--mount type=tmpfs`, read-only when `RW` is false). A `HostConfig.Tmpfs` of
 * another shape, or a target the fork's `--tmpfs <target>:<options>` argv cannot carry (relative, or holding `:` / `,`),
 * throws: never a silently dropped tmpfs.
 */
export function attachTmpfsMounts(
  mounts: readonly InspectedAttachMount[],
  hostTmpfs: unknown,
): AttachTmpfsMount[] {
  const byTarget = new Map<string, AttachTmpfsMount>()
  const add = (target: string, options: string): void => {
    if (!posix.isAbsolute(target) || target.includes(':') || target.includes(','))
      throw new Error(
        `lab attach fork: primary tmpfs target ${JSON.stringify(target)} is not forkable`,
      )
    const normalized = posix.normalize(target)
    if (!byTarget.has(normalized))
      byTarget.set(normalized, { target: normalized, options: sanitizeGuestTmpfsOptions(options) })
  }
  const host = hostTmpfs ?? {}
  if (typeof host !== 'object' || Array.isArray(host))
    throw new Error('lab attach fork: HostConfig.Tmpfs is not an object')
  for (const [target, options] of Object.entries(host) as [string, unknown][]) {
    if (typeof options !== 'string')
      throw new Error(`lab attach fork: HostConfig.Tmpfs options of ${target} are not a string`)
    add(target, options)
  }
  for (const m of mounts) if (m.kind === 'tmpfs') add(m.target, m.readOnly ? 'ro' : '')
  return [...byTarget.values()]
}

/** Whether mount target `target` covers absolute path `path` (the path itself or anything beneath it). */
const mountCovers = (target: string, path: string): boolean => {
  const t = posix.normalize(target)
  return t === '/' || path === t || path.startsWith(`${t}/`)
}

/** The most specific of `mounts` covering `path` (longest normalized target), or null. */
function coveringMount(mounts: readonly AttachMount[], path: string): AttachMount | null {
  let best: AttachMount | null = null
  for (const m of mounts)
    if (
      mountCovers(m.target, path) &&
      (best === null || posix.normalize(m.target).length > posix.normalize(best.target).length)
    )
      best = m
  return best
}

/** The one writable volume of a container's `mounts` holding its SQLite file `liveFile` and each journal sibling, or null. */
export function writableVolumeOf(
  mounts: readonly AttachMount[],
  liveFile: string,
): Extract<AttachMount, { readonly kind: 'volume' }> | null {
  if (!posix.isAbsolute(liveFile)) return null
  const file = posix.normalize(liveFile)
  const [volume, ...siblings] = [file, `${file}-wal`, `${file}-shm`, `${file}-journal`].map(p =>
    coveringMount(mounts, p),
  )
  return volume?.kind !== 'volume' || volume.readOnly || siblings.some(m => m !== volume)
    ? null
    : volume
}

/**
 * The SQLite live file's data as shared primary data: when the file and each of its journal siblings sit under the
 * SAME most specific covering mount and that mount is a writable named volume of a non-root primary, the volume
 * (rooted at its own target, however deep the file sits beneath it) is the data the fork clones; anything else (a
 * bind mount, tmpfs or rootfs file) is `none` -> host-staged.
 */
export function attachPrimaryData(t: AttachForkTemplate, live: DbConnection): LabPrimaryData {
  if (live.engine !== 'sqlite' || t.user.kind !== 'non_root') return { kind: 'none' }
  const volume = writableVolumeOf(t.mounts, live.file)
  if (volume === null) return { kind: 'none' }
  return {
    kind: 'volume',
    volumeName: volume.name,
    volumeNonce: '',
    dataDir: posix.normalize(volume.target),
    baselineVolume: null,
    user: t.user.user,
  }
}

/**
 * Whether the live SQLite file's directory (and the file itself) is the fork's own: no primary mount (volume or bind,
 * read-only included: stricter than writable-only, since mounting a file inside a host bind would create its
 * mountpoint in the shared source) covers it, so a fork bind-mounting its staged file at the exact live path keeps
 * every `-wal` / `-shm` / `-journal` sibling in its own rootfs, never beside the live primary's file.
 */
export function liveDirOf(
  t: AttachForkTemplate,
  live: DbConnection,
): 'fork_private' | 'shared_mount' {
  if (live.engine !== 'sqlite' || !posix.isAbsolute(live.file)) return 'shared_mount'
  const file = posix.normalize(live.file)
  const dir = posix.dirname(file)
  return t.mounts.some(m => mountCovers(m.target, dir) || mountCovers(m.target, file))
    ? 'shared_mount'
    : 'fork_private'
}

/** The staged SQLite fork the fork container mounts: none, the staged dir, or the staged file at the live path. */
export type StagedForkMount =
  | { readonly kind: 'none' }
  | { readonly kind: 'dir'; readonly hostDir: string }
  | { readonly kind: 'file'; readonly hostFile: string; readonly targetFile: string }

/** The fork's data volume: the live mounts verbatim, or the live data volume swapped for its per-fork clone. */
export type AttachForkVolumeMount =
  | { readonly kind: 'live_mounts' }
  | {
      readonly kind: 'clone'
      readonly live: LabPrimaryVolume
      readonly cloneName: string
      readonly layout: LabDataCloneLayout
    }

/** Whether primary mount `m` is the live data volume the fork's clone replaces (the one mount the fork may write). */
export function isClonedLiveVolume(m: AttachMount, volume: AttachForkVolumeMount): boolean {
  if (volume.kind === 'live_mounts' || m.kind !== 'volume') return false
  return (
    m.name === volume.live.volumeName &&
    posix.normalize(m.target) === posix.normalize(volume.live.dataDir)
  )
}

/**
 * The fork's hardened `docker run` argv (every value from the inspected primary rides as one argv element): the
 * primary's cgroup limits under the lab ceilings, every mount swapped for the fork's own (the SQLite data volume's clone, or one of `ownMounts`:
 * a live mount with neither throws), and each primary tmpfs as the
 * fork's own `--tmpfs` (one colliding with any other fork mount target throws).
 */
export function buildAttachForkRunArgs(input: {
  readonly runId: string
  readonly containerName: string
  readonly template: AttachForkTemplate
  /** The fork's own `--internal` bridge, the only network it joins. */
  readonly forkNetwork: string
  readonly forkUser: string
  readonly rewrite: LabForkDbEnvLaunch
  /** The streamed SQLite fork snapshot's mount (its private host dir at `/kovo-sqlite-fork`, or its file). */
  readonly staged: StagedForkMount
  readonly volume: AttachForkVolumeMount
  /** The fork's own replacement of every other mount (`cloneForkAppMounts`, its sentinel binds). */
  readonly ownMounts: readonly ForkOwnMount[]
  /** Fork-owned `--mount` values with no live counterpart (a fork-owned FS sentinel pair). */
  readonly addedMounts: readonly string[]
  /** Live mounts the fork launches without. */
  readonly droppedMounts: readonly AttachMount[]
  readonly owner: Record<string, string>
  /** Operator env holding the `KOVO_LAB_MAX_*` ceilings the fork's limits clamp to. */
  readonly env: NodeJS.ProcessEnv
}): string[] {
  const { template: t } = input
  const limits = mirrorContainerQuotas(t.quotas, input.env)
  const labels = {
    [LAB_LABELS.lab]: '1',
    [LAB_LABELS.run]: input.runId,
    [LAB_LABELS.role]: 'fork',
    ...input.owner,
  }
  const argv = ['run', '--detach', '--name', input.containerName]
  for (const [key, value] of Object.entries(labels)) argv.push('--label', `${key}=${value}`)
  argv.push(
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges:true',
    '--user',
    input.forkUser,
    '--network',
    input.forkNetwork,
    '--pull',
    'never',
    ...LOGGED,
    ...['--memory', limits.memoryLimit, '--memory-swap', limits.memoryLimit],
    ...['--cpus', limits.cpus, '--pids-limit', String(limits.pidsLimit)],
  )
  const { volume } = input
  let mountArgs: string[] = []
  for (const m of t.mounts) {
    if (input.droppedMounts.some(d => isSameMount(d, m))) continue
    // The SQLite data volume is swapped for its clone below.
    if (m.kind === 'volume' && isClonedLiveVolume(m, volume))
      mountArgs.push('--mount', `type=volume,source=${m.name},target=${m.target}`)
    else {
      const own = ownMountFor(input.ownMounts, m)
      mountArgs.push('--mount', m.kind === 'volume' ? atVolumeSubpath(own, m.subpath) : own)
    }
  }
  switch (volume.kind) {
    case 'live_mounts':
      break
    case 'clone':
      mountArgs = forkVolumeMountArgs(mountArgs, volume.live, volume.cloneName, volume.layout)
      break
    default:
      return assertNever(volume)
  }
  for (const value of input.addedMounts) mountArgs.push('--mount', value)
  argv.push(...mountArgs)
  const { staged } = input
  const taken = new Set(t.mounts.map(m => posix.normalize(m.target)))
  if (staged.kind === 'dir') taken.add(ATTACH_SQLITE_FORK_MOUNT)
  if (staged.kind === 'file') taken.add(posix.normalize(staged.targetFile))
  for (const tmpfs of t.tmpfs) {
    if (taken.has(tmpfs.target))
      throw new Error(`lab attach fork: primary tmpfs ${tmpfs.target} collides with a fork mount`)
    argv.push('--tmpfs', `${tmpfs.target}:${tmpfs.options.join(',')}`)
  }
  switch (staged.kind) {
    case 'none':
      break
    case 'dir':
      argv.push('--mount', `type=bind,source=${staged.hostDir},target=${ATTACH_SQLITE_FORK_MOUNT}`)
      break
    case 'file':
      argv.push('--mount', `type=bind,source=${staged.hostFile},target=${staged.targetFile}`)
      break
    default:
      return assertNever(staged)
  }
  for (const [key, value] of Object.entries(input.rewrite.env))
    argv.push('--env', `${key}=${value}`)
  if (t.workdir !== '') argv.push('--workdir', t.workdir)
  const { entrypoint } = t
  switch (entrypoint.kind) {
    case 'none':
      argv.push('--entrypoint', '', t.image, ...t.cmd)
      return argv
    case 'argv':
      argv.push('--entrypoint', entrypoint.head, t.image, ...entrypoint.args, ...t.cmd)
      return argv
    default:
      return assertNever(entrypoint)
  }
}

type AttachLedger = Pick<ContainerSupervisor, 'claimArtifact' | 'releaseArtifact'>

/** One per-fork clone volume, named write-ahead before `volume create`: teardown removes it whether or not that ended. */
export interface AttachForkVolumeClone {
  readonly volume: LabPrimaryVolume
}

/** The engine and run ledger a fork's volume clones run through. */
export interface AttachForkVolumeIo {
  readonly docker: DockerRunner
  readonly supervisor: AttachLedger & Pick<ContainerSupervisor, 'ownerExtraLabels'>
}

/**
 * Names `into` write-ahead, appends it to `clones` (so teardown reaps it whatever fails next) and creates it labelled
 * `role=fork`; returns those labels for its copy helper.
 */
export async function createForkCloneVolume(
  io: AttachForkVolumeIo,
  input: { readonly runId: string; readonly into: LabPrimaryVolume },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<string[]> {
  const { docker, supervisor } = io
  const { runId, into } = input
  const labels = labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: 'fork',
    ...supervisor.ownerExtraLabels(),
  })
  supervisor.claimArtifact(runId, { kind: 'volume', name: into.volumeName, scope: 'fork' })
  clones.push({ volume: into })
  await createLabVolumeClone(docker, { volumeName: into.volumeName, labels }, signal)
  return labels
}

/**
 * {@link createForkCloneVolume}, then the live SQLite `fromVolume` copied into it read-only, as `into.user`, with the
 * fork's `S_0` installed over the live file by the same helper.
 */
export async function cloneAttachForkVolume(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly imageName: string
    readonly fromVolume: string
    readonly into: LabPrimaryVolume
    readonly content: LabVolumeCloneContent
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<void> {
  const { imageName, fromVolume, into, content } = input
  const labels = await createForkCloneVolume(io, input, clones, signal)
  const context = 'lab attach fork volume clone'
  const copy = { into, fromVolume, imageName, labels, context, content }
  await copyIntoLabVolumeClone(io.docker, copy, signal)
}

/** How often a booting fork's container liveness is read while its health check runs. */
const FORK_LIVENESS_POLL_MS = 500

const forkContainerStateSchema = z.object({
  Running: z.boolean(),
  Status: z.string(),
  ExitCode: z.number(),
  OOMKilled: z.boolean(),
})
type ForkContainerState = z.infer<typeof forkContainerStateSchema>

type ForkLiveness =
  | { readonly kind: 'exited'; readonly state: ForkContainerState }
  | { readonly kind: 'aborted' }

/** Polls the fork container's `State` until it stops running (or `signal` aborts); an unreadable state rejects. */
async function watchForkExit(
  docker: DockerRunner,
  containerName: string,
  signal: AbortSignal,
): Promise<ForkLiveness> {
  for (;;) {
    try {
      await sleep(FORK_LIVENESS_POLL_MS, undefined, { signal })
    } catch (err) {
      if (signal.aborted) return { kind: 'aborted' }
      throw err
    }
    const argv = ['inspect', '--type', 'container', '--format', '{{json .State}}', containerName]
    const raw = await docker(argv, signal)
    if (signal.aborted) return { kind: 'aborted' }
    let state: ForkContainerState
    try {
      state = forkContainerStateSchema.parse(JSON.parse(raw.trim()) as unknown)
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err)
      throw new Error(`lab fork container ${containerName} state is unreadable: ${detail}`, {
        cause: err,
      })
    }
    if (!state.Running) return { kind: 'exited', state }
  }
}

/**
 * The fork's health wait ({@link waitForHealthCheck} on `origin` + `healthPath` within `timeoutMs`), raced against its
 * container's liveness: a container that stops running fails at once (status, exit code, OOM kill), and any failure
 * other than the caller's abort is rewrapped with the container's state and sanitized `docker logs --tail` excerpt
 * (`withLabContainerExitDiagnostics`). The losing side is aborted and settled before this returns.
 */
export async function waitForForkHealthOrExit(
  docker: DockerRunner,
  input: {
    readonly origin: string
    readonly healthPath: string
    readonly timeoutMs: number
    readonly containerName: string
  },
  signal: AbortSignal,
): Promise<void> {
  const { origin, healthPath, timeoutMs, containerName } = input
  const race = new AbortController()
  const raced = AbortSignal.any([signal, race.signal])
  const health = waitForHealthCheck(
    origin,
    healthPath,
    timeoutMs,
    { kind: 'ephemeral_fork' },
    raced,
  ).then(() => ({ kind: 'healthy' }) as const)
  const exit = watchForkExit(docker, containerName, raced)
  const first = await Promise.race([health, exit]).then(
    outcome => ({ kind: 'settled', outcome }) as const,
    (error: unknown) => ({ kind: 'failed', error }) as const,
  )
  // The loser stops at once (its rejection is the race's own, never a second failure) and settles before we return.
  race.abort()
  await Promise.allSettled([health, exit])
  let failure: unknown
  if (first.kind === 'failed') failure = first.error
  else
    switch (first.outcome.kind) {
      case 'healthy':
        return
      case 'aborted':
        // Only the caller's signal aborts the watch before the race settles.
        failure = new Error(`lab fork container ${containerName} liveness watch aborted`)
        break
      case 'exited': {
        const { Status, ExitCode, OOMKilled } = first.outcome.state
        failure = new Error(
          `lab fork container ${containerName} stopped before its health check passed ` +
            `(status=${Status} exitCode=${ExitCode} oomKilled=${OOMKilled})`,
        )
        break
      }
      default:
        return assertNever(first.outcome)
    }
  if (signal.aborted) throw failure
  throw await withLabContainerExitDiagnostics(docker, containerName, failure)
}
