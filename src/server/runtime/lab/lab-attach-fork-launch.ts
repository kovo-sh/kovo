/**
 * Attach-mode fork launch pieces (`layer: runtime`, `lab-attach-fork.ts` sibling): the template read from the running
 * primary, where its SQLite data lives, the fork's hardened `docker run` argv, and the fork's write-ahead ledger.
 *
 *   - Data placement: a SQLite file whose most specific covering primary mount (for the file and each of its
 *     `-wal` / `-shm` / `-journal` siblings) is ONE writable named volume is volume-backed primary data rooted at that
 *     volume's target (so `<volTarget>/sub/app.db` qualifies); the fork then mounts its own clone of the volume.
 *   - Run argv: the volume clone replaces the live volume's `--mount` exactly once ({@link forkVolumeMountArgs}),
 *     so the fork never mounts the live data volume; every other writable named volume of the primary (its private
 *     cache / session / var state) is mounted as the fork's own writable clone ({@link cloneAttachAppVolumes}); a bind
 *     mount or a read-only volume is shared with the live primary and rides `readonly` (a fork never writes into live
 *     state); every primary tmpfs is the fork's own fresh `--tmpfs` ({@link attachTmpfsMounts}, `nosuid,nodev`); a
 *     Postgres fork joins only its own bridge, unpublished.
 *     The fork runs under the same bounded memory / CPU / PIDs limits as a lab primary
 *     ({@link resolveLabServiceResourceLimits}, clamped by the operator ceilings).
 *   - Ledger: every fork container and cloned volume is named in the run's write-ahead record before it is created
 *     and dropped only once removed; an attach-only record left with nothing to reap is removed.
 *   - Health: {@link waitForForkHealthOrExit} races the fork's HTTP health wait against its container's liveness, so a
 *     fork that exits while booting fails at once with its state and a sanitized log tail, never at the deadline.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { waitForHealthCheck } from '../../lab-proxy.ts'
import {
  readLabRunRecord,
  removeLabRunRecord,
  writeLabRunRecord,
} from '../sandbox/container-supervisor.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { DbConnection } from './db-plant.ts'
import { ATTACH_SQLITE_FORK_MOUNT } from './lab-attach-sqlite-stage.ts'
import type { LabForkDbEnvLaunch } from './lab-fork-router.ts'
import { withLabContainerExitDiagnostics } from './lab-container-exit-diagnostics.ts'
import {
  copyIntoLabVolumeClone,
  createLabVolumeClone,
  forkVolumeMountArgs,
  labVolumeCloneLabels,
} from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { labServiceMemoryRequest } from './lab-runner-base.ts'
import type { LabPrimaryData, LabPrimaryVolume } from './lab-runner-base.ts'
import { resolveLabServiceResourceLimits } from './lab-runner-boot.ts'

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

/** A primary tmpfs the fork gets its own fresh copy of: its target and the safe subset of its mount options. */
export interface AttachTmpfsMount {
  readonly target: string
  readonly options: readonly string[]
}

export type PrimaryUser =
  | { readonly kind: 'non_root'; readonly user: string }
  | { readonly kind: 'root' }

/** Everything one attach fork launch needs, read once from the running primary. */
export interface AttachForkTemplate {
  readonly image: string
  readonly primaryContainer: { readonly name: string; readonly id: string }
  readonly env: Readonly<Record<string, string>>
  readonly entrypoint: readonly string[]
  readonly cmd: readonly string[]
  readonly workdir: string
  readonly user: PrimaryUser
  readonly mounts: readonly AttachMount[]
  /** Every primary tmpfs (`Mounts` `Type: tmpfs` and `HostConfig.Tmpfs`, one per target). */
  readonly tmpfs: readonly AttachTmpfsMount[]
  readonly networks: readonly string[]
  readonly internalPort: number
}

/** tmpfs flags a fork keeps verbatim (`suid`, `dev` and any other option are dropped; `nosuid,nodev` always ride). */
const TMPFS_FLAGS: ReadonlySet<string> = new Set(['rw', 'ro', 'exec', 'noexec', 'nosuid', 'nodev'])
/** tmpfs `key=value` options a fork keeps (an alphanumeric value only: a size, an octal mode, an id or a count). */
const TMPFS_VALUED: ReadonlySet<string> = new Set(['size', 'mode', 'nr_inodes', 'uid', 'gid'])

const isAlnum = (value: string): boolean =>
  value !== '' &&
  [...value].every(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))

/** The safe subset of a primary tmpfs's comma-separated options, always `nosuid,nodev`. */
function safeTmpfsOptions(raw: string): string[] {
  const kept = new Set<string>()
  for (const option of raw.split(',')) {
    const eq = option.indexOf('=')
    if (eq < 0 ? TMPFS_FLAGS.has(option) : TMPFS_VALUED.has(option.slice(0, eq)) && isAlnum(option.slice(eq + 1)))
      kept.add(option)
  }
  kept.add('nosuid')
  kept.add('nodev')
  return [...kept]
}

/**
 * The primary's tmpfs mounts, one per normalized target: `HostConfig.Tmpfs` (`--tmpfs`, with its options) first, then
 * any `Mounts` entry of `Type: tmpfs` (`--mount type=tmpfs`, read-only when `RW` is false). A target the fork's
 * `--tmpfs <target>:<options>` argv cannot carry (relative, or holding `:` / `,`) throws: never a silently dropped tmpfs.
 */
export function attachTmpfsMounts(mounts: unknown, hostTmpfs: unknown): AttachTmpfsMount[] {
  const byTarget = new Map<string, AttachTmpfsMount>()
  const add = (target: string, options: string): void => {
    if (!posix.isAbsolute(target) || target.includes(':') || target.includes(','))
      throw new Error(`lab attach fork: primary tmpfs target ${JSON.stringify(target)} is not forkable`)
    const normalized = posix.normalize(target)
    if (!byTarget.has(normalized))
      byTarget.set(normalized, { target: normalized, options: safeTmpfsOptions(options) })
  }
  if (hostTmpfs !== null && typeof hostTmpfs === 'object' && !Array.isArray(hostTmpfs))
    for (const [target, options] of Object.entries(hostTmpfs))
      add(target, typeof options === 'string' ? options : '')
  for (const m of Array.isArray(mounts) ? (mounts as unknown[]) : []) {
    if (m === null || typeof m !== 'object') continue
    const { Type, Destination, RW } = m as Record<string, unknown>
    if (Type === 'tmpfs' && typeof Destination === 'string') add(Destination, RW === false ? 'ro' : '')
  }
  return [...byTarget.values()]
}

/** Whether mount target `target` covers absolute path `path` (the path itself or anything beneath it). */
const mountCovers = (target: string, path: string): boolean => {
  const t = posix.normalize(target)
  return t === '/' || path === t || path.startsWith(`${t}/`)
}

/** The most specific primary mount covering `path` (longest normalized target), or null. */
function coveringMount(t: AttachForkTemplate, path: string): AttachMount | null {
  let best: AttachMount | null = null
  for (const m of t.mounts)
    if (
      mountCovers(m.target, path) &&
      (best === null || posix.normalize(m.target).length > posix.normalize(best.target).length)
    )
      best = m
  return best
}

/**
 * The SQLite live file's data as shared primary data: when the file and each of its journal siblings sit under the
 * SAME most specific covering mount and that mount is a writable named volume of a non-root primary, the volume
 * (rooted at its own target, however deep the file sits beneath it) is the data the fork clones; anything else (a
 * bind mount, tmpfs or rootfs file) is `none` -> host-staged.
 */
export function attachPrimaryData(t: AttachForkTemplate, live: DbConnection): LabPrimaryData {
  if (live.engine !== 'sqlite' || t.user.kind !== 'non_root' || !posix.isAbsolute(live.file))
    return { kind: 'none' }
  const file = posix.normalize(live.file)
  const [volume, ...siblings] = [file, `${file}-wal`, `${file}-shm`, `${file}-journal`].map(p =>
    coveringMount(t, p),
  )
  if (volume?.kind !== 'volume' || volume.readOnly || siblings.some(m => m !== volume))
    return { kind: 'none' }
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
  | { readonly kind: 'clone'; readonly live: LabPrimaryVolume; readonly cloneName: string }

/**
 * Where an attach fork joins: the stack's own network with its port published on host loopback, or (a Postgres fork)
 * only its own `--internal` bridge, reached through a one-way ingress relay that publishes the port instead.
 */
export type AttachForkNetwork =
  | { readonly kind: 'live_published'; readonly name: string }
  | { readonly kind: 'isolated'; readonly name: string }

/** Whether primary mount `m` is the live data volume the fork's clone replaces (the one mount the fork may write). */
function isClonedLiveVolume(m: AttachMount, volume: AttachForkVolumeMount): boolean {
  if (volume.kind === 'live_mounts' || m.kind !== 'volume') return false
  return (
    m.name === volume.live.volumeName &&
    posix.normalize(m.target) === posix.normalize(volume.live.dataDir)
  )
}

/**
 * The fork's hardened `docker run` argv (every value from the inspected primary rides as one argv element): bounded
 * cgroup limits, every writable named volume swapped for its per-fork clone (the SQLite data volume's, or one of
 * `appVolumes`: a writable live volume with neither throws), every bind / read-only volume `readonly`, and each primary
 * tmpfs as the fork's own `--tmpfs` (one colliding with any other fork mount target throws).
 */
export function buildAttachForkRunArgs(input: {
  readonly runId: string
  readonly containerName: string
  readonly template: AttachForkTemplate
  readonly forkNetwork: AttachForkNetwork
  readonly forkUser: string
  readonly rewrite: LabForkDbEnvLaunch
  /** The streamed SQLite fork snapshot's mount (its private host dir at `/kovo-sqlite-fork`, or its file). */
  readonly staged: StagedForkMount
  readonly volume: AttachForkVolumeMount
  /** The per-fork clone of every other writable named volume ({@link cloneAttachAppVolumes}). */
  readonly appVolumes: readonly AttachAppVolumeClone[]
  readonly owner: Record<string, string>
  /** Operator env holding the `KOVO_LAB_MAX_*` ceilings the fork's limits clamp to. */
  readonly env: NodeJS.ProcessEnv
}): string[] {
  const { template: t } = input
  const limits = resolveLabServiceResourceLimits(
    { memoryLimit: labServiceMemoryRequest({}, {}, true) },
    {},
    input.env,
  )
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
    input.forkNetwork.name,
    ...(input.forkNetwork.kind === 'live_published'
      ? ['--publish', `127.0.0.1:0:${t.internalPort}`]
      : []),
    '--pull',
    'never',
    ...['--memory', limits.memoryLimit, '--memory-swap', limits.memoryLimit],
    ...['--cpus', limits.cpus, '--pids-limit', String(limits.pidsLimit)],
  )
  const { volume } = input
  let mountArgs: string[] = []
  for (const m of t.mounts) {
    if (m.kind === 'bind' || m.readOnly) {
      const source =
        m.kind === 'volume' ? `type=volume,source=${m.name}` : `type=bind,source=${m.source}`
      mountArgs.push('--mount', `${source},target=${m.target},readonly`)
      continue
    }
    // The SQLite data volume rides writable here and is swapped for its clone below.
    const clone = isClonedLiveVolume(m, volume)
      ? m.name
      : input.appVolumes.find(c => c.live === m.name && c.target === posix.normalize(m.target))
          ?.cloneName
    if (clone === undefined)
      throw new Error(`lab attach fork: writable volume ${m.name} at ${m.target} has no per-fork clone`)
    mountArgs.push('--mount', `type=volume,source=${clone},target=${m.target}`)
  }
  switch (volume.kind) {
    case 'live_mounts':
      break
    case 'clone':
      mountArgs = forkVolumeMountArgs(mountArgs, volume.live, volume.cloneName)
      break
    default:
      return assertNever(volume)
  }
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
  const [entrypoint, ...entryArgs] = t.entrypoint
  if (entrypoint !== undefined) argv.push('--entrypoint', entrypoint)
  argv.push(t.image, ...entryArgs, ...t.cmd)
  return argv
}

/** One engine artifact an attach fork owns: its container or its cloned data volume. */
export type AttachForkArtifact =
  | { readonly kind: 'container'; readonly name: string }
  | { readonly kind: 'volume'; readonly name: string }

type AttachLedger = Pick<ContainerSupervisor, 'stateDir' | 'ownerPid'>

/** Name a fork artifact in the run's write-ahead record (created owner-only; network `''` is never removed). */
export function writeAheadAttachFork(
  supervisor: AttachLedger,
  runId: string,
  artifact: AttachForkArtifact,
): void {
  const record = readLabRunRecord(supervisor.stateDir, runId)
  if (record !== null && record.pid !== supervisor.ownerPid)
    throw new Error(
      `lab attach fork: run ${runId} write-ahead record is owned by pid ${record.pid}`,
    )
  const now = Date.now()
  const base = record ?? {
    version: 1 as const,
    runId,
    networkName: '',
    containerIds: [],
    containerNames: [],
    volumes: [],
    startedAt: now,
  }
  writeLabRunRecord(supervisor.stateDir, {
    ...base,
    containerNames:
      artifact.kind === 'container' ? [...base.containerNames, artifact.name] : base.containerNames,
    volumes: artifact.kind === 'volume' ? [...base.volumes, artifact.name] : base.volumes,
    pid: supervisor.ownerPid,
    updatedAt: now,
  })
}

/** Drop a removed fork artifact from the record; an attach-only record left with nothing to reap is removed. */
export function forgetAttachForkArtifact(
  supervisor: AttachLedger,
  runId: string,
  artifact: AttachForkArtifact,
): void {
  const record = readLabRunRecord(supervisor.stateDir, runId)
  if (record === null || record.pid !== supervisor.ownerPid) return
  const containerNames = record.containerNames.filter(
    n => artifact.kind !== 'container' || n !== artifact.name,
  )
  const volumes = record.volumes.filter(v => artifact.kind !== 'volume' || v !== artifact.name)
  const empty = containerNames.length === 0 && volumes.length === 0 && record.networkName === ''
  if (empty && (record.images ?? []).length === 0 && record.proxyDir === undefined) {
    removeLabRunRecord(supervisor.stateDir, runId)
    return
  }
  writeLabRunRecord(supervisor.stateDir, {
    ...record,
    containerNames,
    volumes,
    updatedAt: Date.now(),
  })
}

/** A writable live named volume the fork mounts as its own clone (never the live volume). */
export interface AttachAppVolumeClone {
  readonly live: string
  /** The normalized mount target. */
  readonly target: string
  readonly cloneName: string
}

/** One per-fork clone volume: named write-ahead before `volume create`, `created` once the engine made it. */
export interface AttachForkVolumeClone {
  readonly volume: LabPrimaryVolume
  created: boolean
}

/** The engine and run ledger a fork's volume clones run through. */
export interface AttachForkVolumeIo {
  readonly docker: DockerRunner
  readonly supervisor: AttachLedger & Pick<ContainerSupervisor, 'ownerExtraLabels'>
}

/**
 * Names `into` write-ahead, appends it to `clones` (so teardown reaps it whatever fails next), creates it labelled
 * `role=fork` and copies the live `fromVolume` into it read-only (`copyIntoLabVolumeClone`, as `into.user`).
 */
export async function cloneAttachForkVolume(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly imageName: string
    readonly fromVolume: string
    readonly into: LabPrimaryVolume
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<void> {
  const { docker, supervisor } = io
  const { runId, imageName, fromVolume, into } = input
  const labels = labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: 'fork',
    ...supervisor.ownerExtraLabels(),
  })
  writeAheadAttachFork(supervisor, runId, { kind: 'volume', name: into.volumeName })
  const clone: AttachForkVolumeClone = { volume: into, created: false }
  clones.push(clone)
  await createLabVolumeClone(docker, { volumeName: into.volumeName, labels }, signal)
  clone.created = true
  const context = 'lab attach fork volume clone'
  await copyIntoLabVolumeClone(docker, { into, fromVolume, imageName, labels, context }, signal)
}

/**
 * Clones every writable named volume of the primary other than the SQLite data volume (its private cache / session /
 * var state: a volume shared with any other running container already refused the fork at admission) into a fresh
 * per-fork volume owned by `forkUser`, appending each to `clones`; returns the mounts {@link buildAttachForkRunArgs}
 * swaps in.
 */
export async function cloneAttachAppVolumes(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly template: AttachForkTemplate
    readonly forkUser: string
    readonly volume: AttachForkVolumeMount
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<AttachAppVolumeClone[]> {
  const { runId, template, forkUser, volume } = input
  const cloned: AttachAppVolumeClone[] = []
  for (const m of template.mounts) {
    if (m.kind !== 'volume' || m.readOnly || isClonedLiveVolume(m, volume)) continue
    const target = posix.normalize(m.target)
    const into: LabPrimaryVolume = {
      kind: 'volume',
      volumeName: labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex')),
      volumeNonce: '',
      dataDir: target,
      baselineVolume: null,
      user: forkUser,
    }
    const clone = { runId, imageName: template.image, fromVolume: m.name, into }
    await cloneAttachForkVolume(io, clone, clones, signal)
    cloned.push({ live: m.name, target, cloneName: into.volumeName })
  }
  return cloned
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
  const health = waitForHealthCheck(origin, healthPath, timeoutMs, Date.now(), raced).then(
    () => ({ kind: 'healthy' }) as const,
  )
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
