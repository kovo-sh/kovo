/**
 * Attach-mode fork launch pieces (`layer: runtime`, `lab-attach-fork.ts` sibling): the template read from the running
 * primary, where its SQLite data lives, the fork's hardened `docker run` argv, and the fork's write-ahead ledger.
 *
 *   - Data placement: a SQLite file whose most specific covering primary mount (for the file and each of its
 *     `-wal` / `-shm` / `-journal` siblings) is ONE writable named volume is volume-backed primary data rooted at that
 *     volume's target (so `<volTarget>/sub/app.db` qualifies); the fork then mounts its own clone of the volume.
 *   - Run argv: the volume clone replaces the live volume's `--mount` exactly once ({@link forkVolumeMountArgs}),
 *     so the fork never mounts the live data volume; every other primary mount is shared with the live primary and
 *     rides `readonly` (a fork never writes into live state); a Postgres fork joins only its own bridge, unpublished.
 *     The fork runs under the same bounded memory / CPU / PIDs limits as a lab primary
 *     ({@link resolveLabServiceResourceLimits}, clamped by the operator ceilings).
 *   - Ledger: every fork container and cloned volume is named in the run's write-ahead record before it is created
 *     and dropped only once removed; an attach-only record left with nothing to reap is removed.
 */
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import {
  readLabRunRecord,
  removeLabRunRecord,
  writeLabRunRecord,
} from '../sandbox/container-supervisor.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { DbConnection } from './db-plant.ts'
import { ATTACH_SQLITE_FORK_MOUNT } from './lab-attach-sqlite-stage.ts'
import type { LabForkDbEnvLaunch } from './lab-fork-router.ts'
import { forkVolumeMountArgs } from './lab-fork-volume-clone.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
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
  readonly networks: readonly string[]
  readonly internalPort: number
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
 * cgroup limits, and every primary mount except the cloned data volume mounted `readonly`.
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
    const source =
      m.kind === 'volume' ? `type=volume,source=${m.name}` : `type=bind,source=${m.source}`
    const writable = !m.readOnly && isClonedLiveVolume(m, volume)
    mountArgs.push('--mount', `${source},target=${m.target}${writable ? '' : ',readonly'}`)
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
