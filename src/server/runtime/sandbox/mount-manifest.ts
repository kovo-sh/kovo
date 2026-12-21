/**
 * The ONE worker-container mount contract: every `--mount` a sibling container receives is a `MOUNTS` row (target +
 * access) rendered by the single `toMountArg` producer, which translates a server-side path into the daemon's view of
 * it (plain bind, DooD `host_bind` translation, or DooD `volume-subpath`). Host-side backing dirs come from
 * `allocateMountDir` and are handed to container UID 10001 by `normalizePermissions`, which fails closed (throws) when
 * the host cannot `chown` / `chgrp` a path instead of handing the worker a mount it cannot read.
 *
 * Containers run under `umask 0007` (`worker/bridge.ts`); host-created paths never rely on the host umask: every mode
 * below is applied with an explicit `chmod`, so a `umask 077` host still yields container-readable trees.
 */
import { chownSync, existsSync, mkdtempSync, realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { VERIFY_RPC_CONTAINER_DIR } from '../../core/ports/runtime-and-boundary.ts'
import { PTC_CONTAINER_DIR } from '../tools/ptc-rpc.ts'
import {
  applyWorkerGroupMode,
  isContainerUid10001,
  prepareSessionScratchDir,
  relativeScratchSubpath,
  resolveDoodScratchConfig,
  resolveWorkerSharedGid,
} from './worker-backend-docker.ts'
import { cachedWorkerPortabilityPlan, withBindRelabel } from './worker-backend-portability.ts'
import type { WorkerHost } from './worker-backend-types.ts'
import { WORKER_IPC_CONTAINER_DIR } from './worker-ipc.ts'

/** Non-root UID every worker container runs as (`--user 10001:10001`). */
export const WORKER_UID = 10001

/** The pinned worker image tag (`resolveWorkerImage` default; `kovo-runtime-smoke` boots the same image). */
export const WORKER_IMAGE_TAG = 'kovo-worker:v4'

interface MountSpec {
  /** Absolute container path. */
  readonly target: string
  readonly readonly: boolean
}

/** Every worker-container mount point: the parity test and the Docker smoke probe both assert against this table. */
export const MOUNTS = {
  repos: { target: '/repos', readonly: true },
  rpc: { target: VERIFY_RPC_CONTAINER_DIR, readonly: true },
  ptc: { target: PTC_CONTAINER_DIR, readonly: true },
  ipc: { target: WORKER_IPC_CONTAINER_DIR, readonly: false },
  scratch: { target: '/kovo-scratch', readonly: false },
  shared: { target: '/kovo-shared', readonly: true },
  /** Generated proof-script SDK (`kovo.d.ts` + oracle recipes): the shared plane's `kovo-sdk/`, read-only. */
  sdk: { target: '/kovo-sdk', readonly: true },
  /** Nonce read/write probe dir (`daemon-profile.ts`): the only mount of the throwaway probe container. */
  mountProbe: { target: '/kovo-mount-probe', readonly: false },
} as const satisfies Record<string, MountSpec>

/**
 * `['--mount', <spec>]` for one mount (long syntax only: a missing bind source fails fast instead of Docker
 * auto-creating a root-owned dir). Under DooD the path must sit inside `KOVO_CONTAINER_SCRATCH_DIR` (throws otherwise):
 * a server-container path is meaningless to the sibling daemon. Bind specs carry the engine's SELinux `:Z` relabel
 * (`relabel=private`) when the runtime profile requires it.
 */
export function toMountArg(spec: MountSpec, hostPath: string, env: NodeJS.ProcessEnv): string[] {
  const { target, readonly } = spec
  if (/[\0,\r\n]/.test(target) || !target.startsWith('/') || posix.normalize(target) !== target) {
    throw new Error('Invalid worker container mount target.')
  }
  const suffix = readonly ? ',readonly' : ''
  const config = resolveDoodScratchConfig(env)
  if (!config) {
    if (/[\0,\r\n]/.test(hostPath)) throw new Error('Invalid host mount path.')
    const source = realpathSync(hostPath)
    if (/[\0,\r\n]/.test(source)) throw new Error('Invalid resolved host mount path.')
    return ['--mount', bindSpec(`type=bind,source=${source},target=${target}${suffix}`, env)]
  }
  const rel = relativeScratchSubpath(config.containerScratchDir, hostPath)
  if (config.mode === 'host_bind') {
    const source = posix.join(config.hostScratchDir, rel)
    return ['--mount', bindSpec(`type=bind,source=${source},target=${target}${suffix}`, env)]
  }
  return [
    '--mount',
    `type=volume,source=${config.volumeName},target=${target},volume-subpath=${rel}${suffix}`,
  ]
}

function bindSpec(spec: string, env: NodeJS.ProcessEnv): string {
  return withBindRelabel(spec, cachedWorkerPortabilityPlan(env).bindRelabel)
}

export type MountPermissionKind = 'ro-dir' | 'rw-dir' | 'file' | 'socket'

const OWNER_ONLY_MODES: Record<MountPermissionKind, number> = {
  'ro-dir': 0o700,
  'rw-dir': 0o700,
  file: 0o600,
  socket: 0o600,
}
const SHARED_GROUP_MODES: Record<MountPermissionKind, number> = {
  'ro-dir': 0o750,
  'rw-dir': 0o770,
  file: 0o640,
  socket: 0o660,
}

/** Owner-only modes when the host is UID 10001 (same uid as the worker) or root (it `chown`s to 10001). */
function ownerOnlyHost(): boolean {
  return isContainerUid10001() || process.getuid?.() === 0
}

/**
 * Hand one host path to container UID 10001 with explicit modes (never the host umask): a root host `chown`s it to
 * `10001:10001`; any other host re-groups it to the shared worker GID (`--group-add`) and grants that group access.
 * Every `chown` / `chgrp` / `chmod` failure throws.
 */
export function normalizePermissions(
  path: string,
  kind: MountPermissionKind,
  sharedGid: number | null,
): void {
  const mode = (ownerOnlyHost() ? OWNER_ONLY_MODES : SHARED_GROUP_MODES)[kind]
  applyWorkerGroupMode(path, mode, sharedGid)
  if (process.getuid?.() === 0) chownSync(path, WORKER_UID, WORKER_UID)
}

/** `/dev/shm` create failures that fall back to the OS temp dir (absent, read-only, full, or permission-refused). */
function isRecoverableShmCode(code: string | undefined): boolean {
  switch (code) {
    case 'EACCES':
    case 'EPERM':
    case 'EROFS':
    case 'ENOSPC':
    case 'ENOENT':
      return true
    default:
      return false
  }
}

/**
 * A fresh private backing dir for one mount: a per-session subdir of the DooD scratch root when sibling-container
 * scratch is configured (the only place a sibling daemon can see), else a RAM-backed `/dev/shm` temp dir (the OS temp
 * dir when `/dev/shm` is absent or refuses the create). Returned as a realpath.
 */
export function allocateMountDir(
  env: NodeJS.ProcessEnv,
  input: { readonly sessionId: string; readonly subdir: string; readonly prefix: string },
): string {
  if (resolveDoodScratchConfig(env)) {
    return realpathSync(prepareSessionScratchDir(input.sessionId, input.subdir, env))
  }
  if (existsSync('/dev/shm')) {
    try {
      return realpathSync(mkdtempSync(join('/dev/shm', input.prefix)))
    } catch (error) {
      if (!isRecoverableShmCode((error as NodeJS.ErrnoException).code)) throw error
    }
  }
  return realpathSync(mkdtempSync(join(tmpdir(), input.prefix)))
}

/** A read-only-mounted backing dir (`allocateMountDir`), tracked for process-exit cleanup and handed to UID 10001. */
function allocateTrackedRoDir(host: WorkerHost, input: Parameters<typeof allocateMountDir>[1]) {
  const dir = allocateMountDir(host.env, input)
  host.trackLiveStagedRepoDir(dir)
  normalizePermissions(dir, 'ro-dir', resolveWorkerSharedGid(host.env))
  return dir
}

/** Per-container `/kovo-ptc` host dir, tracked for process-exit cleanup. */
export function allocatePtcHostDir(host: WorkerHost, sessionId: string): string {
  return allocateTrackedRoDir(host, { sessionId, subdir: 'ptc', prefix: 'kovo-ptc-' })
}

/** Explicit modes of a staged read-only `/repos` tree (owner-only when the host already is UID 10001). */
export function stagedRepoModes(): { readonly dir: number; readonly file: number } {
  return isContainerUid10001() ? { dir: 0o700, file: 0o600 } : { dir: 0o755, file: 0o644 }
}
