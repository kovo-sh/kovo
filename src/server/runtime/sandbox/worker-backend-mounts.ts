/**
 * Worker container bind-mount argument builders, split from the `worker-backend.ts` host-policy facade: the
 * read-only `/repos` mount, the per-session verification RPC mount at `/kovo-rpc`, the sticky private
 * `/kovo-scratch` (RW) mount, the run-shared host-written `/kovo-shared` (RO) plane with its generated SDK also at
 * `/kovo-sdk` (RO), and their DooD scratch translation. Callers pass the resolved
 * host env explicitly; the facade remains the single `process.env` root.
 */
import { randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import {
  chmodSync,
  chownSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fchownSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  realpathSync,
  rmSync,
  statSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_TOKEN_NAME,
} from '../../core/ports/runtime-and-boundary.ts'
import { liveStagedScratchDirRegistry } from '../../core/scratch/live-staged-scratch-dirs.ts'
import { mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import {
  ensureRunScratchRoot,
  RUN_SCRATCH_DIRNAME,
  runScratchRootIn,
} from '../../core/scratch/run-scratch-root.ts'
import { MOUNTS, toMountArg, WORKER_UID } from './mount-manifest.ts'
import {
  cleanupSessionSubdir,
  prepareSessionScratchDir,
  resolveDoodScratchConfig,
  resolveWorkerSharedGid,
} from './worker-backend-docker.ts'
import { resolveStageLimits } from './worker-backend-helpers.ts'
import type { PreparedReposMount, StageReposLimits, WorkerHost } from './worker-backend-types.ts'

const scratchMounted = channel('sandbox.dood_scratch_mounted')
/** Container path of a worker's private read/write scratch (`KOVO_SCRATCH`). */
export const WORKER_SCRATCH_MOUNT_TARGET = MOUNTS.scratch.target
/** Container path of the run-shared, host-written plane (`KOVO_SHARED`): wire index + archived page bundles. */
export const WORKER_SHARED_MOUNT_TARGET = MOUNTS.shared.target
/** Container path of the generated proof-script SDK (`KOVO_SDK`): the shared plane's `kovo-sdk/`, read-only. */
export const WORKER_SDK_MOUNT_TARGET = MOUNTS.sdk.target
/** Subdirectory of the run-shared plane holding the generated SDK docs (also mounted at `/kovo-sdk`). */
export const RUN_SHARED_SDK_DIRNAME = 'kovo-sdk'
/** Directory name of the run-shared plane under the run scratch root (sibling of every `ws-*`, never nested). */
const RUN_SHARED_DIRNAME = 'shared'
/** Directory of run-keyed scratch roots under `KOVO_CONTAINER_SCRATCH_DIR` in DooD (Compose) mode. */
const DOOD_RUN_SCRATCH_DIRNAME = 'runs'

export interface WorkerScratchMountOptions {
  /** Private host directory mounted read/write for one container's lifetime. */
  scratchDir?: string
  /** Run-shared host-written plane mounted read-only at `/kovo-shared` in every workspace of the run. */
  sharedDir?: string
}

export function hasWorkerScratchMount(options?: WorkerScratchMountOptions): boolean {
  return options?.scratchDir !== undefined || options?.sharedDir !== undefined
}

function workerScratchConfig(env: NodeJS.ProcessEnv) {
  const config = resolveDoodScratchConfig(env)
  if (!config && env.DOCKER_HOST?.trim().startsWith('tcp://')) {
    throw new Error(
      'TCP Docker scratch mounts require KOVO_HOST_SCRATCH_DIR or KOVO_WORKER_SCRATCH_VOLUME.',
    )
  }
  return config
}

/**
 * The parent of every run-keyed scratch root: `<containerScratchDir>/runs` when DooD scratch translation is configured
 * (a `<dataDir>/scratch` root on the server's data volume is unreachable from sibling containers, so Compose runs
 * would silently fall back to ephemeral scratch), else `<dataDir>/scratch`. The orphan sweep scans this parent.
 */
export function resolveRunScratchParent(dataDir: string, env: NodeJS.ProcessEnv): string {
  const dood = resolveDoodScratchConfig(env)
  return dood
    ? join(dood.containerScratchDir, DOOD_RUN_SCRATCH_DIRNAME)
    : join(dataDir, RUN_SCRATCH_DIRNAME)
}

/**
 * The ONE DooD-aware run scratch root (`<parent>/<runId>`, see `resolveRunScratchParent`) shared by producers (sticky
 * workspaces), the run-file viewer, and the orphan sweep; `null` when `runId` is not a custody token.
 */
export function resolveRunScratchRoot(
  dataDir: string,
  runId: string,
  env: NodeJS.ProcessEnv,
): string | null {
  return runScratchRootIn(resolveRunScratchParent(dataDir, env), runId)
}

/**
 * The run scratch root (`resolveRunScratchRoot`) a sticky workspace can live under, or `null` when DooD scratch
 * translation cannot reach it (it must sit inside `KOVO_CONTAINER_SCRATCH_DIR` to be mountable into a sibling).
 */
function mountableRunScratchRoot(env: NodeJS.ProcessEnv, runScratchDir: string): string | null {
  const dood = workerScratchConfig(env)
  if (dood && !isWithinDir(resolve(dood.containerScratchDir), resolve(runScratchDir))) return null
  return ensureRunScratchRoot(runScratchDir)
}

/**
 * Own the backing tree separately from the RPC directory, which the worker can only see read-only. With a mountable
 * `runScratchDir` the tree is a fresh `<runScratchDir>/ws-*` that `cleanup()` only unregisters (`persistent: true`):
 * it outlives the lane for the run-file viewer and the orphan sweep owns its retention. Otherwise it is an ephemeral
 * session / temp dir that `cleanup()` removes.
 */
export function prepareStickyScratchDir(env: NodeJS.ProcessEnv, runScratchDir?: string) {
  const uid = process.getuid?.()
  const sharedGid = resolveWorkerSharedGid(env)
  if (uid !== 0 && uid !== WORKER_UID && sharedGid === null) {
    throw new Error('Worker scratch requires UID 10001 or a shared worker group.')
  }
  const runRoot = runScratchDir === undefined ? null : mountableRunScratchRoot(env, runScratchDir)
  const root = realpathSync(
    runRoot !== null
      ? mkdtempSync(join(runRoot, 'ws-'))
      : workerScratchConfig(env)
        ? prepareSessionScratchDir(`repl-${randomUUID()}`, undefined, env)
        : mkdtempSync(join(tmpdir(), 'kovo-repl-')),
  )
  const persistent = runRoot !== null
  const scratchDir = join(root, 'scratch')
  const liveScratchDirs = liveStagedScratchDirRegistry()
  const remove = () => {
    try {
      rmSync(root, { recursive: true, force: true })
    } finally {
      liveScratchDirs.delete(root)
    }
  }
  const cleanup = persistent ? () => void liveScratchDirs.delete(root) : remove
  try {
    chmodSync(root, 0o700)
    // Precreate the spill and explore-archive directories so a host with a different UID can unlink worker-owned
    // files. Setgid makes every host-written file inherit the shared worker group (`ensureWorkerReadablePath`
    // then only adds the group read bit); `resolvePrivateWorkerDir` checks only the 0o777 permission bits.
    for (const dir of [scratchDir, join(scratchDir, 'outputs'), join(scratchDir, 'exchanges')]) {
      mkdirSync(dir, { mode: 0o700 })
      if (uid === 0) chownSync(dir, WORKER_UID, WORKER_UID)
      else if (sharedGid !== null) {
        chownSync(dir, -1, sharedGid)
        chmodSync(dir, 0o2770)
      }
    }
    liveScratchDirs.add(root)
    return { scratchDir, cleanup, persistent }
  } catch (error) {
    remove()
    throw error
  }
}

/**
 * Prepare the run-shared plane every workspace of one run mounts read-only at `/kovo-shared`: the host (explore
 * rounds, browser WireTap) writes the shared wire index and archived page bundles here; containers only read. With a
 * mountable `runScratchDir` it is `<runScratchDir>/shared` (a sibling of every `ws-*`, never nested inside a
 * per-worker `/kovo-scratch`, so a workspace `rmSync` never hits a busy mount), reused across seam sandboxes of the run
 * and retained by the orphan sweep (`persistent: true`, `cleanup()` only unregisters). Otherwise it is an ephemeral
 * session / temp dir `cleanup()` removes. The root stays private to the worker uid / shared group (`0o750` /
 * `0o2750`) so the read-only mount validation (`resolvePrivateWorkerDir`) accepts it.
 */
export function prepareRunSharedDir(env: NodeJS.ProcessEnv, runScratchDir?: string) {
  const uid = process.getuid?.()
  const sharedGid = resolveWorkerSharedGid(env)
  if (uid !== 0 && uid !== WORKER_UID && sharedGid === null) {
    throw new Error('Worker shared plane requires UID 10001 or a shared worker group.')
  }
  const runRoot = runScratchDir === undefined ? null : mountableRunScratchRoot(env, runScratchDir)
  let root: string
  if (runRoot !== null) {
    mkdirSync(join(runRoot, RUN_SHARED_DIRNAME), { recursive: true, mode: 0o700 })
    root = realpathSync(join(runRoot, RUN_SHARED_DIRNAME))
    if (dirname(root) !== runRoot)
      throw new Error('Run shared plane resolves outside its run root.')
  } else {
    root = realpathSync(
      workerScratchConfig(env)
        ? prepareSessionScratchDir(`shared-${randomUUID()}`, undefined, env)
        : mkdtempSync(join(tmpdir(), 'kovo-shared-')),
    )
  }
  const persistent = runRoot !== null
  const liveScratchDirs = liveStagedScratchDirRegistry()
  const remove = () => {
    try {
      rmSync(root, { recursive: true, force: true })
    } finally {
      liveScratchDirs.delete(root)
    }
  }
  const cleanup = persistent ? () => void liveScratchDirs.delete(root) : remove
  try {
    if (uid === 0) {
      chownSync(root, WORKER_UID, WORKER_UID)
      chmodSync(root, 0o750)
    } else if (sharedGid !== null && uid !== WORKER_UID) {
      chownSync(root, -1, sharedGid)
      chmodSync(root, 0o2750)
    } else chmodSync(root, 0o750)
    // Every plane carries its SDK dir, so every workspace mounting the plane also mounts `/kovo-sdk`.
    mkdirShared(join(root, RUN_SHARED_SDK_DIRNAME))
    liveScratchDirs.add(root)
    return { sharedDir: root, cleanup, persistent }
  } catch (error) {
    if (!persistent) remove()
    throw error
  }
}

/**
 * Make one host-written file or directory under a worker scratch mount readable (directories: traversable) by the
 * container UID 10001, from attested runtime values only (no env): a root host hands it to `10001:10001`; any other
 * host copies the mount root's group (the shared worker group `prepareStickyScratchDir` set) and grants that group
 * read (+ setgid on directories). A UID 10001 host already owns what it writes. "Other" bits are cleared, never
 * widened. Symlinks, hard-linked files and paths resolving outside `mountRoot` are refused; every failure throws.
 */
export function ensureWorkerReadablePath(path: string, mountRoot: string): void {
  const uid = process.getuid?.()
  if (uid === undefined || uid === WORKER_UID) return
  const root = realpathSync(mountRoot)
  const parent = realpathSync(dirname(path))
  if (!isWithinDir(root, parent))
    throw new Error('Worker-readable path resolves outside its scratch mount.')
  const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
  const fd = openSync(join(parent, basename(path)), flags)
  try {
    const st = fstatSync(fd)
    const dir = st.isDirectory()
    if (!dir && !(st.isFile() && st.nlink === 1)) {
      throw new Error(
        'Worker-readable scratch path must be a directory or a single-link regular file.',
      )
    }
    if (uid === 0) {
      if (st.uid !== WORKER_UID || st.gid !== WORKER_UID) fchownSync(fd, WORKER_UID, WORKER_UID)
    } else {
      const gid = statSync(root).gid
      if (st.gid !== gid) fchownSync(fd, -1, gid)
    }
    const mode = st.mode & 0o7777
    const grant = uid === 0 ? (dir ? 0o500 : 0o400) : dir ? 0o2050 : 0o040
    const next = (mode | grant) & ~0o7
    if (next !== mode) fchmodSync(fd, next)
  } finally {
    closeSync(fd)
  }
}

function resolvePrivateWorkerDir(
  path: string,
  readonly: boolean,
  sharedGid: number | null,
): string {
  if (!isAbsolute(path) || /[\0,\r\n:]/.test(path) || path.split('/').includes('..')) {
    throw new Error('Invalid worker scratch or shared mount path.')
  }
  const resolved = realpathSync(path)
  const tempRoot = tmpdir()
  if (
    resolved === '/' ||
    (existsSync(tempRoot) && resolved === realpathSync(tempRoot)) ||
    /[\0,\r\n:]/.test(resolved)
  ) {
    throw new Error('Worker scratch and shared mounts require a private subdirectory.')
  }
  const stat = statSync(resolved)
  if (!stat.isDirectory()) throw new Error('Worker scratch and shared mounts require a directory.')
  const { uid, gid, mode } = stat
  const workerGroup = gid === WORKER_UID || gid === sharedGid
  const access = uid === WORKER_UID ? (mode >> 6) & 0o7 : workerGroup ? (mode >> 3) & 0o7 : 0
  const required = readonly ? 0o5 : 0o7
  if ((mode & 0o7) !== 0 || (!readonly && ![0o700, 0o770].includes(mode & 0o777))) {
    throw new Error('Worker scratch and shared mount directories must have private permissions.')
  }
  if ((access & required) !== required) {
    throw new Error(
      'Worker scratch or shared mount permissions do not grant UID 10001 the required access.',
    )
  }
  return resolved
}

function isWithinDir(parent: string, child: string): boolean {
  const path = relative(parent, child)
  return !isAbsolute(path) && path !== '..' && !path.startsWith('../')
}

export function resolveScratchMountArgs(
  options: WorkerScratchMountOptions | undefined,
  env: NodeJS.ProcessEnv,
  sharedGid: number | null,
): string[] {
  if (!options || !hasWorkerScratchMount(options)) return []
  const dood = workerScratchConfig(env)
  const { scratchDir, sharedDir } = options
  const scratch =
    scratchDir === undefined ? undefined : resolvePrivateWorkerDir(scratchDir, false, sharedGid)
  const shared =
    sharedDir === undefined ? undefined : resolvePrivateWorkerDir(sharedDir, true, sharedGid)
  if (scratch && shared && (isWithinDir(scratch, shared) || isWithinDir(shared, scratch))) {
    throw new Error('Worker scratch and read-only shared mount directories must not overlap.')
  }
  const args = [
    ...(scratch
      ? [
          ...toMountArg(MOUNTS.scratch, scratch, env),
          '--env',
          `KOVO_SCRATCH=${WORKER_SCRATCH_MOUNT_TARGET}`,
        ]
      : []),
    ...(shared
      ? [
          ...toMountArg(MOUNTS.shared, shared, env),
          '--env',
          `KOVO_SHARED=${WORKER_SHARED_MOUNT_TARGET}`,
        ]
      : []),
    ...(shared ? resolveSdkMountArgs(shared, env) : []),
  ]
  if (scratch && dood) scratchMounted.publish(1)
  return args
}

/**
 * The read-only `/kovo-sdk` mount of a validated shared plane's `kovo-sdk/` (`prepareRunSharedDir` creates it in
 * every plane), or `[]` for a plane without one. The SDK dir must be a real directory (no symlink) resolving inside
 * the plane; the plane's private root mode already gates who can reach it.
 */
function resolveSdkMountArgs(shared: string, env: NodeJS.ProcessEnv): string[] {
  const path = join(shared, RUN_SHARED_SDK_DIRNAME)
  if (!existsSync(path)) return []
  const st = lstatSync(path)
  const resolved = realpathSync(path)
  if (!st.isDirectory() || !isWithinDir(shared, resolved) || resolved === shared) {
    throw new Error('Worker SDK mount must be a real directory inside the shared plane.')
  }
  return [
    ...toMountArg(MOUNTS.sdk, resolved, env),
    '--env',
    `KOVO_SDK=${WORKER_SDK_MOUNT_TARGET}`,
  ]
}

/**
 * Validate a host `reposDir` (no NUL/comma/newline, existing directory) and return its realpath, or `null` when it is
 * unset or absent. Shared by the `/repos` mount builder and the facade's staged `prepareReposMount`.
 */
export function resolveExistingReposDir(reposDir: string | undefined): string | null {
  if (!reposDir) return null
  if (/[\0,\r\n]/.test(reposDir)) {
    throw new Error('Invalid repository mount path.')
  }
  if (!existsSync(reposDir)) return null
  const st = statSync(reposDir)
  if (!st.isDirectory()) {
    throw new Error('Repository mount path must be an existing directory.')
  }
  const resolved = realpathSync(reposDir)
  if (/[\0,\r\n]/.test(resolved)) {
    throw new Error('Invalid resolved repository mount path.')
  }
  return resolved
}

/**
 * Stage a read-only `/repos` snapshot with container-readable permissions via the facade's `stage`
 * (`stageReadableReposTree`), which excludes repository metadata, dependencies, symlinks, and sensitive files.
 */
export function prepareReposMount(
  host: WorkerHost,
  reposDir: string | undefined,
  options: StageReposLimits & { sessionId?: string; env: NodeJS.ProcessEnv },
  stage: (
    resolvedRoot: string,
    targetDir: string | undefined,
    options: StageReposLimits & {
      env: NodeJS.ProcessEnv
      onTargetResolved: (mountDir: string) => void
    },
  ) => { mountDir: string; excludedCount: number },
): PreparedReposMount | null {
  const resolved = resolveExistingReposDir(reposDir)
  if (!resolved) return null
  const { env } = options
  const stageLimits = resolveStageLimits(options)
  const dood = resolveDoodScratchConfig(env)
  const stageTarget = dood
    ? prepareSessionScratchDir(options.sessionId ?? `repos-${randomUUID()}`, 'repos', env)
    : undefined
  let trackedMountDir: string | undefined
  let mountDir: string
  let excludedCount: number
  try {
    ;({ mountDir, excludedCount } = stage(resolved, stageTarget, {
      env,
      maxBytes: stageLimits.maxBytes,
      maxFiles: stageLimits.maxFiles,
      maxInodes: stageLimits.maxInodes,
      maxDepth: stageLimits.maxDepth,
      onTargetResolved: dir => {
        trackedMountDir = dir
        host.trackLiveStagedRepoDir(dir)
      },
    }))
  } catch (error) {
    if (trackedMountDir) host.liveStagedRepoDirs.delete(trackedMountDir)
    throw error
  }
  let cleaned = false
  return {
    mountDir,
    staged: true,
    excludedCount,
    cleanup() {
      if (cleaned) return
      cleaned = true
      host.liveStagedRepoDirs.delete(mountDir)
      cleanupSessionSubdir(mountDir, env)
    },
  }
}

export function resolveReposMountArgs(
  reposDir: string | undefined,
  env: NodeJS.ProcessEnv,
): string[] {
  const resolved = resolveExistingReposDir(reposDir)
  return resolved ? toMountArg(MOUNTS.repos, resolved, env) : []
}

/**
 * Mount the per-session verification RPC directory read-only at `/kovo-rpc`. The socket is
 * the only egress a `--network none` verification script needs; the rest of the container stays
 * read-only and the script never receives a persona credential (Layer 1 injects it). `resolved` is
 * the realpath the facade's `ensureRpcMountReadable` returned after hardening the mount for UID `10001`.
 */
export function resolveRpcMountArgs(resolved: string, env: NodeJS.ProcessEnv): string[] {
  return [
    ...toMountArg(MOUNTS.rpc, resolved, env),
    '--env',
    `${VERIFY_RPC_SOCKET_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_SOCKET_NAME}`,
    '--env',
    `${VERIFY_RPC_TOKEN_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_TOKEN_NAME}`,
    '--env',
    `${VERIFY_RPC_CONTEXT_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_CONTEXT_NAME}`,
  ]
}
