/**
 * Docker host plumbing for the worker backend (Council 15 split of `worker-backend.ts`): Docker endpoint
 * allow-listing, sibling-container (DooD) scratch roots, worker image auto-pull, and
 * worker failure formatting. Mount args and mount backing dirs live in `mount-manifest.ts`.
 * Config-free: callers pass `env` / `WorkerHost` explicitly (the facade binds `process.env`).
 */
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  rmSync,
  statSync,
} from 'node:fs'
import { dirname, isAbsolute, join, posix } from 'node:path'
import { freemem as osFreemem } from 'node:os'
import ipaddr from 'ipaddr.js'
import type {
  BoundedDockerStderr,
  DockerRunner,
  DoodScratchConfig,
  WorkerHost,
} from './worker-backend-types.ts'

/** Hang ceiling of one `vm_stat` run, which answers from kernel counters within milliseconds. */
const DARWIN_VM_STAT_TIMEOUT_MS = 1_000

/**
 * What macOS can reclaim for a new process, from `vm_stat`: free, inactive, speculative and (when listed) purgeable
 * pages. `null` when the page size or a required counter is missing, or nothing is available.
 */
export function parseDarwinVmStatAvailBytes(stdout: string): number | null {
  const pageBytes = Number.parseInt(stdout.split('(page size of ')[1] ?? '', 10)
  const pages = new Map(
    stdout.split('\n').map(line => {
      const [counter = '', count = ''] = line.split(':')
      return [counter, Number.parseInt(count, 10)] as const
    }),
  )
  const counted = ['Pages free', 'Pages inactive', 'Pages speculative'].map(
    counter => pages.get(counter) ?? NaN,
  )
  const available = counted.reduce((sum, count) => sum + count, pages.get('Pages purgeable') ?? 0)
  const bytes = available * pageBytes
  return Number.isSafeInteger(bytes) && bytes > 0 ? bytes : null
}

/** `null` when `vm_stat` is missing, fails, times out or prints something else. */
function readDarwinAvailMemBytes(): number | null {
  // `spawnSync` reports a failed spawn or a timeout in its result: `status` is `null` then.
  const { status, stdout } = spawnSync('vm_stat', [], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
    timeout: DARWIN_VM_STAT_TIMEOUT_MS,
  })
  return status === 0 ? parseDarwinVmStatAvailBytes(stdout) : null
}

/**
 * Memory the host can still hand out, in bytes: `MemAvailable` on Linux, the reclaimable pages of `vm_stat` on macOS.
 * `os.freemem()` where neither can be read; on macOS it leaves out the inactive and purgeable pages.
 */
export function readHostAvailMemBytes(): number {
  if (process.platform === 'darwin') return readDarwinAvailMemBytes() ?? osFreemem()
  try {
    const m = /^MemAvailable:\s+(\d+)\s+kB$/m.exec(readFileSync('/proc/meminfo', 'utf8'))
    if (m) {
      const kb = Number(m[1])
      if (Number.isFinite(kb) && kb > 0) return kb * 1024
    }
  } catch {
    /* non-Linux fallback */
  }
  return osFreemem()
}

export function clamp(val: number | undefined, fallback: number, min: number, max: number): number {
  if (val === undefined || !Number.isFinite(val)) return fallback
  return Math.max(min, Math.min(max, val))
}

export function isContainerUid10001(): boolean {
  return typeof process.getuid === 'function' && process.getuid() === 10001
}

function isDoodScratchConfigured(env: NodeJS.ProcessEnv): boolean {
  return Boolean(env.KOVO_HOST_SCRATCH_DIR?.trim() || env.KOVO_WORKER_SCRATCH_VOLUME?.trim())
}

function parseDockerTcpHost(host: string): { hostname: string; port: number } | null {
  if (/[\0\r\n\s]/.test(host)) return null
  const m = /^tcp:\/\/(\[[^\]]+\]|[^:/?#\r\n]+):(\d{1,5})$/.exec(host)
  const rawHost = m?.[1]
  if (rawHost === undefined) return null
  const port = Number(m?.[2])
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  return { hostname: rawHost.toLowerCase(), port }
}

const COMPOSE_SERVICE_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i

function isAllowedDockerTcpHost(host: string, env: NodeJS.ProcessEnv): boolean {
  const parsed = parseDockerTcpHost(host)
  if (!parsed) return false
  if (env.KOVO_ALLOW_REMOTE_DOCKER_HOST === '1') return true
  const bare =
    parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname
  if (bare === 'docker-proxy' || bare === 'localhost') return true
  if (ipaddr.isValid(bare)) {
    const range = ipaddr.process(bare).range()
    if (range === 'loopback') return true
    if (isDoodScratchConfigured(env) && (range === 'private' || range === 'uniqueLocal'))
      return true
    return false
  }
  if (!isDoodScratchConfigured(env)) return false
  // Cloud instance-metadata service names never pass as a compose DNS proxy.
  if (bare === 'metadata' || bare === 'metadata.google.internal') return false
  // Allow single-label Docker Compose DNS proxy names (e.g. `docker-proxy`, `custom-socket-proxy`),
  // `host.docker.internal`, or explicit `.local` compose suffixes — never arbitrary public/metadata domains.
  if (COMPOSE_SERVICE_LABEL_RE.test(bare)) return true
  if (bare === 'host.docker.internal') return true
  if (
    bare.endsWith('.local') &&
    /^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.local$/i.test(bare) &&
    !bare.includes('metadata')
  )
    return true
  return false
}

/**
 * Validated Docker endpoint: explicit `DOCKER_HOST`, else the active CLI context endpoint (`contextHost`), else the
 * default socket. Either source must be a local Unix socket or an allow-listed TCP host (untrusted TCP throws).
 */
export function dockerHost(env: NodeJS.ProcessEnv, contextHost: string | null): string {
  const host = env.DOCKER_HOST?.trim() || contextHost || 'unix:///var/run/docker.sock'
  if (/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(host)) {
    return host
  }
  if (isAllowedDockerTcpHost(host, env)) {
    return host
  }
  throw new Error('Kovo requires a local Docker Unix socket.')
}

const DOCKER_VOLUME_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/
const SCRATCH_SESSION_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/

function hasDotDotSegment(rawPath: string): boolean {
  return rawPath.split(/[\\/]+/).includes('..')
}

function resolveWithExistingAncestor(targetPath: string): string {
  const normalized = posix.resolve(targetPath)
  if (existsSync(normalized)) {
    return realpathSync(normalized)
  }
  const tail: string[] = []
  let cursor = normalized
  while (cursor !== '/' && !existsSync(cursor)) {
    tail.unshift(posix.basename(cursor))
    cursor = posix.dirname(cursor)
  }
  const base = existsSync(cursor) ? realpathSync(cursor) : cursor
  return posix.join(base, ...tail)
}

function normalizeHostScratchRoot(rawHostPath: string): string {
  if (/[\0,\r\n]/.test(rawHostPath) || hasDotDotSegment(rawHostPath)) {
    throw new Error('Invalid KOVO_HOST_SCRATCH_DIR path.')
  }
  if (!/^(?:\/|[A-Za-z]:[\\/])/.test(rawHostPath)) {
    throw new Error('KOVO_HOST_SCRATCH_DIR must be an absolute host path.')
  }
  if (/^[A-Za-z]:[\\/]/.test(rawHostPath)) {
    const trimmed = rawHostPath.replace(/[\\/]+$/, '')
    return trimmed.length === 2 ? `${trimmed}/` : trimmed.replace(/\\/g, '/')
  }
  const normalized = posix.resolve(rawHostPath)
  if (normalized === '/') {
    throw new Error('KOVO_HOST_SCRATCH_DIR must not be root "/".')
  }
  return normalized
}

export function resolveDoodScratchConfig(env: NodeJS.ProcessEnv): DoodScratchConfig | null {
  const hostScratchRaw = env.KOVO_HOST_SCRATCH_DIR?.trim() || ''
  const volumeRaw = env.KOVO_WORKER_SCRATCH_VOLUME?.trim() || ''
  if (!hostScratchRaw && !volumeRaw) {
    return null
  }
  const containerRaw = env.KOVO_CONTAINER_SCRATCH_DIR?.trim() || '/scratch'
  if (
    /[\0,\r\n]/.test(containerRaw) ||
    !containerRaw.startsWith('/') ||
    hasDotDotSegment(containerRaw)
  ) {
    throw new Error('Invalid KOVO_CONTAINER_SCRATCH_DIR path.')
  }
  const containerScratchDir = posix.resolve(containerRaw)
  if (containerScratchDir === '/') {
    throw new Error('KOVO_CONTAINER_SCRATCH_DIR must not be root "/".')
  }
  if (hostScratchRaw) {
    return {
      mode: 'host_bind',
      containerScratchDir,
      hostScratchDir: normalizeHostScratchRoot(hostScratchRaw),
    }
  }
  if (!DOCKER_VOLUME_NAME_RE.test(volumeRaw)) {
    throw new Error('Invalid KOVO_WORKER_SCRATCH_VOLUME name.')
  }
  return {
    mode: 'volume_subpath',
    containerScratchDir,
    volumeName: volumeRaw,
  }
}

function assertValidScratchSessionId(sessionId: string): string {
  if (!SCRATCH_SESSION_ID_RE.test(sessionId) || sessionId === '.' || sessionId === '..') {
    throw new Error('Invalid worker scratch session identifier.')
  }
  return sessionId
}

export function relativeScratchSubpath(containerBase: string, containerPath: string): string {
  if (
    /[\0,\r\n]/.test(containerPath) ||
    !containerPath.startsWith('/') ||
    hasDotDotSegment(containerPath)
  ) {
    throw new Error('Invalid worker scratch mount path.')
  }
  const resolvedBase = resolveWithExistingAncestor(containerBase)
  const resolvedTarget = resolveWithExistingAncestor(containerPath)
  const rel = posix.relative(resolvedBase, resolvedTarget)
  if (
    !rel ||
    rel === '.' ||
    rel === '..' ||
    rel.startsWith('../') ||
    isAbsolute(rel) ||
    hasDotDotSegment(rel)
  ) {
    throw new Error(
      'Worker scratch mount must target a per-session subdirectory within KOVO_CONTAINER_SCRATCH_DIR.',
    )
  }
  return rel
}

export function prepareSessionScratchDir(
  sessionId: string,
  subdir: string | undefined,
  env: NodeJS.ProcessEnv,
): string {
  const config = resolveDoodScratchConfig(env)
  if (!config) {
    throw new Error('Sibling-container scratch mode is not configured.')
  }
  const safeSession = assertValidScratchSessionId(sessionId)
  const baseDir = config.containerScratchDir
  const dirMode = isContainerUid10001() ? 0o700 : 0o755
  mkdirSync(baseDir, { recursive: true, mode: dirMode })
  const sessionDir = join(baseDir, safeSession)
  mkdirSync(sessionDir, { recursive: true, mode: dirMode })
  chmodSync(sessionDir, dirMode)
  let targetDir = sessionDir
  if (subdir !== undefined) {
    if (
      /[\0,\r\n]/.test(subdir) ||
      subdir.startsWith('/') ||
      subdir.startsWith('\\') ||
      hasDotDotSegment(subdir)
    ) {
      throw new Error('Invalid worker scratch subdirectory.')
    }
    const parts = subdir.split(/[\\/]+/).filter(Boolean)
    if (parts.length === 0) {
      throw new Error('Invalid worker scratch subdirectory.')
    }
    targetDir = join(sessionDir, ...parts)
    mkdirSync(targetDir, { recursive: true, mode: dirMode })
    chmodSync(targetDir, dirMode)
  }
  relativeScratchSubpath(baseDir, targetDir)
  return targetDir
}

const DEFAULT_WORKER_PULL_TIMEOUT_MS = 300_000
const inflightImagePulls = new WeakMap<DockerRunner, Map<string, Promise<void>>>()

/** How long one image pull may take: `explicit`, else `KOVO_WORKER_PULL_TIMEOUT_MS`, else the default. */
export function workerPullTimeoutMs(explicit: number | undefined, env: NodeJS.ProcessEnv): number {
  const fromEnv = Number(env.KOVO_WORKER_PULL_TIMEOUT_MS)
  const raw =
    explicit !== undefined && Number.isFinite(explicit)
      ? explicit
      : fromEnv > 0
        ? fromEnv
        : undefined
  return clamp(raw, DEFAULT_WORKER_PULL_TIMEOUT_MS, 1_000, 900_000)
}

const abortError = (signal: AbortSignal): Error =>
  signal.reason instanceof Error ? signal.reason : new Error('Aborted')

/** `promise`, or the abort of `signal`, whichever comes first; the promise itself goes on. */
export async function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) throw abortError(signal)
  let onAbort = () => {}
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(abortError(signal))
    signal.addEventListener('abort', onAbort, { once: true })
  })
  try {
    return await Promise.race([promise, aborted])
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

/** Bounded, de-duplicated worker image pull when the image is missing locally (auto-pull already opted in). */
export async function pullWorkerImageIfMissing(
  image: string,
  dockerRunner: DockerRunner,
  signal: AbortSignal,
  options: { env: NodeJS.ProcessEnv; pullTimeoutMs?: number },
): Promise<void> {
  const env = options.env
  signal.throwIfAborted()
  if (!image || /[\s\0\r\n]/.test(image) || image.startsWith('-')) {
    throw new Error('Invalid worker container image reference.')
  }
  let perRunner = inflightImagePulls.get(dockerRunner)
  if (!perRunner) {
    perRunner = new Map<string, Promise<void>>()
    inflightImagePulls.set(dockerRunner, perRunner)
  }
  const existing = perRunner.get(image)
  if (existing) {
    await raceWithAbort(existing, signal)
    return
  }
  const timeoutMs = workerPullTimeoutMs(options.pullTimeoutMs, env)
  const task = (async () => {
    try {
      await dockerRunner(['image', 'inspect', image], AbortSignal.timeout(10_000))
      return
    } catch {
      // Missing locally (or inspect failed): attempt bounded pull once.
    }
    try {
      await dockerRunner(['pull', image], AbortSignal.timeout(timeoutMs))
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error)
      throw new Error(`Failed to pull worker image "${image}": ${detail}`)
    }
  })().finally(() => {
    perRunner?.delete(image)
  })
  perRunner.set(image, task)
  await raceWithAbort(task, signal)
}

/**
 * Build an operator-actionable worker failure message: the caller's `prefix`, the exit status, and the captured Docker
 * CLI stderr verbatim (it holds the real cause: missing image, daemon socket, OOM, conflict). Bytes the capture
 * bound dropped are reported, never silently cut.
 */
export function formatWorkerFailure(
  prefix: string,
  stderr: BoundedDockerStderr,
  exitCode: number | null,
): string {
  const code = typeof exitCode === 'number' ? `exit ${exitCode}` : 'terminated'
  const detail = stderr.text().trim()
  const cut =
    stderr.droppedBytes > 0 ? ` [stderr truncated: ${stderr.droppedBytes} bytes dropped]` : ''
  return `${prefix} (${code})${detail ? `: ${detail}` : ''}${cut}`
}

/**
 * Resolve the supplementary host GID passed to `--group-add` so non-root container UID `10001`
 * can access group-scoped (`0o750`/`0o770`/`0o640`/`0o660`) IPC mounts without world bits.
 * Returns `null` when host runs as UID `10001` (owner-only `0o700`/`0o600`), root (`uid=0`),
 * or when no positive non-root GID is available (never emits `--group-add 0`).
 */
export function resolveWorkerSharedGid(env: NodeJS.ProcessEnv): number | null {
  if (isContainerUid10001() || process.getuid?.() === 0) return null
  const override = env.KOVO_WORKER_SHARED_GID?.trim()
  if (override) {
    const parsed = Number(override)
    if (Number.isInteger(parsed) && parsed > 0) return parsed
  }
  if (typeof process.getgid === 'function') {
    const gid = process.getgid()
    if (Number.isInteger(gid) && gid > 0) return gid
  }
  return null
}

/** Session-lifetime `/kovo-ipc` dir, tracked for process-exit cleanup. */
export function allocateSessionIpcDir(host: WorkerHost, prefix: string): string {
  const ipcDir = host.makeOneShotIpcDir(`${prefix}-${randomUUID()}`)
  host.trackLiveStagedRepoDir(ipcDir)
  return ipcDir
}

/** Untrack and remove a session's host `/kovo-ipc` dir. */
export function disposePtcHostDir(host: WorkerHost, dir: string | undefined): void {
  if (!dir) return
  host.liveStagedRepoDirs.delete(dir)
  cleanupSessionSubdir(dir, host.env)
}

export function cleanupSessionSubdir(dir: string, env: NodeJS.ProcessEnv): void {
  try {
    rmSync(dir, { recursive: true, force: true })
  } catch {
    /* ignore */
  }
  const dood = resolveDoodScratchConfig(env)
  if (!dood) return
  const parent = dirname(dir)
  try {
    // Non-recursive rmdir removes the parent only when empty (ENOTEMPTY otherwise), atomically.
    if (parent !== dood.containerScratchDir && existsSync(parent)) rmdirSync(parent)
  } catch {
    /* ignore: a sibling session still owns the parent */
  }
}

/**
 * Apply a group-scoped mode to a host dir/file the worker container reaches via `--group-add`: when a non-root
 * shared GID is configured (including a `KOVO_WORKER_SHARED_GID` override that differs from the process GID),
 * re-group the path to it first so the container's supplementary group actually matches. Fails closed (throws)
 * when the host cannot re-group the path, instead of handing the worker an unreadable mount.
 */
export function applyWorkerGroupMode(path: string, mode: number, sharedGid: number | null): void {
  if (sharedGid !== null && statSync(path).gid !== sharedGid) chownSync(path, -1, sharedGid)
  chmodSync(path, mode)
}
