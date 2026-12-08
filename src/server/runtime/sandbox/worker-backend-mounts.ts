/**
 * Worker container bind-mount argument builders, split from the `worker-backend.ts` host-policy facade: the
 * read-only `/repos` and `/surface` mounts, the per-session verification RPC mount at `/kovo-rpc` (the facade owns
 * its UID `10001` readability hardening, `ensureRpcMountReadable`), their DooD scratch translation, and the
 * mount-signature session parking pool. Callers pass the resolved host env explicitly; the facade remains the single
 * `process.env` root.
 */
import { existsSync, realpathSync, statSync } from 'node:fs'
import {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_TOKEN_NAME,
} from '../../core/ports/runtime-and-boundary.ts'
import { resolveDoodMountArg } from './worker-backend-docker.ts'
import {
  normalizeReposDirKey,
  workerOptionsSignature,
  type WorkerSessionOptions,
} from './worker-backend-types.ts'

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

export function resolveReposMountArgs(
  reposDir: string | undefined,
  env: NodeJS.ProcessEnv,
): string[] {
  const resolved = resolveExistingReposDir(reposDir)
  return resolved
    ? ['--mount', resolveDoodMountArg(resolved, '/repos', { readonly: true, env })]
    : []
}

/**
 * Mount the per-session verification RPC directory read-only at `/kovo-rpc`. The socket is
 * the only egress a `--network none` verification script needs; the rest of the container stays
 * read-only and the script never receives a persona credential (Layer 1 injects it). `resolved` is
 * the realpath the facade's `ensureRpcMountReadable` returned after hardening the mount for UID `10001`.
 */
export function resolveRpcMountArgs(resolved: string, env: NodeJS.ProcessEnv): string[] {
  return [
    '--mount',
    resolveDoodMountArg(resolved, VERIFY_RPC_CONTAINER_DIR, { readonly: true, env }),
    '--env',
    `${VERIFY_RPC_SOCKET_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_SOCKET_NAME}`,
    '--env',
    `${VERIFY_RPC_TOKEN_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_TOKEN_NAME}`,
    '--env',
    `${VERIFY_RPC_CONTEXT_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_CONTEXT_NAME}`,
  ]
}

/** Container mount point for the per-session read-only code surface (`surfaceDir`). */
export const SURFACE_CONTAINER_DIR = '/surface'

/**
 * Mount a host `surfaceDir` strictly read-only at `/surface`. Under DooD the directory must live inside the scratch
 * root: `resolveDoodMountArg` translates it to a `host_bind` source (`KOVO_HOST_SCRATCH_DIR`) or a `volume_subpath`
 * (`KOVO_WORKER_SCRATCH_VOLUME`) and rejects anything resolving outside `KOVO_CONTAINER_SCRATCH_DIR` (symlinks
 * included). Malformed, relative, `..`-bearing, or missing paths fail closed with a thrown error.
 */
export function resolveSurfaceMountArgs(
  surfaceDir: string | undefined,
  env: NodeJS.ProcessEnv,
): string[] {
  if (surfaceDir === undefined) return []
  if (
    !surfaceDir.startsWith('/') ||
    /[\0,\r\n]/.test(surfaceDir) ||
    surfaceDir.split(/[\\/]+/).includes('..')
  ) {
    throw new Error('Invalid surface mount path.')
  }
  if (!existsSync(surfaceDir) || !statSync(surfaceDir).isDirectory()) {
    throw new Error('Surface mount path must be an existing directory.')
  }
  const resolved = realpathSync(surfaceDir)
  if (/[\0,\r\n]/.test(resolved)) throw new Error('Invalid resolved surface mount path.')
  return ['--mount', resolveDoodMountArg(resolved, SURFACE_CONTAINER_DIR, { readonly: true, env })]
}

/**
 * Exact mount signature for parking a session container that carries per-session mounts the shared warm pool cannot
 * (`/kovo-rpc`, `/surface`, optionally `/repos`). `undefined` = not parkable: no run scope (no deterministic
 * disposal) or no per-session mount. Resource shape is part of the key, so only identical containers are reused.
 */
export function sessionMountSignature(
  options: WorkerSessionOptions | undefined,
  runKey: string | undefined,
): string | undefined {
  if (!runKey || !options || (!options.rpcMountDir && !options.surfaceDir)) return undefined
  const { reposDir, ...shape } = options
  return JSON.stringify({
    runKey,
    shape: workerOptionsSignature(shape),
    reposDir: normalizeReposDirKey(reposDir) ?? null,
    surfaceDir: normalizeReposDirKey(options.surfaceDir) ?? null,
    rpcMountDir: normalizeReposDirKey(options.rpcMountDir) ?? null,
  })
}

export interface ParkedSessionContainer {
  name: string
  signature: string
  runKey: string
  /** Per-session mounts that must still exist for the stopped container to restart. */
  mountDirs: string[]
  /** Host resources the stopped container still binds; handed back to the next session on `take`. */
  repos: { mountDir: string; release(): void } | null
  ipcDir: string | undefined
  ptcHostDir: string | undefined
}

/**
 * Stopped, scratch-reset session containers parked by exact mount signature. A container only ever serves a session
 * with the byte-identical `(runKey, reposDir, surfaceDir, rpcMountDir, resources)` signature, so repos/surfaces never
 * cross runs. Bounded by the warm-pool capacity (oldest evicted first) and disposed per run via `evictRun`.
 */
export class MountSignatureSessionPool {
  private readonly parked: ParkedSessionContainer[] = []
  private readonly capacity: () => number
  private readonly dispose: (name: string) => Promise<void>
  private readonly disposeDir: (dir: string | undefined) => void
  reused = 0
  constructor(
    capacity: () => number,
    dispose: (name: string) => Promise<void>,
    disposeDir: (dir: string | undefined) => void,
  ) {
    this.capacity = capacity
    this.dispose = dispose
    this.disposeDir = disposeDir
  }

  /** False when warm workers are disabled (`KOVO_WARM_WORKERS=0`) or capacity is zero: sessions never park. */
  get enabled(): boolean {
    return this.capacity() > 0
  }

  get idle(): number {
    return this.parked.length
  }

  take(signature: string): ParkedSessionContainer | undefined {
    const idx = this.parked.findIndex(entry => entry.signature === signature)
    if (idx === -1) return undefined
    const entry = this.parked.splice(idx, 1)[0]
    if (!entry) return undefined
    if (entry.mountDirs.every(dir => existsSync(dir))) {
      this.reused += 1
      return entry
    }
    void this.discard(entry)
    return undefined
  }

  /** Park a stopped container; returns false (caller removes it) when the pool has no capacity. */
  park(
    key: { name: string; signature: string; runKey: string },
    options: WorkerSessionOptions | undefined,
    held: Pick<ParkedSessionContainer, 'repos' | 'ipcDir' | 'ptcHostDir'>,
  ): boolean {
    const capacity = Math.max(0, this.capacity())
    if (capacity === 0) return false
    while (this.parked.length >= capacity) {
      const oldest = this.parked.shift()
      if (oldest) void this.discard(oldest)
    }
    const mountDirs = [options?.rpcMountDir, options?.surfaceDir].filter(d => d !== undefined)
    this.parked.push({ ...key, mountDirs, ...held })
    return true
  }

  async evictRun(runKey: string): Promise<void> {
    const normalized = runKey.trim()
    const evicted = this.parked.filter(entry => entry.runKey === normalized)
    this.parked.splice(0, this.parked.length, ...this.parked.filter(e => e.runKey !== normalized))
    await Promise.all(evicted.map(entry => this.discard(entry)))
  }

  async drain(): Promise<void> {
    await Promise.all(this.parked.splice(0).map(entry => this.discard(entry)))
  }

  /** Remove the stopped container, then release the repo lease and IPC/PTC dirs it still bound. */
  private async discard(entry: ParkedSessionContainer): Promise<void> {
    try {
      await this.dispose(entry.name)
    } finally {
      entry.repos?.release()
      this.disposeDir(entry.ptcHostDir)
      this.disposeDir(entry.ipcDir)
    }
  }
}
