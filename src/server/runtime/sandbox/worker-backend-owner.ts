/**
 * Worker container owner-PID liveness (H-31), split from the `worker-backend.ts` host-policy facade: PID-namespace
 * and `/proc/<pid>/stat` start-tick probes plus the namespace-safe owner liveness verdict (`OwnerLiveness`) the stale
 * container reaper applies to `kovo.owner_pid*` labels, and the cached worker image identity (`docker image inspect`).
 * The facade re-exports the public probes unchanged, and the lab `ContainerSupervisor` reuses the same probes (one
 * definition).
 */
import { spawnSync } from 'node:child_process'
import { readFileSync, readlinkSync } from 'node:fs'

/** Read current process PID namespace (`pid:[...]`), or `null` when `/proc` is unavailable. */
export function currentPidNamespace(): string | null {
  try {
    const link = readlinkSync('/proc/self/ns/pid').trim()
    return link || null
  } catch {
    return null
  }
}

/** Read process start ticks (field 22 of `/proc/<pid>/stat`), or `null` when unavailable. */
export function readProcStartTicks(pid: number | 'self' = 'self'): string | null {
  try {
    const raw = readFileSync(`/proc/${pid}/stat`, 'utf8')
    const closeParen = raw.lastIndexOf(')')
    if (closeParen < 0) return null
    const rest = raw
      .slice(closeParen + 1)
      .trim()
      .split(/\s+/)
    const startTicks = rest[19]
    return startTicks && /^\d+$/.test(startTicks) ? startTicks : null
  } catch {
    return null
  }
}

export function normalizeDockerLabel(raw: string | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed === '<no value>') return null
  return trimmed
}

/**
 * Return `true` if host `pid` is still alive, `false` when definitely dead (`ESRCH`).
 * `EPERM` means the process exists under another UID, so we fail safe and treat it as alive.
 */
export function isOwnerPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code
    if (code === 'ESRCH') return false
    return true
  }
}

/**
 * Namespace-safe owner liveness verdict (H-31) for a `kovo.owner_pid*`-labelled worker container:
 * - `dead`: provably dead in the **same** PID namespace (`ESRCH`, or a recycled PID whose `/proc/<pid>/stat` start
 *   time changed).
 * - `alive`: alive in the **same** PID namespace.
 * - `foreign_ns`: the owner lives in a **foreign** PID namespace (e.g. host CLI vs DooD container), or its namespace
 *   label is missing while ours is known, so local `kill(pid, 0)` proves nothing either way; callers apply the
 *   foreign-owner TTL instead.
 */
export type OwnerLiveness = 'dead' | 'alive' | 'foreign_ns'

export function classifyOwnerLiveness(
  owner: { pid: number; pidNs?: string | null; startTime?: string | null },
  options: {
    currentPidNs?: string | null
    isPidAlive?: (pid: number) => boolean
    readPidStartTime?: (pid: number) => string | null
  } = {},
): OwnerLiveness {
  const pidNs = normalizeDockerLabel(owner.pidNs ?? undefined)
  const currentNs =
    options.currentPidNs !== undefined ? options.currentPidNs : currentPidNamespace()
  // A missing `pidNs` label while this process knows its own namespace proves nothing about where the owner lives
  // (legacy/odd label set, or DooD), so it is treated as foreign (TTL-gated) rather than probed locally (fail-closed).
  if (pidNs === null ? currentNs !== null : !currentNs || pidNs !== currentNs) return 'foreign_ns'
  const checkAlive = options.isPidAlive ?? isOwnerPidAlive
  if (!checkAlive(owner.pid)) return 'dead'
  const expectedStart = normalizeDockerLabel(owner.startTime ?? undefined)
  if (expectedStart !== null) {
    const readStart = options.readPidStartTime ?? readProcStartTicks
    const liveStart = readStart(owner.pid)
    if (liveStart !== null && liveStart !== expectedStart) return 'dead'
  }
  return 'alive'
}

export function parseOwnerPid(raw: string | undefined): number | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) return null
  const pid = Number(trimmed)
  return Number.isSafeInteger(pid) && pid > 0 ? pid : null
}

type WorkerImageIdentity = { imageId: string | null; sourceHash: string | null }
/**
 * Lazy, process-cached `docker image inspect` lookup keyed by image ref (never fabricates a mutable tag): the immutable
 * `sha256:` image ID plus the build-time `kovo.worker.source_hash` label. `dockerEnv` is the facade-resolved CLI env.
 */
const inspectedWorkerImageCache = new Map<string, WorkerImageIdentity>()
export function inspectWorkerImageIdentity(
  imageRef: string,
  dockerEnv: NodeJS.ProcessEnv,
): WorkerImageIdentity {
  const cached = inspectedWorkerImageCache.get(imageRef)
  if (cached) return cached
  let identity: WorkerImageIdentity = { imageId: null, sourceHash: null }
  try {
    const format = '{{.Id}}\t{{index .Config.Labels "kovo.worker.source_hash"}}'
    const res = spawnSync('docker', ['image', 'inspect', '--format', format, imageRef], {
      encoding: 'utf8',
      env: dockerEnv,
      timeout: 5_000,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    if (res.status === 0 && typeof res.stdout === 'string') {
      const [rawId = '', rawHash = ''] = (res.stdout.trim().split(/\r?\n/)[0] ?? '').split('\t')
      const cleanId = normalizeDockerLabel(rawId)
      identity = {
        imageId: cleanId && cleanId.startsWith('sha256:') ? cleanId : null,
        sourceHash: normalizeDockerLabel(rawHash),
      }
    }
  } catch {
    identity = { imageId: null, sourceHash: null }
  }
  inspectedWorkerImageCache.set(imageRef, identity)
  return identity
}
