/**
 * Worker container owner-PID liveness (H-31), split from the `worker-backend.ts` host-policy facade: PID-namespace
 * and process start-time probes plus the namespace-safe owner liveness verdict (`OwnerLiveness`) the stale
 * container reaper applies to `kovo.owner_pid*` labels, and the cached worker image identity (`docker image inspect`).
 * The facade re-exports the public probes unchanged, and the lab `ContainerSupervisor` reuses the same probes (one
 * definition).
 */
import { execFileSync } from 'node:child_process'
import { readFileSync, readlinkSync } from 'node:fs'
import { assertNever } from '../../run-status.ts'
import { runEngineArgvSyncAs } from '../lab/container-engine-runner.ts'

/** Read current process PID namespace (`pid:[...]`), or `null` when `/proc` is unavailable. */
export function currentPidNamespace(): string | null {
  try {
    const link = readlinkSync('/proc/self/ns/pid').trim()
    return link || null
  } catch {
    return null
  }
}

/** `ps -o lstart=` in the C locale: `Thu Dec 31 09:05:07 2026` (the day is padded with a space). */
// @syntactic-regex: lexer fixed `ps` date format — reads the day, month, time and year of a process start
const PS_LSTART = /^[A-Z][a-z]{2} ([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d) (\d{4})$/

/** macOS has no `/proc`: `ps` tells the start in whole seconds. `null` when the process is gone or `ps` fails. */
function readPsStartSeconds(pid: number): string | null {
  try {
    const text = execFileSync('/bin/ps', ['-o', 'lstart=', '-p', String(pid)], {
      encoding: 'utf8',
      env: { LC_ALL: 'C', TZ: 'UTC' },
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    const m = PS_LSTART.exec(text.trim())
    const ms = m ? Date.parse(`${m[2]} ${m[1]} ${m[4]} ${m[3]} UTC`) : Number.NaN
    return Number.isFinite(ms) ? String(ms / 1000) : null
  } catch {
    return null
  }
}

/**
 * When a process started, as digits, or `null` when unavailable: start ticks (field 22 of `/proc/<pid>/stat`), on macOS
 * seconds since the epoch. `scripts/lib/docker-owner-sweep.mts` compares it with `pidStartTime` of `file-lock.mts`, so
 * both print the same text; neither can import the other (product code takes nothing from `scripts/`).
 */
export function readProcStartTicks(pid: number | 'self' = 'self'): string | null {
  if (process.platform === 'darwin') return readPsStartSeconds(pid === 'self' ? process.pid : pid)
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

// @syntactic-regex: wire-grammar OCI image id — the 64 hex digits of a sha256 digest
const BARE_IMAGE_ID = /^[0-9a-f]{64}$/

/** An image id as an engine printed it, always as `sha256:<hex>`: Podman leaves the prefix out. Null for anything else. */
export function engineImageId(raw: string | undefined): string | null {
  const id = normalizeDockerLabel(raw)
  if (id === null || id.startsWith('sha256:')) return id
  return BARE_IMAGE_ID.test(id) ? `sha256:${id}` : null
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
 * - `dead`: provably dead in the **same** PID namespace (`ESRCH`, or a recycled PID whose start time
 *   changed).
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

/**
 * The single sweep predicate over `classifyOwnerLiveness`: a dead owner's container is reapable, a live owner's never
 * is, and a foreign-namespace owner's only once `ageMs` reaches the TTL (unknown age: spared).
 */
export function isOwnerReapable(
  owner: { pid: number; pidNs: string | null; startTime: string | null; ageMs: number | null },
  options: {
    currentPidNs: string | null
    isPidAlive: (pid: number) => boolean
    readPidStartTime: (pid: number) => string | null
    foreignOwnerTtlMs: number
  },
): boolean {
  const liveness = classifyOwnerLiveness(owner, options)
  switch (liveness) {
    case 'dead':
      return true
    case 'alive':
      return false
    case 'foreign_ns':
      return (
        owner.ageMs !== null &&
        Number.isFinite(owner.ageMs) &&
        owner.ageMs >= options.foreignOwnerTtlMs
      )
    default:
      return assertNever(liveness, 'Unexpected OwnerLiveness')
  }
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
 * `sha256:` image ID plus the build-time `kovo.worker.source_hash` label. `dockerEnv` is the facade-resolved CLI env;
 * the probe runs through the shared `container-engine-runner` admission under the `worker` role.
 */
const inspectedWorkerImageCache = new Map<string, WorkerImageIdentity>()
export function inspectWorkerImageIdentity(
  imageRef: string,
  dockerEnv: NodeJS.ProcessEnv,
): WorkerImageIdentity {
  const cached = inspectedWorkerImageCache.get(imageRef)
  if (cached) return cached
  let identity: WorkerImageIdentity = { imageId: null, sourceHash: null }
  const format = '{{.ID}}\t{{index .Config.Labels "kovo.worker.source_hash"}}'
  // SANDBOX-RULE admission + validated worker endpoint; a refused / failed probe returns '' (and is logged there).
  const stdout = runEngineArgvSyncAs(
    ['image', 'inspect', '--format', format, imageRef],
    'worker',
    5_000,
    dockerEnv,
  )
  if (stdout) {
    const [rawId = '', rawHash = ''] = (stdout.trim().split(/\r?\n/)[0] ?? '').split('\t')
    identity = {
      imageId: engineImageId(rawId),
      sourceHash: normalizeDockerLabel(rawHash),
    }
  }
  inspectedWorkerImageCache.set(imageRef, identity)
  return identity
}
