/**
 * Host-only hand-off of a lab's out-of-root FS sentinels to the scan probing it (`ctx.prove.fileBoundary`). The proof
 * seam resolves sentinels through the shared LabRunner (`fsSentinelFor(runId)`); labs it did not launch under the scan's
 * run id are adopted into it (`LabRunner.adoptFsSentinel`):
 *   - CLI: boots the lab under its own boot id, then adopts the mount for the run (`acquireScanFsSentinel`);
 *   - OSS factory: scans in a CHILD process via a 0600 descriptor (`KOVO_LAB_FS_SENTINEL_FILE`:
 *     `{ origin, hostDir, readPath, writeDir }`, NEVER the secret) adopted only when the primary origin matches;
 *   - multi-app arena / warm-farm waves: `KOVO_LAB_FS_SENTINEL_MAP` (`{ origin: descriptorPath }`) binds each cell's
 *     primary origin to its own mounted lab's descriptor (`resolveLabFsSentinelForOrigins`);
 *   - warm-farm / pre-started lab: a `readOnly: true` descriptor whose secret was planted into the running container
 *     (`<hostDir>/read` only, no host-visible write dir) enables `out_of_root_read` proofs; write modes fail closed.
 */
import { lstatSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import type { LabFsSentinelHostView, LabFsSentinelMount } from './lab-runner-types.ts'
import {
  mintLabFsSentinel,
  removeLabFsSentinel,
  validateLabFsSentinelSpec,
} from './oss-onboarder.ts'

export const LAB_FS_SENTINEL_FILE_ENV = 'KOVO_LAB_FS_SENTINEL_FILE'
/** Multi-origin hand-off: JSON `{ "<lab origin>": "<0600 descriptor path>" }` (one wave, several mounted labs). */
export const LAB_FS_SENTINEL_MAP_ENV = 'KOVO_LAB_FS_SENTINEL_MAP'

/** On-disk descriptor: locates the sentinels; the read secret stays in `<hostDir>/read` and never enters env or JSON. */
export interface LabFsSentinelDescriptor {
  readonly origin: string
  readonly hostDir: string
  readonly readPath: string
  readonly writeDir: string
  /** Read sentinel only (no `<hostDir>/write/`); `writeDir` may then be empty. */
  readonly readOnly?: boolean
}

function normalizeOrigin(raw: string): string | undefined {
  const url = URL.parse(raw)
  return url && (url.protocol === 'http:' || url.protocol === 'https:') ? url.origin : undefined
}

/** Write the host-only 0600 descriptor for `mount` bound to the lab `origin` into `path`. */
export function writeLabFsSentinelDescriptor(
  path: string,
  mount: LabFsSentinelMount,
  origin: string,
): void {
  const normalized = normalizeOrigin(origin)
  if (!normalized) throw new Error('FS sentinel descriptor needs an http(s) lab origin.')
  const { hostDir, readPath, writeDir } = mount // never `readSecret`
  const descriptor: LabFsSentinelDescriptor = {
    origin: normalized,
    hostDir,
    readPath,
    writeDir,
    ...(mount.readOnly === true ? { readOnly: true } : {}),
  }
  writeFileSync(path, `${JSON.stringify(descriptor)}\n`, { mode: 0o600, flag: 'wx' })
}

/** Read + validate a descriptor: regular owner-only 0600 file, string fields, minted sentinel host dir. */
export function readLabFsSentinelDescriptor(path: string): LabFsSentinelDescriptor {
  const stat = lstatSync(path)
  if (!stat.isFile()) throw new Error('FS sentinel descriptor must be a regular file.')
  if ((stat.mode & 0o777) !== 0o600) throw new Error('FS sentinel descriptor must be mode 0600.')
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    throw new Error('FS sentinel descriptor must be owned by the scanning user.')
  }
  const rec: Partial<Record<string, unknown>> = JSON.parse(readFileSync(path, 'utf8')) ?? {}
  const { origin, hostDir, readPath, readOnly } = rec
  if (readOnly !== undefined && typeof readOnly !== 'boolean')
    throw new Error('FS sentinel descriptor readOnly must be a boolean.')
  const writeDir = readOnly === true ? (rec.writeDir ?? '') : rec.writeDir
  if (typeof origin !== 'string' || typeof readPath !== 'string' || typeof writeDir !== 'string') {
    throw new Error('FS sentinel descriptor needs string origin, readPath and writeDir.')
  }
  const minted =
    typeof hostDir === 'string' && isAbsolute(hostDir) && hostDir.includes('kovo-lab-sentinel-')
  if (!minted)
    throw new Error('FS sentinel descriptor hostDir is not a minted lab sentinel directory.')
  return { origin, hostDir, readPath, writeDir, ...(readOnly === true ? { readOnly } : {}) }
}

/** Rebuild the validated mount of a descriptor (reads the `<hostDir>/read` secret; never stored in env or JSON). */
function mountOfDescriptor(descriptor: LabFsSentinelDescriptor): LabFsSentinelMount {
  const { hostDir, readPath, writeDir, readOnly } = descriptor
  const readSecret = readFileSync(join(hostDir, 'read'), 'utf8').trim()
  const mount: LabFsSentinelMount = { readPath, readSecret, writeDir, hostDir }
  if (readOnly === true) mount.readOnly = true
  validateLabFsSentinelSpec(mount) // out-of-root paths, 256-bit secret, read file (+ write dir unless read-only)
  return mount
}

/** Normalized lab origin -> its validated 0600 descriptor (multi-app arena / warm-farm waves). */
export type LabFsSentinelMap = ReadonlyMap<string, LabFsSentinelDescriptor>

/** Per-origin sentinel lookup: the scan's primary origin is mounted, or no descriptor covers it. */
export type LabFsSentinelResolution =
  | { readonly kind: 'mounted'; readonly mount: LabFsSentinelMount }
  | { readonly kind: 'unavailable'; readonly reason: 'no_primary_origin' | 'origin_unmounted' }

/**
 * Parse `env[KOVO_LAB_FS_SENTINEL_MAP]` (a JSON object `{ "<lab origin>": "<0600 descriptor path>" }`, paths only,
 * NEVER a secret) and ALWAYS consume (delete) it so no worker sandbox or grandchild inherits it. Every descriptor is
 * validated like a single-file hand-off and must be bound to the origin it is keyed by; any malformed entry throws.
 */
export function loadLabFsSentinelMap(env: NodeJS.ProcessEnv): LabFsSentinelMap {
  const raw = env[LAB_FS_SENTINEL_MAP_ENV]?.trim()
  delete env[LAB_FS_SENTINEL_MAP_ENV]
  const map = new Map<string, LabFsSentinelDescriptor>()
  if (!raw) return map
  const parsed: unknown = JSON.parse(raw)
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed))
    throw new Error('FS sentinel map must be a JSON object of origin -> descriptor path.')
  for (const [key, path] of Object.entries(parsed)) {
    const origin = normalizeOrigin(key)
    if (!origin || typeof path !== 'string' || path.trim() === '')
      throw new Error('FS sentinel map entries need an http(s) origin and a descriptor path.')
    const descriptor = readLabFsSentinelDescriptor(path.trim())
    if (normalizeOrigin(descriptor.origin) !== origin)
      throw new Error('FS sentinel map entry origin does not match its descriptor origin.')
    if (map.has(origin)) throw new Error('FS sentinel map lists an origin twice.')
    map.set(origin, descriptor)
  }
  return map
}

/** Resolve the mount bound to the scan's primary origin (`origins[0]`, the origin the proof seam binds). */
export function resolveLabFsSentinelForOrigins(
  map: LabFsSentinelMap,
  origins: readonly string[],
): LabFsSentinelResolution {
  const primary = origins[0] ? normalizeOrigin(origins[0]) : undefined
  if (!primary) return { kind: 'unavailable', reason: 'no_primary_origin' }
  const descriptor = map.get(primary)
  return descriptor
    ? { kind: 'mounted', mount: mountOfDescriptor(descriptor) }
    : { kind: 'unavailable', reason: 'origin_unmounted' }
}

/**
 * Rebuild the scan's mount from the hand-off env: the multi-origin map (`KOVO_LAB_FS_SENTINEL_MAP`) entry for the
 * primary origin, else the single descriptor (`KOVO_LAB_FS_SENTINEL_FILE`) when its origin equals the primary origin
 * (`origins[0]`, the origin the proof seam binds the sentinel to). Both env entries are ALWAYS consumed (deleted) so no
 * worker sandbox or grandchild inherits them. A hand-off that covers no primary origin is refused (`origin_mismatch`).
 */
export function loadLabFsSentinelFromEnv(
  origins: readonly string[],
  env: NodeJS.ProcessEnv,
): Pick<ScanFsSentinel, 'mount' | 'refused'> {
  const map = loadLabFsSentinelMap(env)
  const path = env[LAB_FS_SENTINEL_FILE_ENV]?.trim()
  delete env[LAB_FS_SENTINEL_FILE_ENV]
  const fromMap = resolveLabFsSentinelForOrigins(map, origins)
  if (fromMap.kind === 'mounted') return { mount: fromMap.mount }
  if (!path) return map.size > 0 ? { refused: 'origin_mismatch' } : {}
  const descriptor = readLabFsSentinelDescriptor(path)
  const primary = origins[0] ? normalizeOrigin(origins[0]) : undefined
  if (!primary || primary !== normalizeOrigin(descriptor.origin))
    return { refused: 'origin_mismatch' }
  return { mount: mountOfDescriptor(descriptor) }
}

/** A scan process's sentinel: minted for a lab it boots itself (owned) or adopted from a descriptor hand-off. */
export interface ScanFsSentinel {
  readonly mount?: LabFsSentinelMount
  readonly refused?: 'origin_mismatch'
  /** Adopt the mount into `runner` for the scan's run id (no-op without a mount; cleared by runner stop/stopAll). */
  attach(runId: string): void
  /** Remove the sentinel dir when this process minted it (an adopted hand-off stays with its launcher). */
  release(): void
}

/** Sentinel-adopting runner seam (`LabRunner.adoptFsSentinel`). */
export interface FsSentinelAdopter {
  adoptFsSentinel(runId: string, mount: LabFsSentinelMount): void
}

export function acquireScanFsSentinel(input: {
  bootLab: boolean
  origins: readonly string[]
  baseDir: string
  env: NodeJS.ProcessEnv
  runner: FsSentinelAdopter
}): ScanFsSentinel {
  const loaded = loadLabFsSentinelFromEnv(input.origins, input.env)
  const owned = input.bootLab
  const mount = owned ? mintLabFsSentinel({ baseDir: input.baseDir }) : loaded.mount
  return {
    ...(mount ? { mount } : {}),
    ...(!owned && loaded.refused ? { refused: loaded.refused } : {}),
    attach: runId => {
      if (mount) input.runner.adoptFsSentinel(runId, mount)
    },
    release: () => {
      if (owned && mount) removeLabFsSentinel(mount)
    },
  }
}

/** Secret-free run-start `lab.fs_sentinel.available` event (availability + write-dir entry count only). */
export function emitLabFsSentinelAvailability(
  emit: (kind: string, message: string, detail: Record<string, unknown>) => void,
  view: LabFsSentinelHostView | undefined,
): void {
  const writeEntriesAtStart = view?.snapshotWriteDir().length ?? 0
  const message = `Out-of-root FS sentinels ${view ? 'available' : 'unavailable'} for this run`
  emit('lab.fs_sentinel.available', message, { available: Boolean(view), writeEntriesAtStart })
}
