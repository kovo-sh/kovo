/**
 * Host-only hand-off of a lab's out-of-root FS sentinels to the scan probing it (`ctx.prove.fileBoundary`). The proof
 * seam resolves sentinels through the shared LabRunner (`fsSentinelFor(runId)`); labs it did not launch under the scan's
 * run id are adopted into it (`LabRunner.adoptFsSentinel`):
 *   - CLI: boots the lab under its own boot id, then adopts the mount for the run (`acquireScanFsSentinel`);
 *   - OSS factory: scans in a CHILD process via a 0600 descriptor (`KOVO_LAB_FS_SENTINEL_FILE`:
 *     `{ origin, hostDir, access, readPath, writeDir, readOnly? }`, NEVER the secret) adopted only for its own origin;
 *   - multi-app arena / warm-farm waves: `KOVO_LAB_FS_SENTINEL_MAP` (`{ origin: descriptorPath }`) binds each cell's
 *     primary origin to its own mounted lab's descriptor (`resolveLabFsSentinelForOrigins`);
 *   - warm-farm / pre-started lab: a `pre_planted_read_only` descriptor whose secret was planted into the running container
 *     (`<hostDir>/read` only, no host-visible write dir) enables `out_of_root_read` proofs; write modes fail closed.
 */
import { writeFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_BOOT_SPEC_MAX_BYTES } from '../../core/budgets/run-safety-budgets-lab.ts'
import type { ContainerRuntimeProfile } from '../sandbox/container-runtime-profile.ts'
import { startVfsInotifyWatcher, type VfsInotifyWatch } from './fs-inotify-watcher.ts'
import { LAB_FS_SENTINEL_HEX_BYTES, readFsSentinelFile } from './fs-sentinel-snapshot.ts'
import type {
  LabFsSentinelHostView,
  LabFsSentinelMount,
  LabFsSentinelMountLocation,
} from './lab-runner-types.ts'
import {
  mintLabFsSentinel,
  removeLabFsSentinel,
  validateLabFsSentinelSpec,
} from './oss-onboarder.ts'
import type { LabPhysicalSensorJournal } from './physical-sensor-envelope.ts'

export const LAB_FS_SENTINEL_FILE_ENV = 'KOVO_LAB_FS_SENTINEL_FILE'
/** Multi-origin hand-off: JSON `{ "<lab origin>": "<0600 descriptor path>" }` (one wave, several mounted labs). */
export const LAB_FS_SENTINEL_MAP_ENV = 'KOVO_LAB_FS_SENTINEL_MAP'

/** Validated descriptor. The read secret stays in `<hostDir>/read`. */
export type LabFsSentinelDescriptor = LabFsSentinelMountLocation & {
  readonly origin: string
}

function normalizeOrigin(raw: string): string | undefined {
  const url = URL.parse(raw)
  return url && (url.protocol === 'http:' || url.protocol === 'https:') ? url.origin : undefined
}

/** Write the host-only 0600 descriptor for the lab origin. */
export function writeLabFsSentinelDescriptor(
  path: string,
  mount: LabFsSentinelMountLocation,
  origin: string,
): void {
  const normalized = normalizeOrigin(origin)
  if (!normalized) throw new Error('FS sentinel descriptor needs an http(s) lab origin.')
  const { hostDir, readPath, writeDir, readOnly } = mount
  const descriptor = {
    origin: normalized,
    hostDir,
    readPath,
    writeDir,
    access: readOnly === true ? 'pre_planted_read_only' : 'read_write',
    ...(readOnly === true ? { readOnly } : {}),
  }
  writeFileSync(path, JSON.stringify(descriptor) + '\n', { mode: 0o600, flag: 'wx' })
}

function descriptorIsReadOnly(access: unknown, readOnly: unknown): boolean {
  if (readOnly !== undefined && typeof readOnly !== 'boolean')
    throw new Error('FS sentinel readOnly must be a boolean.')
  if (access === undefined) return readOnly === true
  if (access !== 'read_write' && access !== 'pre_planted_read_only')
    throw new Error('FS sentinel access mode is unrecognized.')
  const prePlanted = access === 'pre_planted_read_only'
  if (readOnly !== undefined && readOnly !== prePlanted)
    throw new Error('FS sentinel access and readOnly disagree.')
  return prePlanted
}

/** Read a regular owner-only 0600 descriptor and normalize its access mode. */
export function readLabFsSentinelDescriptor(path: string): LabFsSentinelDescriptor {
  const bytes = readFsSentinelFile(path, LAB_BOOT_SPEC_MAX_BYTES, stat => {
    if ((stat.mode & 0o777n) !== 0o600n)
      throw new Error('FS sentinel descriptor must be mode 0600.')
    if (typeof process.getuid === 'function' && stat.uid !== BigInt(process.getuid()))
      throw new Error('FS sentinel descriptor must be owned by the scanning user.')
  })
  const rec: Partial<Record<string, unknown>> = JSON.parse(bytes.toString('utf8')) ?? {}
  const { origin, hostDir, readPath } = rec
  if (typeof origin !== 'string' || typeof readPath !== 'string')
    throw new Error('FS sentinel descriptor needs string origin and readPath.')
  if (
    typeof hostDir !== 'string' ||
    !isAbsolute(hostDir) ||
    !hostDir.includes('kovo-lab-sentinel-')
  )
    throw new Error('FS sentinel descriptor hostDir is not a minted lab sentinel directory.')
  const readOnly = descriptorIsReadOnly(rec.access, rec.readOnly)
  const writeDir = readOnly ? (rec.writeDir ?? '') : rec.writeDir
  if (typeof writeDir !== 'string') throw new Error('FS sentinel descriptor needs string writeDir.')
  const location = { origin, hostDir, readPath, writeDir }
  return readOnly ? { ...location, readOnly: true } : location
}

/** Rebuild the validated mount with the secret held in the host read file. */
function mountOfDescriptor(descriptor: LabFsSentinelDescriptor): LabFsSentinelMount {
  const { origin: _origin, ...location } = descriptor
  const maxReadBytes = LAB_FS_SENTINEL_HEX_BYTES + Buffer.byteLength('\r\n')
  const readSecret = readFsSentinelFile(join(location.hostDir, 'read'), maxReadBytes)
    .toString('utf8')
    .trim()
  const mount = { ...location, readSecret }
  validateLabFsSentinelSpec(mount)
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
  /**
   * Watch the mount's dual slots with the unprivileged inotify watcher, journaling into `sensors`; fails closed
   * (`vfs_inotify_unavailable`) without a mount, on a VM-backed engine, or on a dir without dual slots. `release()`
   * closes every watch this sentinel started.
   */
  watchVfs(input: {
    readonly profile: Pick<ContainerRuntimeProfile, 'vmBacked'>
    readonly sensors: LabPhysicalSensorJournal
  }): VfsInotifyWatch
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
  const watches: Array<() => void> = []
  return {
    ...(mount ? { mount } : {}),
    ...(!owned && loaded.refused ? { refused: loaded.refused } : {}),
    attach: runId => {
      if (mount) input.runner.adoptFsSentinel(runId, mount)
    },
    watchVfs: ({ profile, sensors }) => {
      if (!mount)
        return {
          kind: 'unavailable',
          reason: 'vfs_inotify_unavailable',
          detail: 'no FS sentinel mount',
        }
      const watch = startVfsInotifyWatcher({ hostDir: mount.hostDir, profile, sensors })
      if (watch.kind === 'watching') watches.push(watch.close)
      return watch
    },
    release: () => {
      for (const close of watches.splice(0)) close()
      if (owned && mount) removeLabFsSentinel(mount)
    },
  }
}

/** Secret-free run-start availability with the write-dir count or snapshot refusal. */
export function emitLabFsSentinelAvailability(
  emit: (kind: string, message: string, detail: Record<string, unknown>) => void,
  view: LabFsSentinelHostView | undefined,
): void {
  const message = `Out-of-root FS sentinels ${view ? 'available' : 'unavailable'} for this run`
  const detail: Record<string, unknown> = { available: Boolean(view), writeEntriesAtStart: 0 }
  if (view?.access === 'read_write') {
    try {
      const snapshot = view.snapshotWriteDir()
      switch (snapshot.kind) {
        case 'complete':
          detail.writeEntriesAtStart = snapshot.entries.length
          if (snapshot.oversizedEntries > 0) {
            detail.oversizedEntries = snapshot.oversizedEntries
            detail.maxCanonicalExpectedBytes = LAB_FS_SENTINEL_HEX_BYTES
          }
          break
        case 'inconclusive':
          detail.writeEntriesAtStart = null
          detail.writeSnapshotRefusal = snapshot.reason
          detail.maxEntries = snapshot.maxEntries
          break
        default:
          assertNever(snapshot)
      }
    } catch (err) {
      detail.writeEntriesAtStart = null
      detail.writeSnapshotRefusal = (err as NodeJS.ErrnoException).code ?? 'snapshot_failed'
    }
  }
  emit('lab.fs_sentinel.available', message, detail)
}
