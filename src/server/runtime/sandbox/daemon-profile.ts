/**
 * Docker daemon mount profile: classifies whether host-written mount backing dirs (`mount-manifest.ts`) are actually
 * usable by worker UID 10001 on THIS daemon, as one of four operator-actionable codes:
 *   - `VOLUME_SUBPATH_UNSUPPORTED` — DooD `volume-subpath` mode on a daemon older than Docker 26 (from the ONE cached
 *     `docker info` probe; checked synchronously before every worker create);
 *   - `MOUNT_FS_FOREIGN` — the daemon mounted a different filesystem than the host wrote (remote daemon, Desktop VM
 *     without file sharing, untranslated DooD path): the probe nonce is absent or differs inside the container;
 *   - `MOUNT_IDMAP_REMAPPED` — user-namespace remapping (daemon `userns` / rootless): the container cannot reach the
 *     shared-group mount, or the file it wrote lands on the host under a uid other than 10001;
 *   - `MOUNT_EACCES` — permission denied without remapping (mode / group drift).
 * The nonce probe runs one throwaway `--network none` container per (endpoint, image, scratch mode), cached per process.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  allocateMountDir,
  MOUNTS,
  normalizePermissions,
  toMountArg,
  WORKER_UID,
} from './mount-manifest.ts'
import {
  cleanupSessionSubdir,
  resolveDoodScratchConfig,
  resolveWorkerSharedGid,
} from './worker-backend-docker.ts'
import {
  cachedDaemonInfoJson,
  parseDaemonInfo,
  resolveWorkerDockerHost,
} from './worker-backend-portability.ts'
import type { DockerRunner } from './worker-backend-types.ts'

export type DaemonMountCode =
  | 'MOUNT_FS_FOREIGN'
  | 'MOUNT_IDMAP_REMAPPED'
  | 'MOUNT_EACCES'
  | 'VOLUME_SUBPATH_UNSUPPORTED'

export class DaemonMountProfileError extends Error {
  readonly code: DaemonMountCode
  constructor(code: DaemonMountCode, detail: string) {
    super(`${code}: ${detail}`)
    this.name = 'DaemonMountProfileError'
    this.code = code
  }
}

/** First Docker release accepting `--mount type=volume,volume-subpath=...` (API 1.45). */
const VOLUME_SUBPATH_MIN_MAJOR = 26
/** Ceiling for one throwaway probe container (create + start + node boot + exit). */
const MOUNT_PROBE_TIMEOUT_MS = 20_000

export interface DaemonInfoProfile {
  /** Major of `ServerVersion`, or null when absent / unparseable. */
  readonly serverMajor: number | null
  /** `SecurityOptions` attests daemon `userns` remapping or a rootless daemon. */
  readonly idmapped: boolean
}

/** Pure classification of a `docker info` object (`parseDaemonInfo`); null when the daemon was unreachable. */
export function parseDaemonInfoProfile(
  info: Record<string, unknown> | null,
): DaemonInfoProfile | null {
  if (info === null) return null
  const version =
    typeof info.ServerVersion === 'string' ? /^(\d+)\./.exec(info.ServerVersion) : null
  const options = Array.isArray(info.SecurityOptions) ? info.SecurityOptions : []
  const names = options
    .filter((o): o is string => typeof o === 'string')
    .flatMap(o => o.split(','))
    .filter(field => field.startsWith('name='))
    .map(field => field.slice('name='.length))
  return {
    serverMajor: version ? Number(version[1]) : null,
    idmapped: names.includes('userns') || names.includes('rootless'),
  }
}

/** Synchronous gate on the cached `docker info`: `volume-subpath` scratch needs Docker >= 26. */
export function assertDaemonMountMode(env: NodeJS.ProcessEnv): void {
  if (resolveDoodScratchConfig(env)?.mode !== 'volume_subpath') return
  // Unreachable daemon: no profile to judge; the create fails closed with the real endpoint error.
  const major = parseDaemonInfoProfile(parseDaemonInfo(cachedDaemonInfoJson(env)))?.serverMajor
  if (major !== undefined && major !== null && major < VOLUME_SUBPATH_MIN_MAJOR) {
    throw new DaemonMountProfileError(
      'VOLUME_SUBPATH_UNSUPPORTED',
      `Docker ${major} cannot mount KOVO_WORKER_SCRATCH_VOLUME subpaths (needs >= ${VOLUME_SUBPATH_MIN_MAJOR}); ` +
        'upgrade Docker or set KOVO_HOST_SCRATCH_DIR.',
    )
  }
}

/** What the probe container reported (`R:<nonce>` | `RE:<errno>`, then `W:ok` | `WE:<errno>`). */
export interface MountProbeObservation {
  readonly read:
    | { readonly ok: true; readonly content: string }
    | { readonly ok: false; readonly code: string }
  readonly write: { readonly ok: true } | { readonly ok: false; readonly code: string }
  /** Host view of the file the container wrote: null when absent. */
  readonly written: { readonly content: string; readonly uid: number } | null
}

const PERMISSION_CODES = new Set(['EACCES', 'EPERM'])

/** Pure classification of one probe observation; null = the mount contract holds on this daemon. */
export function classifyMountProbe(
  observation: MountProbeObservation,
  expected: { readonly readNonce: string; readonly writeNonce: string; readonly idmapped: boolean },
): DaemonMountCode | null {
  const { read, write, written } = observation
  const denied =
    (!read.ok && PERMISSION_CODES.has(read.code)) || (!write.ok && PERMISSION_CODES.has(write.code))
  if (denied) return expected.idmapped ? 'MOUNT_IDMAP_REMAPPED' : 'MOUNT_EACCES'
  if (!read.ok || read.content !== expected.readNonce) return 'MOUNT_FS_FOREIGN'
  if (!write.ok || written === null || written.content !== expected.writeNonce)
    return 'MOUNT_FS_FOREIGN'
  return written.uid === WORKER_UID ? null : 'MOUNT_IDMAP_REMAPPED'
}

/** Probe script run by `node` inside the worker image: reads the host nonce, writes the echo nonce. */
const PROBE_SCRIPT = `const fs = require("node:fs"); const dir = process.argv[1];
try { console.log("R:" + fs.readFileSync(dir + "/nonce", "utf8")) } catch (e) { console.log("RE:" + e.code) }
try { fs.writeFileSync(dir + "/echo", process.argv[2]); console.log("W:ok") } catch (e) { console.log("WE:" + e.code) }`

function parseProbeOutput(stdout: string): Pick<MountProbeObservation, 'read' | 'write'> {
  const lines = stdout.split('\n')
  const value = (prefix: string) => lines.find(l => l.startsWith(prefix))?.slice(prefix.length)
  const content = value('R:')
  const write = value('W:')
  return {
    read:
      content !== undefined
        ? { ok: true, content }
        : { ok: false, code: value('RE:') ?? 'NO_OUTPUT' },
    write: write === 'ok' ? { ok: true } : { ok: false, code: value('WE:') ?? 'NO_OUTPUT' },
  }
}

export type DaemonMountProfile =
  | { readonly status: 'ok'; readonly info: DaemonInfoProfile | null }
  | {
      readonly status: 'mismatch'
      readonly code: DaemonMountCode
      readonly info: DaemonInfoProfile | null
    }

async function runMountProbe(input: {
  docker: DockerRunner
  image: string
  env: NodeJS.ProcessEnv
  signal: AbortSignal
}): Promise<DaemonMountProfile> {
  const { env } = input
  assertDaemonMountMode(env)
  const info = parseDaemonInfoProfile(parseDaemonInfo(cachedDaemonInfoJson(env)))
  const sharedGid = resolveWorkerSharedGid(env)
  const dir = allocateMountDir(env, {
    sessionId: `mprobe-${randomUUID()}`,
    subdir: 'probe',
    prefix: 'kovo-mprobe-',
  })
  try {
    normalizePermissions(dir, 'rw-dir', sharedGid)
    const readNonce = randomBytes(16).toString('hex')
    const writeNonce = randomBytes(16).toString('hex')
    writeFileSync(join(dir, 'nonce'), readNonce, { flag: 'wx' })
    normalizePermissions(join(dir, 'nonce'), 'file', sharedGid)
    const target = MOUNTS.mountProbe.target
    const stdout = await input.docker(
      [
        'run',
        '--rm',
        '--pull',
        'never',
        '--network',
        'none',
        '--user',
        `${WORKER_UID}:${WORKER_UID}`,
        ...(sharedGid !== null ? ['--group-add', String(sharedGid)] : []),
        '--read-only',
        '--cap-drop',
        'ALL',
        '--security-opt',
        'no-new-privileges',
        ...toMountArg(MOUNTS.mountProbe, dir, env),
        '--entrypoint',
        'node',
        input.image,
        '-e',
        PROBE_SCRIPT,
        target,
        writeNonce,
      ],
      AbortSignal.any([input.signal, AbortSignal.timeout(MOUNT_PROBE_TIMEOUT_MS)]),
    )
    const echo = join(dir, 'echo')
    let written: MountProbeObservation['written'] = null
    try {
      written = { content: readFileSync(echo, 'utf8'), uid: statSync(echo).uid }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
    const code = classifyMountProbe(
      { ...parseProbeOutput(stdout), written },
      { readNonce, writeNonce, idmapped: info?.idmapped === true },
    )
    return code === null ? { status: 'ok', info } : { status: 'mismatch', code, info }
  } finally {
    cleanupSessionSubdir(dir, env)
  }
}

const profiles = new Map<string, Promise<DaemonMountProfile>>()

/**
 * Cached daemon mount profile (one probe container per endpoint / image / scratch mode per process; a failed probe
 * run is not cached and rethrows). `VOLUME_SUBPATH_UNSUPPORTED` throws before any container is created.
 */
export function probeDaemonMountProfile(input: {
  docker: DockerRunner
  image: string
  env: NodeJS.ProcessEnv
  signal: AbortSignal
}): Promise<DaemonMountProfile> {
  const dood = resolveDoodScratchConfig(input.env)
  const key = [resolveWorkerDockerHost(input.env), input.image, dood?.mode ?? 'bind'].join('\0')
  const cached = profiles.get(key)
  if (cached) return cached
  const pending = runMountProbe(input)
  profiles.set(key, pending)
  pending.catch(() => profiles.delete(key))
  return pending
}
