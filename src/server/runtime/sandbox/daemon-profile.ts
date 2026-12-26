/**
 * Docker daemon mount profile: the `VOLUME_SUBPATH_UNSUPPORTED` gate — DooD `volume-subpath` scratch mode on a daemon
 * older than Docker 26 (from the ONE `docker info` probe; checked synchronously before every worker create).
 */
import { resolveDoodScratchConfig } from './worker-backend-docker.ts'
import { cachedDaemonInfo } from './worker-backend-portability.ts'
import { WorkerSandboxStartupError } from './worker-sandbox-startup-error.ts'

export type DaemonMountCode = 'VOLUME_SUBPATH_UNSUPPORTED'

/** A startup refusal: every worker create on this daemon would fail identically (`sandbox_unavailable`). */
export class DaemonMountProfileError extends WorkerSandboxStartupError {
  declare readonly code: DaemonMountCode
  constructor(code: DaemonMountCode, detail: string) {
    super(code, detail)
    this.name = 'DaemonMountProfileError'
  }
}

/** First Docker release accepting `--mount type=volume,volume-subpath=...` (API 1.45). */
const VOLUME_SUBPATH_MIN_MAJOR = 26

export interface DaemonInfoProfile {
  /** Major of `ServerVersion`, or null when absent / unparseable. */
  readonly serverMajor: number | null
}

/** Pure classification of a `docker info` document. */
export function parseDaemonInfoProfile(info: Readonly<Record<string, unknown>>): DaemonInfoProfile {
  const version =
    typeof info.ServerVersion === 'string' ? /^(\d+)\./.exec(info.ServerVersion) : null
  return { serverMajor: version ? Number(version[1]) : null }
}

/** Synchronous gate on the cached `docker info`: `volume-subpath` scratch needs Docker >= 26. */
export function assertDaemonMountMode(env: NodeJS.ProcessEnv): void {
  if (resolveDoodScratchConfig(env)?.mode !== 'volume_subpath') return
  const info = cachedDaemonInfo(env)
  // Unreachable daemon: no profile to judge; the create fails closed with the real endpoint error.
  if (info.kind === 'unanswered') return
  const major = parseDaemonInfoProfile(info.doc).serverMajor
  if (major !== null && major < VOLUME_SUBPATH_MIN_MAJOR) {
    throw new DaemonMountProfileError(
      'VOLUME_SUBPATH_UNSUPPORTED',
      `Docker ${major} cannot mount KOVO_WORKER_SCRATCH_VOLUME subpaths (needs >= ${VOLUME_SUBPATH_MIN_MAJOR}); ` +
        'upgrade Docker or set KOVO_HOST_SCRATCH_DIR.',
    )
  }
}
