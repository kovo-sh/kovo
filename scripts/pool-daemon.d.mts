/** Type surface for `pool-daemon.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { PoolNodeConfig } from './lib/pool-registry.mts'
export declare const DEFAULT_LEASE_TTL_SEC: number
/** One node of the daemon's `/status` reply. */
export type DaemonNodeStatus = PoolNodeConfig & {
  readonly online?: boolean
  readonly headroom?: { readonly effectiveFreeRatio: number; readonly usableCores?: number }
}
/** The daemon's `/status` reply, or null when it answered with an error; rejects when it is unreachable. */
export declare function getDaemonStatus(opts?: {
  readonly host?: string
  readonly port?: number
  readonly env?: NodeJS.ProcessEnv
  readonly fresh?: boolean
  readonly timeoutMs?: number
}): Promise<{ readonly nodes?: readonly DaemonNodeStatus[] } | null>
