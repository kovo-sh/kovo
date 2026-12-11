/**
 * Warm-farm container-to-container OOB relay for the Oracle Upper-Bound runner (`$0` LLM).
 *
 * Some farm targets (Label Studio: `SSRF_PROTECTION_ENABLED=true`) refuse any server-side fetch of a private address,
 * so the host canary listener advertised on the `docker0` bridge IP is never reachable from the app container and an
 * import-from-URL SSRF can never produce a callback. The farm seeder instead provisions an `ssrf-oob` relay container
 * on an RFC 2544 address (`personaSeed.ssrf_canary.oob_relay.url`, e.g. `http://198.18.0.10:8080`) that forwards each
 * TCP connection to a host AF_UNIX socket bind-mounted at `<stateDir>/target/<service>/canary.sock` (the relay's
 * `/run/oob/canary.sock`). The case's own canary broker binds that socket itself (`startListener({ relaySocketPath })`),
 * so relay callbacks reach the single durable OOB ingest gate as the host-attested AF_UNIX relay source class (never an
 * indistinguishable `127.0.0.1` TCP peer behind a bridge), and the relay URL is advertised as the public base.
 *
 * Only the listener topology changes: OOB custody (run-scoped random token, in-window callback) is untouched, and an
 * operator-pinned `KOVO_CANARY_HOST` / `KOVO_CANARY_PORT` / `KOVO_CANARY_PUBLIC_URL` always wins (no relay). The
 * relay listener options ride the case's own run (`runSynthExecution({ canaryListener })`), never `process.env`, so
 * `--concurrency N` cases keep independent relay endpoints.
 *
 * The relay container only ever dials its fixed `/run/oob/canary.sock`, so one farm state dir has exactly ONE usable
 * socket path: cases sharing it (built-in cases of one app, the target_case/clean variants of one external case)
 * serialize on an in-process per-path lease, a live listener owned by another process is never stolen (fail closed),
 * and a release never unlinks a socket something still accepts on.
 */
import { lstatSync, statSync, unlinkSync } from 'node:fs'
import { connect } from 'node:net'
import { join } from 'node:path'
import type { CanaryHostResolution } from '../../src/server/core/config/canary-host.ts'
import { resolveOracleRoute } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'

/** The relay container's fixed socket name inside its bind-mounted `/run/oob` directory. */
export const FARM_OOB_RELAY_SOCKET = 'canary.sock'
/** Linux `sockaddr_un.sun_path` capacity (108 bytes including the terminating NUL). */
const MAX_UNIX_SOCKET_PATH_BYTES = 107
/** Env keys an operator may pin; any one of them set disables the relay (mirrors `wof_scan_oob_relay_spec`). */
export const OOB_RELAY_ENV_KEYS = [
  'KOVO_CANARY_HOST',
  'KOVO_CANARY_PORT',
  'KOVO_CANARY_PUBLIC_URL',
] as const

export interface FarmOobRelay {
  /** Absolute host path of the AF_UNIX socket the relay container connects to. */
  readonly socketPath: string
  /** Container-reachable relay origin minted into callback URLs (`KOVO_CANARY_PUBLIC_URL`). */
  readonly publicUrl: string
}

const record = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

export const isDir = (p: string): boolean => {
  try {
    return statSync(p).isDirectory()
  } catch {
    return false
  }
}

/** A single relative path segment (`ssrf-oob`): never absolute, never a traversal. */
const SERVICE_DIR_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

/**
 * The farm OOB relay declared by `farm.json` (`personaSeed.ssrf_canary.oob_relay`), or `null` when the target has no
 * relay, its socket directory is absent (stale/foreign state), or the socket path would overflow `sun_path`.
 */
export function resolveFarmOobRelay(
  stateDir: string | null,
  farm: Readonly<Record<string, unknown>> | null,
): FarmOobRelay | null {
  if (!stateDir) return null
  const relay = record(record(record(farm?.personaSeed)?.ssrf_canary)?.oob_relay)
  const service = typeof relay?.service === 'string' ? relay.service : ''
  const url = typeof relay?.url === 'string' ? relay.url : ''
  if (!SERVICE_DIR_RE.test(service) || service.includes('..') || !url) return null
  let publicUrl: string
  try {
    const u = new URL(url)
    if (u.protocol !== 'http:' || !u.hostname) return null
    publicUrl = u.origin
  } catch {
    return null
  }
  const dir = join(stateDir, 'target', service)
  if (!isDir(dir)) return null
  const socketPath = join(dir, FARM_OOB_RELAY_SOCKET)
  if (Buffer.byteLength(socketPath) > MAX_UNIX_SOCKET_PATH_BYTES) return null
  return { socketPath, publicUrl }
}

/** The prove route whose kernel settlement needs an in-window OOB callback to the host canary broker. */
const OOB_CALLBACK_ROUTE = 'oob_custody'

/**
 * True when `oracleRoute` (canonical name or alias, per the prove routing table) settles on `oob_custody`: a
 * containerized farm target of that route reaches the host canary only through its farm relay.
 */
export function oobRelayRequired(oracleRoute: string): boolean {
  return resolveOracleRoute(oracleRoute)?.canonical === OOB_CALLBACK_ROUTE
}

/** True when the operator pinned any canary listener setting (the relay must then stay off). */
export function operatorPinnedCanary(env: Readonly<Record<string, string | undefined>>): boolean {
  return OOB_RELAY_ENV_KEYS.some(k => Boolean(env[k]?.trim()))
}

/**
 * Explicit canary listener options for ONE case's run (`CanaryBroker.startListener`): threaded into that run's own
 * broker, never leased onto process-global `process.env`, so concurrent cases cannot clobber each other's endpoint.
 */
export interface CaseCanaryListener {
  readonly host: string
  readonly advertiseHost?: string
  readonly port?: number
  readonly publicBaseUrl?: string
  /** Tier-B internal metadata (IMDS) listener: set on relayed leases, whose public relay base never serves `/i/`. */
  readonly imds?: { readonly host: string; readonly advertiseHost?: string; readonly port: number }
  /** Farm relay AF_UNIX socket the case's broker serves attested relay callbacks on (relayed leases only). */
  readonly relaySocketPath?: string
}

/** Operator Tier-B IMDS pins (`canaryImdsBaseUrl` / `canaryImdsListenerConfig`): when any is set the env governs. */
export const OOB_IMDS_ENV_KEYS = [
  'KOVO_OOB_IMDS_BASE_URL',
  'KOVO_OOB_IMDS_HOST',
  'KOVO_OOB_IMDS_PORT',
  'KOVO_OOB_IMDS_ADVERTISE_HOST',
] as const

/**
 * The relayed case's Tier-B IMDS listener. The relay's public base (RFC 2544 `198.18/15`) is never private, so the run's
 * broker would serve no metadata route at all and every blind sink without a Tier-A readback could only settle as
 * `oob_external_blind_webhook_only`. Bound where the case's non-relayed listener would bind (the docker-host
 * `fallback`, else loopback) so the target reaches it as it would the canary; `null` when the operator pinned IMDS.
 */
export function relayImdsListener(
  fallback: CaseCanaryListener | null,
  env: Readonly<Record<string, string | undefined>>,
): CaseCanaryListener['imds'] | null {
  if (OOB_IMDS_ENV_KEYS.some(k => Boolean(env[k]?.trim()))) return null
  const host = fallback?.host ?? '127.0.0.1'
  return {
    host,
    ...(fallback?.advertiseHost ? { advertiseHost: fallback.advertiseHost } : {}),
    port: 0,
  }
}

/**
 * The docker-host canary resolution as per-case listener options; `null` for an operator-explicit or loopback
 * resolution (the run's broker then binds from the operator env / strict loopback, exactly as before).
 */
export function canaryHostListener(resolution: CanaryHostResolution): CaseCanaryListener | null {
  if (resolution.source === 'explicit' || resolution.source === 'loopback') return null
  return {
    host: resolution.bindHost,
    ...(resolution.advertiseHost !== resolution.bindHost
      ? { advertiseHost: resolution.advertiseHost }
      : {}),
  }
}

export interface OobRelaySocketLease {
  /** Canary listener for the case: loopback TCP bind, relay URL advertised, broker-bound relay socket. */
  readonly listener: CaseCanaryListener & {
    readonly publicBaseUrl: string
    readonly relaySocketPath: string
  }
  stop(): Promise<void>
}

/** True when something accepts connections on the AF_UNIX socket at `p` (a live listener, possibly another process). */
function socketIsLive(p: string): Promise<boolean> {
  return new Promise(res => {
    const probe = connect({ path: p })
    probe.once('connect', () => {
      probe.destroy()
      res(true)
    })
    // ECONNREFUSED / ENOENT / ENOTSOCK: a stale leftover from a dead listener (or a plain file) that is safe to replace.
    probe.once('error', () => res(false))
  })
}

const pathExists = (p: string): boolean => {
  try {
    lstatSync(p)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw err
  }
}

/** Remove a dead leftover at `p` (never follows a symlink); anything still accepting on `p` is left alone. */
async function unlinkDeadSocket(p: string): Promise<void> {
  if (pathExists(p) && !(await socketIsLive(p))) unlinkSync(p)
}

/**
 * Clear `relay.socketPath` for the case's broker to bind (`startListener({ relaySocketPath })`, world-connectable for
 * the relay container's user) and return its listener options. Throws (never steals) when another live listener already
 * serves the path. Callers in this process serialize via `leaseCaseCanary`.
 */
export async function prepareOobRelaySocket(relay: FarmOobRelay): Promise<OobRelaySocketLease> {
  if (await socketIsLive(relay.socketPath))
    throw new Error(`oob relay socket ${relay.socketPath} is held by another live listener`)
  if (pathExists(relay.socketPath)) unlinkSync(relay.socketPath)
  return {
    listener: {
      host: '127.0.0.1',
      publicBaseUrl: relay.publicUrl,
      relaySocketPath: relay.socketPath,
    },
    // The broker unlinks its socket when it closes (`closeOob()`); this only clears a leftover of a crashed run.
    stop: async () => {
      try {
        await unlinkDeadSocket(relay.socketPath)
      } catch (err) {
        // The socket lives in farm state the next scan re-creates; report, never fail the scorecard on cleanup.
        process.stderr.write(
          `upper-bound: oob relay socket cleanup failed: ${(err as Error).message}\n`,
        )
      }
    },
  }
}

/** In-process per-socket-path lease chain; an entry is dropped once its last holder releases (bounded by live leases). */
const relayLeaseTails = new Map<string, Promise<void>>()

/** Wait for every earlier holder of `socketPath` in this process; resolves the release hook for this holder. */
async function acquireRelayPath(socketPath: string): Promise<() => void> {
  const prior = relayLeaseTails.get(socketPath) ?? Promise.resolve()
  let releaseHook!: () => void
  const mine = new Promise<void>(res => (releaseHook = res))
  const tail = prior.then(() => mine)
  relayLeaseTails.set(socketPath, tail)
  await prior
  return () => {
    releaseHook()
    if (relayLeaseTails.get(socketPath) === tail) relayLeaseTails.delete(socketPath)
  }
}

export interface CaseCanaryLease {
  /** True when this case's canary broker serves the farm OOB relay socket. */
  readonly relayed: boolean
  /** This case's listener options (`null`: the run binds from the operator env / strict loopback). */
  readonly listener: CaseCanaryListener | null
  /** Release the relay socket path (a no-op when not relayed). Call once. */
  release(): Promise<void>
}

/**
 * Lease `relay` for one case (its listener wins, plus a Tier-B IMDS listener: {@link relayImdsListener}), else the
 * case's docker-host `fallback`; zero env mutation. Leases on one socket path are exclusive in this process: a second
 * lease waits until the first `release()`.
 */
export async function leaseCaseCanary(
  relay: FarmOobRelay | undefined,
  fallback: CaseCanaryListener | null,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<CaseCanaryLease> {
  if (!relay) return { relayed: false, listener: fallback, release: async () => undefined }
  const unlock = await acquireRelayPath(relay.socketPath)
  let socket: OobRelaySocketLease
  try {
    socket = await prepareOobRelaySocket(relay)
  } catch (err) {
    unlock()
    throw err
  }
  const imds = relayImdsListener(fallback, env)
  return {
    relayed: true,
    listener: imds ? { ...socket.listener, imds } : socket.listener,
    release: async () => {
      try {
        await socket.stop()
      } finally {
        unlock()
      }
    },
  }
}
