/**
 * Warm-farm container-to-container OOB relay for the Oracle Upper-Bound runner (`$0` LLM).
 *
 * Some farm targets (Label Studio: `SSRF_PROTECTION_ENABLED=true`) refuse any server-side fetch of a private address,
 * so the host canary listener advertised on the `docker0` bridge IP is never reachable from the app container and an
 * import-from-URL SSRF can never produce a callback. The farm seeder instead provisions an `ssrf-oob` relay container
 * on an RFC 2544 address (`personaSeed.ssrf_canary.oob_relay.url`, e.g. `http://198.18.0.10:8080`) that forwards each
 * TCP connection to a host AF_UNIX socket bind-mounted at `<stateDir>/target/<service>/canary.sock` (the relay's
 * `/run/oob/canary.sock`). `warm-oss-farm.sh scan` bridges that socket to an ephemeral `127.0.0.1` canary port and
 * advertises the relay URL as `KOVO_CANARY_PUBLIC_URL`; this module does the same in-process for one runner case, so
 * the upper-bound verdict ceiling sees the exact OOB topology the live product scan uses.
 *
 * Only the listener topology changes: OOB custody (run-scoped random token, in-window callback) is untouched, and an
 * operator-pinned `KOVO_CANARY_HOST` / `KOVO_CANARY_PORT` / `KOVO_CANARY_PUBLIC_URL` always wins (no relay). The
 * bridge's listener options ride the case's own run (`runSynthExecution({ canaryListener })`), never `process.env`, so
 * `--concurrency N` cases keep independent relay endpoints.
 *
 * The relay container only ever dials its fixed `/run/oob/canary.sock`, so one farm state dir has exactly ONE usable
 * socket path: cases sharing it (built-in cases of one app, the target_case/clean variants of one external case)
 * serialize on an in-process per-path lease, a live bridge owned by another process is never stolen (fail closed),
 * and a bridge only unlinks the socket it bound itself (inode + ctime identity, and never while something accepts on it).
 */
import { chmodSync, lstatSync, statSync, unlinkSync } from 'node:fs'
import { connect, createServer, type AddressInfo, type Server, type Socket } from 'node:net'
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

export interface OobRelayBridge {
  /** Canary listener for the case (`127.0.0.1:<port>` bind, relay URL advertised). */
  readonly listener: CaseCanaryListener & { readonly port: number; readonly publicBaseUrl: string }
  stop(): Promise<void>
}

async function freeLoopbackPort(): Promise<number> {
  const probe = createServer()
  await new Promise<void>((res, rej) => {
    probe.once('error', rej)
    probe.listen(0, '127.0.0.1', () => res())
  })
  const { port } = probe.address() as AddressInfo
  await new Promise<void>(res => probe.close(() => res()))
  return port
}

/**
 * Identity of the socket at `p` (`null` when absent); never follows a symlink. Inode numbers alone are reused right
 * after an unlink (ext4/tmpfs hand the freed inode to the next bind), so the nanosecond ctime tells them apart.
 */
const socketIdentity = (p: string): string | null => {
  try {
    const st = lstatSync(p, { bigint: true })
    return `${st.dev}:${st.ino}:${st.ctimeNs}`
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** True when something accepts connections on the AF_UNIX socket at `p` (a live bridge, possibly another process). */
function socketIsLive(p: string): Promise<boolean> {
  return new Promise(res => {
    const probe = connect({ path: p })
    probe.once('connect', () => {
      probe.destroy()
      res(true)
    })
    // ECONNREFUSED / ENOENT / ENOTSOCK: a stale leftover from a dead bridge (or a plain file) that is safe to replace.
    probe.once('error', () => res(false))
  })
}

/**
 * Unlink `p` only while it is still the socket this (already closed) bridge bound: a later owner's socket is never
 * removed, even when it re-received the same inode — anything still accepting on `p` is not ours.
 */
async function unlinkOwnedSocket(p: string, id: string): Promise<void> {
  if (socketIdentity(p) === id && !(await socketIsLive(p))) unlinkSync(p)
}

/**
 * Start the host-side AF_UNIX -> `127.0.0.1:<ephemeral-port>` bridge at `relay.socketPath` (world-connectable so the
 * relay container's user can reach it) and return the canary env that binds the listener on that port. Throws (never
 * steals) when another live bridge already serves the path. Callers in this process serialize via `leaseCaseCanary`.
 */
export async function startOobRelayBridge(relay: FarmOobRelay): Promise<OobRelayBridge> {
  if (await socketIsLive(relay.socketPath))
    throw new Error(`oob relay socket ${relay.socketPath} is held by another live bridge`)
  if (socketIdentity(relay.socketPath) !== null) unlinkSync(relay.socketPath)
  // The upstream port is freed again before the case's canary broker binds it (the broker owns that listener); a
  // foreign bind in that window can only lose callbacks (a false negative), never forge a confirmation.
  const port = await freeLoopbackPort()
  const clients = new Set<Socket>()
  const server: Server = createServer(client => {
    const upstream = connect({ host: '127.0.0.1', port })
    clients.add(client).add(upstream)
    const teardown = (): void => {
      client.destroy()
      upstream.destroy()
      clients.delete(client)
      clients.delete(upstream)
    }
    client.on('error', teardown).on('close', teardown)
    upstream.on('error', teardown).on('close', teardown)
    client.pipe(upstream)
    upstream.pipe(client)
  })
  await new Promise<void>((res, rej) => {
    server.once('error', rej)
    server.listen(relay.socketPath, () => res())
  })
  const close = async (): Promise<void> => {
    for (const s of clients) s.destroy()
    await new Promise<void>(res => server.close(() => res()))
  }
  let id: string
  try {
    chmodSync(relay.socketPath, 0o666)
    // Captured after the chmod (which bumps ctime) so the identity matches the socket as this bridge leaves it.
    const bound = socketIdentity(relay.socketPath)
    if (bound === null) throw new Error(`oob relay socket ${relay.socketPath} vanished after bind`)
    id = bound
  } catch (err) {
    await close()
    throw err
  }
  return {
    listener: { host: '127.0.0.1', port, publicBaseUrl: relay.publicUrl },
    stop: async () => {
      await close()
      try {
        await unlinkOwnedSocket(relay.socketPath, id)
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
  /** True when this case's canary listener rides the farm OOB relay bridge. */
  readonly relayed: boolean
  /** This case's listener options (`null`: the run binds from the operator env / strict loopback). */
  readonly listener: CaseCanaryListener | null
  /** Stop the bridge (a no-op when not relayed). Call once. */
  release(): Promise<void>
}

/**
 * Bridge `relay` for one case (its listener wins, plus a Tier-B IMDS listener: {@link relayImdsListener}), else the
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
  let bridge: OobRelayBridge
  try {
    bridge = await startOobRelayBridge(relay)
  } catch (err) {
    unlock()
    throw err
  }
  const imds = relayImdsListener(fallback, env)
  return {
    relayed: true,
    listener: imds ? { ...bridge.listener, imds } : bridge.listener,
    release: async () => {
      try {
        await bridge.stop()
      } finally {
        unlock()
      }
    },
  }
}
