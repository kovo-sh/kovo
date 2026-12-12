/**
 * Server-probed container runtime profile (c58 M4-1): what the engine behind the resolved endpoint actually is,
 * measured from its own Docker-compatible API (`/version`, `/info`, `/_ping`, and `/libpod/info` on Podman) — never
 * from the CLI binary name, so a `podman-docker` shim (a `docker` binary that drives Podman) classifies as Podman.
 *
 * Measured facts: engine kind (the `/version` component the server reports), rootless / userns remap
 * (`SecurityOptions`), VM backing (server kernel differs from the host kernel, or a non-Linux host), SELinux `:Z`
 * relabel need on Kovo scratch mounts, builder (BuildKit `Builder-Version` header / Podman buildah) and the Podman
 * network backend (`netavark`). The endpoint resolver is the shared worker-backend one; plaintext `tcp://`
 * endpoints (the compose `docker-proxy:2375` included) are refused before any byte is sent.
 */
import { request } from 'node:http'
import { release } from 'node:os'
import { assertNever } from '../../../shared/run-status.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import { resolveWorkerDockerHost } from './worker-backend-portability.ts'

// ---------------------------------------------------------------------------------------------------------------
// Endpoint
// ---------------------------------------------------------------------------------------------------------------

export type EngineEndpointRefusal =
  /** `tcp://` / `http://` without TLS (e.g. the compose `docker-proxy:2375` socket proxy). */
  | 'PLAINTEXT_TCP_ENGINE'
  /** The shared resolver rejected the endpoint (untrusted remote host, malformed URL, ...). */
  | 'UNTRUSTED_ENGINE_ENDPOINT'
  /** A scheme this probe has no transport for (`ssh://`, `npipe://`, `https://`). */
  | 'UNSUPPORTED_ENGINE_ENDPOINT'

export type EngineEndpoint =
  | { readonly kind: 'unix_socket'; readonly raw: string; readonly socketPath: string }
  | {
      readonly kind: 'refused'
      readonly raw: string
      readonly code: EngineEndpointRefusal
      readonly detail: string
    }

/** Classify a resolved endpoint string; `resolveError` is the shared resolver's rejection (untrusted host). */
function classifyEngineEndpoint(raw: string, resolveError: string | null): EngineEndpoint {
  if (resolveError !== null) {
    return { kind: 'refused', raw, code: 'UNTRUSTED_ENGINE_ENDPOINT', detail: resolveError }
  }
  const unix = /^unix:\/\/(\/[^?#\r\n]+)$/.exec(raw)
  if (unix) return { kind: 'unix_socket', raw, socketPath: unix[1] }
  if (/^(?:tcp|http):\/\//i.test(raw)) {
    return {
      kind: 'refused',
      raw,
      code: 'PLAINTEXT_TCP_ENGINE',
      detail: `${raw} is an unauthenticated plaintext engine endpoint; the runtime profile is probed only over a local Unix socket`,
    }
  }
  return {
    kind: 'refused',
    raw,
    code: 'UNSUPPORTED_ENGINE_ENDPOINT',
    detail: `${raw} has no local-socket transport`,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------------------------------------------

export interface EngineApiResponse {
  readonly status: number
  /** Lower-cased header names. */
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}

/** One `GET <path>` against the engine API; rejects with `signal.reason` once the signal aborts. */
export type EngineApiTransport = (path: string, signal: AbortSignal) => Promise<EngineApiResponse>

/** Production transport: HTTP/1.1 over the engine's Unix socket; buffers the engine's whole response (no truncation). */
export function unixSocketEngineTransport(socketPath: string): EngineApiTransport {
  return (path, signal) =>
    new Promise((resolve, reject) => {
      const req = request(
        { socketPath, path, method: 'GET', headers: { host: 'docker' }, signal },
        res => {
          const chunks: Buffer[] = []
          res.on('data', (chunk: Buffer) => chunks.push(chunk))
          res.on('error', reject)
          res.on('end', () => {
            const headers: Record<string, string> = {}
            for (const [name, value] of Object.entries(res.headers)) {
              if (typeof value === 'string') headers[name.toLowerCase()] = value
              else if (Array.isArray(value)) headers[name.toLowerCase()] = value.join(', ')
            }
            resolve({
              status: res.statusCode ?? 0,
              headers,
              body: Buffer.concat(chunks).toString('utf8'),
            })
          })
        },
      )
      req.on('error', error => reject(signal.aborted ? signal.reason : error))
      req.end()
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------------------------------------------

export type ContainerEngineKind = 'docker' | 'podman'

export type EngineBuilder =
  | { readonly kind: 'buildkit'; readonly rootless: boolean }
  | { readonly kind: 'classic' }
  | { readonly kind: 'buildah'; readonly rootless: boolean }
  /** Docker answered `/_ping` without a `Builder-Version` header. */
  | { readonly kind: 'unreported' }

export type EngineNetwork =
  | { readonly kind: 'docker_bridge' }
  /** Podman's reported `host.networkBackend` (`netavark`, `cni`, ...), verbatim. */
  | { readonly kind: 'podman'; readonly backend: string }

export interface ContainerRuntimeProfile {
  readonly engine: ContainerEngineKind
  readonly serverVersion: string
  readonly apiVersion: string
  readonly rootless: boolean
  readonly usernsRemap: boolean
  readonly vm: {
    readonly backed: boolean
    /** The server's `OperatingSystem` verbatim (e.g. a desktop VM product name). */
    readonly operatingSystem: string
    readonly serverKernel: string
    readonly hostKernel: string
    readonly hostPlatform: string
  }
  readonly selinux: { readonly enabled: boolean; readonly scratchMountLabel: 'Z' | 'none' }
  readonly builder: EngineBuilder
  readonly network: EngineNetwork
}

export type RuntimeProfileProbe =
  | {
      readonly kind: 'profiled'
      readonly socketPath: string
      readonly profile: ContainerRuntimeProfile
    }
  | { readonly kind: 'refused'; readonly endpoint: EngineEndpoint & { readonly kind: 'refused' } }
  | {
      readonly kind: 'unreachable'
      readonly socketPath: string
      readonly path: string
      readonly error: string
    }
  /** The server answered but reported neither a Docker `Engine` nor a `Podman Engine` component. */
  | {
      readonly kind: 'unrecognized'
      readonly socketPath: string
      readonly components: readonly string[]
    }

export interface RuntimeProfileHost {
  readonly platform: string
  readonly kernelRelease: string
}

export interface RuntimeProfileDeps {
  readonly env: ConfigEnv
  /** Shared validated endpoint resolver (throws on an untrusted endpoint). */
  readonly resolveEndpoint: (env: ConfigEnv) => string
  readonly transportFor: (socketPath: string) => EngineApiTransport
  readonly host: RuntimeProfileHost
}

/** Production deps: live config env, the worker-backend endpoint resolver, the Unix-socket transport, `os.release()`. */
export function productionRuntimeProfileDeps(): RuntimeProfileDeps {
  return {
    env: runtimeConfigEnv(),
    resolveEndpoint: env => resolveWorkerDockerHost(env),
    transportFor: unixSocketEngineTransport,
    host: { platform: process.platform, kernelRelease: release() },
  }
}

/** Resolve + classify the engine endpoint through the shared resolver (a rejection becomes a typed refusal). */
export function resolveEngineEndpoint(deps: RuntimeProfileDeps): EngineEndpoint {
  try {
    return classifyEngineEndpoint(deps.resolveEndpoint(deps.env), null)
  } catch (error) {
    const raw = deps.env.DOCKER_HOST?.trim() ?? ''
    return classifyEngineEndpoint(raw, error instanceof Error ? error.message : String(error))
  }
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function str(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

class EngineProbeError extends Error {
  readonly path: string
  constructor(path: string, detail: string) {
    super(detail)
    this.path = path
  }
}

async function getJson(
  transport: EngineApiTransport,
  path: string,
  signal: AbortSignal,
): Promise<{
  readonly json: Record<string, unknown>
  readonly headers: EngineApiResponse['headers']
}> {
  let res: EngineApiResponse
  try {
    res = await transport(path, signal)
  } catch (error) {
    if (signal.aborted) throw signal.reason
    throw new EngineProbeError(path, error instanceof Error ? error.message : String(error))
  }
  if (res.status < 200 || res.status > 299) {
    throw new EngineProbeError(path, `HTTP ${res.status}: ${res.body.trim().split('\n')[0] ?? ''}`)
  }
  if (path === '/_ping') return { json: {}, headers: res.headers }
  let parsed: unknown
  try {
    parsed = JSON.parse(res.body)
  } catch (error) {
    throw new EngineProbeError(path, `non-JSON body (${(error as Error).message})`)
  }
  return { json: asRecord(parsed), headers: res.headers }
}

/** `/version` component names (`Engine` = Docker, `Podman Engine` = Podman's compat API). */
function engineComponents(version: Record<string, unknown>): string[] {
  const components = Array.isArray(version.Components) ? version.Components : []
  return components.map(c => str(asRecord(c).Name)).filter(Boolean)
}

function classifyEngine(components: readonly string[]): ContainerEngineKind | null {
  if (components.includes('Podman Engine')) return 'podman'
  if (components.includes('Engine')) return 'docker'
  return null
}

/** `SecurityOptions` entries (`name=rootless`, `name=seccomp,profile=builtin`, ...) as their `name=` values. */
function securityOptionNames(info: Record<string, unknown>): Set<string> {
  const names = new Set<string>()
  for (const entry of Array.isArray(info.SecurityOptions) ? info.SecurityOptions : []) {
    for (const field of str(entry).split(',')) {
      const [key, value] = field.split('=', 2)
      if (key === 'name' && value) names.add(value)
    }
  }
  return names
}

function classifyBuilder(
  engine: ContainerEngineKind,
  pingHeaders: EngineApiResponse['headers'],
  rootless: boolean,
): EngineBuilder {
  if (engine === 'podman') return { kind: 'buildah', rootless }
  const version = pingHeaders['builder-version']
  if (version === undefined) return { kind: 'unreported' }
  return version.trim() === '2' ? { kind: 'buildkit', rootless } : { kind: 'classic' }
}

/** Pure profile assembly from the server's own API documents. */
function buildContainerRuntimeProfile(input: {
  readonly engine: ContainerEngineKind
  readonly version: Record<string, unknown>
  readonly info: Record<string, unknown>
  readonly pingHeaders: EngineApiResponse['headers']
  readonly libpodInfo: Record<string, unknown> | null
  readonly host: RuntimeProfileHost
}): ContainerRuntimeProfile {
  const names = securityOptionNames(input.info)
  const libpodHost = asRecord(input.libpodInfo?.host)
  const libpodSecurity = asRecord(libpodHost.security)
  const rootless = names.has('rootless') || libpodSecurity.rootless === true
  const selinux = names.has('selinux') || libpodSecurity.selinuxEnabled === true
  const serverKernel = str(input.info.KernelVersion) || str(input.version.KernelVersion)
  return {
    engine: input.engine,
    serverVersion: str(input.version.Version),
    apiVersion: str(input.version.ApiVersion),
    rootless,
    usernsRemap: names.has('userns'),
    vm: {
      backed: input.host.platform !== 'linux' || serverKernel !== input.host.kernelRelease,
      operatingSystem: str(input.info.OperatingSystem),
      serverKernel,
      hostKernel: input.host.kernelRelease,
      hostPlatform: input.host.platform,
    },
    selinux: { enabled: selinux, scratchMountLabel: selinux ? 'Z' : 'none' },
    builder: classifyBuilder(input.engine, input.pingHeaders, rootless),
    network:
      input.engine === 'podman'
        ? { kind: 'podman', backend: str(libpodHost.networkBackend) }
        : { kind: 'docker_bridge' },
  }
}

/**
 * Probe the engine behind the resolved endpoint. `/version`, `/info` and `/_ping` run concurrently; `/libpod/info`
 * follows only when the server reported a Podman engine. Aborting `signal` rejects with `signal.reason`.
 */
export async function probeContainerRuntimeProfile(
  deps: RuntimeProfileDeps,
  signal: AbortSignal,
): Promise<RuntimeProfileProbe> {
  const endpoint = resolveEngineEndpoint(deps)
  if (endpoint.kind === 'refused') return { kind: 'refused', endpoint }
  const transport = deps.transportFor(endpoint.socketPath)
  try {
    const [version, info, ping] = await Promise.all([
      getJson(transport, '/version', signal),
      getJson(transport, '/info', signal),
      getJson(transport, '/_ping', signal),
    ])
    const components = engineComponents(version.json)
    const engine = classifyEngine(components)
    if (engine === null)
      return { kind: 'unrecognized', socketPath: endpoint.socketPath, components }
    const libpodInfo =
      engine === 'podman' ? (await getJson(transport, '/libpod/info', signal)).json : null
    return {
      kind: 'profiled',
      socketPath: endpoint.socketPath,
      profile: buildContainerRuntimeProfile({
        engine,
        version: version.json,
        info: info.json,
        pingHeaders: ping.headers,
        libpodInfo,
        host: deps.host,
      }),
    }
  } catch (error) {
    if (!(error instanceof EngineProbeError)) throw error
    return {
      kind: 'unreachable',
      socketPath: endpoint.socketPath,
      path: error.path,
      error: error.message,
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Lab bridge network driver options
// ---------------------------------------------------------------------------------------------------------------

/**
 * Lab `--internal` bridge driver options for a profiled engine. Docker keeps
 * `com.docker.network.bridge.inhibit_ipv4=true` (V4-B5: no host-side bridge IPv4 address). Only a VERIFIED Podman
 * `netavark` backend omits it (netavark has no such bridge option); every other Podman backend keeps the Docker
 * default so an unverified engine never silently loses the invariant.
 */
export type LabBridgeIpv4Policy =
  | { readonly kind: 'inhibit_ipv4' }
  | { readonly kind: 'omit_inhibit_ipv4'; readonly reason: 'podman_netavark' }

export function labBridgeIpv4Policy(profile: ContainerRuntimeProfile): LabBridgeIpv4Policy {
  const network = profile.network
  switch (network.kind) {
    case 'docker_bridge':
      return { kind: 'inhibit_ipv4' }
    case 'podman':
      return network.backend === 'netavark'
        ? { kind: 'omit_inhibit_ipv4', reason: 'podman_netavark' }
        : { kind: 'inhibit_ipv4' }
    default:
      return assertNever(network, 'Unhandled EngineNetwork')
  }
}
