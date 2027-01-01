/**
 * One real `CanaryBroker` callback listener per `arena-race.ts` invocation, bound as every `runCell` cell's
 * `services.canaryBroker` so `oob_custody` rounds reach the untouched kernel instead of settling
 * `verify_backend_unavailable`. Each cell's seam owns its own run id and unsubscribes it on `dispose()`.
 *
 *   - `KOVO_CANARY_PUBLIC_URL` (a warm-farm AF_UNIX OOB relay) is the minted callback base; a `{port}` placeholder
 *     (e.g. `http://198.18.0.10:8080/c/{port}`) is replaced with the bound port. The broker keeps the path prefix
 *     (`<base>/c/<token>`) and matches the token anywhere in the callback path. The relay forwards to a `127.0.0.1`
 *     (`--local`) or `0.0.0.0` bind unless `KOVO_CANARY_HOST` pins it.
 *   - Otherwise bind/advertise come from `resolveCanaryHost` (dockerTargets): `--local` targets still run in sandboxed
 *     containers whose `127.0.0.1` is their own loopback, so `--local` never implies a loopback listener. An explicit
 *     `KOVO_CANARY_HOST` (+ `KOVO_CANARY_ADVERTISE_HOST`) wins — `KOVO_CANARY_HOST=127.0.0.1` is loopback mode — else the
 *     `docker0` bridge IPv4. A wildcard bind with no advertised host advertises the first container-reachable IPv4
 *     (`br-*` compose bridge, then any non-internal IPv4); none fails closed before any cell. `KOVO_CANARY_PORT` pins
 *     the port (default ephemeral `0`).
 */
import { networkInterfaces, type NetworkInterfaceInfo } from 'node:os'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { resolveCanaryHost } from '../../src/server/core/config/canary-host.ts'
import '../../src/server/storage/oob-relay.ts'

export interface ArenaOobBroker {
  /** The same listening broker, bound as `InProcessServices.canaryBroker` for a `runCell` cell. */
  readonly canaryBroker: CanaryBroker
  close(): Promise<void>
}

export interface ArenaOobBrokerInput {
  /** `--local`: a `KOVO_CANARY_PUBLIC_URL` relay forwards to a `127.0.0.1` bind (else `0.0.0.0`). */
  readonly local: boolean
  readonly env?: Readonly<Record<string, string | undefined>>
  /** Injectable for tests; defaults to `os.networkInterfaces()`. */
  readonly interfaces?: NodeJS.Dict<NetworkInterfaceInfo[]>
}

const DOCKER_BRIDGE = 'docker0'
const COMPOSE_BRIDGE_PREFIX = 'br-'

function externalIpv4(infos: readonly NetworkInterfaceInfo[] | undefined): string | null {
  for (const info of infos ?? []) {
    if (info.family === 'IPv4' && !info.internal && info.address) return info.address
  }
  return null
}

/** Host IPv4 a local warm-farm container can reach: `docker0`, a `br-*` bridge, then any non-internal IPv4. */
export function containerReachableIpv4(
  interfaces: NodeJS.Dict<NetworkInterfaceInfo[]>,
): string | null {
  const names = Object.keys(interfaces).sort()
  const ordered = [
    DOCKER_BRIDGE,
    ...names.filter(n => n.startsWith(COMPOSE_BRIDGE_PREFIX)),
    ...names.filter(n => n !== DOCKER_BRIDGE && !n.startsWith(COMPOSE_BRIDGE_PREFIX)),
  ]
  for (const name of ordered) {
    const address = externalIpv4(interfaces[name])
    if (address) return address
  }
  return null
}

const PORT_PLACEHOLDER = '{port}'
const LOOPBACK_HOST = '127.0.0.1'
const WILDCARD_HOST = '0.0.0.0'

/** `KOVO_CANARY_PORT` (default `0` = ephemeral); a malformed value fails fast instead of silently binding ephemeral. */
function canaryPortOf(raw: string | undefined): number {
  const trimmed = raw?.trim()
  if (!trimmed) return 0
  const port = Number(trimmed)
  if (!Number.isInteger(port) || port < 0 || port > 65_535)
    throw new Error(
      `arena-oob-broker: KOVO_CANARY_PORT must be an integer TCP port 0-65535 (got ${trimmed})`,
    )
  return port
}

/** `KOVO_CANARY_PUBLIC_URL` with every `{port}` replaced by the listener's bound port. */
function substituteCanaryPort(template: string, port: number): string {
  return template.split(PORT_PLACEHOLDER).join(String(port))
}

function assertHttpBaseUrl(template: string): void {
  let protocol = ''
  try {
    protocol = new URL(substituteCanaryPort(template, 1)).protocol
  } catch (err) {
    throw new Error(`arena-oob-broker: KOVO_CANARY_PUBLIC_URL is not a URL (${String(err)})`)
  }
  if (protocol !== 'http:' && protocol !== 'https:')
    throw new Error(`arena-oob-broker: KOVO_CANARY_PUBLIC_URL must be http(s) (got ${protocol})`)
}

function isWildcardHost(host: string): boolean {
  return host === WILDCARD_HOST || host === '::'
}

/**
 * Bind + advertised host a containerized target can call back to, via the shared `resolveCanaryHost`. Its no-`docker0`
 * wildcard fallback (unprobed `host.docker.internal`) and an explicit wildcard bind without
 * `KOVO_CANARY_ADVERTISE_HOST` advertise a probed container-reachable IPv4 instead; none fails closed.
 */
function containerCanaryListener(
  env: Readonly<Record<string, string | undefined>>,
  interfaces: NodeJS.Dict<NetworkInterfaceInfo[]>,
): { host: string; advertiseHost: string } {
  const resolved = resolveCanaryHost({ env, dockerTargets: true, interfaces })
  if (resolved.source !== 'docker-desktop' && !isWildcardHost(resolved.advertiseHost))
    return { host: resolved.bindHost, advertiseHost: resolved.advertiseHost }
  const reachable = containerReachableIpv4(interfaces)
  if (reachable === null)
    throw new Error(
      'arena-oob-broker: no container-reachable host IPv4 for the OOB canary listener; set ' +
        'KOVO_CANARY_PUBLIC_URL, KOVO_CANARY_ADVERTISE_HOST, or KOVO_CANARY_HOST=127.0.0.1 for loopback-only targets',
    )
  return { host: resolved.bindHost, advertiseHost: reachable }
}

export async function createArenaOobBroker(input: ArenaOobBrokerInput): Promise<ArenaOobBroker> {
  const env = input.env ?? process.env
  // An operator / warm-farm relay URL is the callback base: a `--local` cell behind an AF_UNIX OOB relay must advertise
  // the relay (container-reachable), never its own `127.0.0.1:<ephemeral>` bind.
  const publicTemplate = env.KOVO_CANARY_PUBLIC_URL?.trim() || undefined
  if (publicTemplate) assertHttpBaseUrl(publicTemplate)
  const port = canaryPortOf(env.KOVO_CANARY_PORT)
  const { host, advertiseHost } = publicTemplate
    ? {
        host: env.KOVO_CANARY_HOST?.trim() || (input.local ? LOOPBACK_HOST : WILDCARD_HOST),
        advertiseHost: '',
      }
    : containerCanaryListener(env, input.interfaces ?? networkInterfaces())
  const templated = publicTemplate?.includes(PORT_PLACEHOLDER) ?? false
  const broker = new CanaryBroker()
  try {
    let info = await broker.startListener({
      host,
      port,
      ...(advertiseHost ? { advertiseHost } : {}),
      // Empty: a `{port}` in the host part is no URL before the bind, and the broker would refuse it from the environment.
      ...(publicTemplate ? { publicBaseUrl: templated ? '' : publicTemplate } : {}),
    })
    // `{port}` is only known after bind; re-entering `startListener` on a running server only re-points the base URL.
    if (publicTemplate && templated) {
      if (info.port === null) throw new Error('arena-oob-broker: listener reported no bound port')
      info = await broker.startListener({
        publicBaseUrl: substituteCanaryPort(publicTemplate, info.port),
      })
    }
    if (publicTemplate && info.publicBaseUrl === null)
      throw new Error(
        'arena-oob-broker: KOVO_CANARY_PUBLIC_URL was not adopted as the callback base URL',
      )
    if (!info.effectiveBaseUrl)
      throw new Error('arena-oob-broker: listener produced no callback base URL')
    console.error(
      `[arena-race] oob canary listener ${info.effectiveBaseUrl} (bind ${host}:${info.port})`,
    )
  } catch (err) {
    await broker.stopListener()
    broker.closeOob()
    throw err
  }
  return {
    canaryBroker: broker,
    close: async () => {
      await broker.stopListener()
      broker.closeOob()
    },
  }
}
