/**
 * One real `CanaryBroker` callback listener per `arena-race.ts` invocation, bound into every in-process experiment
 * cell's `createKovoScanRuntime({ oobBroker })` (or a `runCell` cell's `services.canaryBroker`) so `oob_custody`
 * rounds reach the untouched kernel instead of settling `verify_backend_unavailable`. Each cell's runtime owns its own run id and unsubscribes it on `dispose()`.
 *
 *   - Bind: `KOVO_CANARY_HOST` / `KOVO_CANARY_PORT` when set, else `127.0.0.1` (`--local`) or `0.0.0.0`, port `0`.
 *   - `KOVO_CANARY_PUBLIC_URL` (checked BEFORE `--local`: a warm-farm AF_UNIX OOB relay) is the minted callback base;
 *     a `{port}` placeholder (e.g. `http://198.18.0.10:8080/c/{port}`) is replaced with the bound port. The broker
 *     keeps the path prefix (`<base>/c/<token>`) and matches the token anywhere in the callback path.
 *   - Otherwise non-local wildcard binds advertise the first container-reachable host IPv4 (`docker0`, then a `br-*`
 *     compose bridge, then the first non-internal IPv4 interface). No reachable address fails closed before any cell.
 */
import { networkInterfaces, type NetworkInterfaceInfo } from 'node:os'
import type { RuntimeOobBroker } from '../../src/server/app/kovo-scan-runtime-adapter.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import '../../src/server/storage/oob-relay.ts'

export interface ArenaOobBroker {
  /** Spread into `createKovoScanRuntime(...)` for every in-process cell. */
  readonly runtimeOptions: { readonly oobBroker: RuntimeOobBroker }
  /** The same listening broker, bound as `InProcessServices.canaryBroker` for a `runCell` cell. */
  readonly canaryBroker: CanaryBroker
  close(): Promise<void>
}

export interface ArenaOobBrokerInput {
  /** `--local`: loopback targets reach a `127.0.0.1` listener directly. */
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

export async function createArenaOobBroker(input: ArenaOobBrokerInput): Promise<ArenaOobBroker> {
  const env = input.env ?? process.env
  // An operator / warm-farm relay URL wins over `--local`: a `--local` cell behind an AF_UNIX OOB relay must advertise
  // the relay (container-reachable), never its own `127.0.0.1:<ephemeral>` bind.
  const publicTemplate = env.KOVO_CANARY_PUBLIC_URL?.trim() || undefined
  if (publicTemplate) assertHttpBaseUrl(publicTemplate)
  const pinnedHost = env.KOVO_CANARY_HOST?.trim() || undefined
  const port = canaryPortOf(env.KOVO_CANARY_PORT)
  const host = pinnedHost ?? (input.local ? LOOPBACK_HOST : WILDCARD_HOST)
  let advertiseHost: string | undefined
  if (!publicTemplate && !input.local && (host === WILDCARD_HOST || host === '::')) {
    const reachable = containerReachableIpv4(input.interfaces ?? networkInterfaces())
    if (reachable === null)
      throw new Error(
        'arena-oob-broker: no container-reachable host IPv4 for the OOB canary listener; ' +
          'set KOVO_CANARY_PUBLIC_URL (or pass --local for loopback targets)',
      )
    advertiseHost = reachable
  }
  const templated = publicTemplate?.includes(PORT_PLACEHOLDER) ?? false
  const broker = new CanaryBroker()
  try {
    let info = await broker.startListener({
      host,
      port,
      ...(advertiseHost ? { advertiseHost } : {}),
      ...(publicTemplate && !templated ? { publicBaseUrl: publicTemplate } : {}),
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
    runtimeOptions: { oobBroker: broker },
    canaryBroker: broker,
    close: async () => {
      await broker.stopListener()
      broker.closeOob()
    },
  }
}
