/**
 * One real `CanaryBroker` callback listener per `arena-race.ts` invocation, bound into every in-process experiment
 * cell's `createKovoScanRuntime({ oobBroker })` so `oob_custody` rounds reach the untouched kernel instead of
 * settling `verify_backend_unavailable`. Each cell's runtime owns its own run id and unsubscribes it on `dispose()`.
 *
 *   - `--local` (loopback targets): binds `127.0.0.1:0`.
 *   - warm-farm / non-local targets: binds `0.0.0.0` and mints callback URLs under `KOVO_CANARY_PUBLIC_URL` when set,
 *     else under the first container-reachable host IPv4 (`docker0`, then a `br-*` compose bridge, then the first
 *     non-internal IPv4 interface). No reachable address fails closed before any cell runs.
 */
import { networkInterfaces, type NetworkInterfaceInfo } from 'node:os'
import type { RuntimeOobBroker } from '../../src/server/app/kovo-scan-runtime-adapter.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import '../../src/server/storage/oob-relay.ts'

export interface ArenaOobBroker {
  /** Spread into `createKovoScanRuntime(...)` for every in-process cell. */
  readonly runtimeOptions: { readonly oobBroker: RuntimeOobBroker }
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

export async function createArenaOobBroker(input: ArenaOobBrokerInput): Promise<ArenaOobBroker> {
  const env = input.env ?? process.env
  const publicBaseUrl = env.KOVO_CANARY_PUBLIC_URL?.trim() || undefined
  let listen: { host: string; port?: number; advertiseHost?: string; publicBaseUrl?: string }
  if (input.local) listen = { host: '127.0.0.1', port: 0 }
  else if (publicBaseUrl) listen = { host: '0.0.0.0', publicBaseUrl }
  else {
    const advertiseHost = containerReachableIpv4(input.interfaces ?? networkInterfaces())
    if (advertiseHost === null)
      throw new Error(
        'arena-oob-broker: no container-reachable host IPv4 for the OOB canary listener; ' +
          'set KOVO_CANARY_PUBLIC_URL (or pass --local for loopback targets)',
      )
    listen = { host: '0.0.0.0', advertiseHost }
  }
  const broker = new CanaryBroker()
  try {
    const info = await broker.startListener(listen)
    if (!info.effectiveBaseUrl)
      throw new Error('arena-oob-broker: listener produced no callback base URL')
    console.error(`[arena-race] oob canary listener ${info.effectiveBaseUrl} (bind ${listen.host})`)
  } catch (err) {
    await broker.stopListener()
    broker.closeOob()
    throw err
  }
  return {
    runtimeOptions: { oobBroker: broker },
    close: async () => {
      await broker.stopListener()
      broker.closeOob()
    },
  }
}
