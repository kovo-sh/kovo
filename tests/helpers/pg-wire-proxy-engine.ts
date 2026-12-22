/**
 * The container engine boundary as a fork's per-fork Postgres wire proxy sees it (test helper, no Docker): every live
 * PostgreSQL server (and any front of it, e.g. a booted lab's `kovo-db-tap`) on the fork's network answers `inspect`
 * with its engine facts and `SHOW port` through its client; each proxy sidecar `run` is recorded, its port probe
 * succeeds, and its `inspect` reports it running on the network at the next proxy IPv4.
 *
 * `answer(argv)` returns the engine's stdout for those argvs and `undefined` for anything else, so a test's own
 * scripted docker / exec answers the rest.
 */
import { createHash } from 'node:crypto'

export interface PgWireEngineHost {
  readonly container: string
  readonly ip: string
  readonly aliases: readonly string[]
}

export interface PgWireEngine {
  answer(argv: readonly string[]): string | undefined
  /** Every proxy sidecar `run` argv, in order. */
  readonly proxyRuns: string[][]
  /** The IPv4 handed to the n-th started proxy. */
  proxyIp(n: number): string
}

const ENDPOINT_FORMAT = '[{{json .Id}},{{json .Name}},{{json .NetworkSettings.Networks}}]'
const PROXY_STATE_FORMAT = '[{{json .State.Running}},{{json .NetworkSettings.Networks}}]'

export function pgWireEngine(input: {
  readonly network: string
  readonly servers: readonly PgWireEngineHost[]
  readonly fronts?: readonly PgWireEngineHost[]
  readonly port?: number
}): PgWireEngine {
  const hosts = [...input.servers, ...(input.fronts ?? [])]
  const proxyRuns: string[][] = []
  const proxyIps = new Map<string, string>()
  const proxyIp = (n: number): string => `172.18.0.${200 + n}`
  const endpointOf = (ip: string, names: readonly string[]) => ({
    [input.network]: {
      NetworkID: `net-${input.network}`,
      IPAddress: ip,
      Aliases: names,
      DNSNames: names,
    },
  })
  return {
    proxyRuns,
    proxyIp,
    answer(argv) {
      const [verb] = argv
      const target = argv.at(-1) ?? ''
      if (verb === 'inspect' && argv[2] === ENDPOINT_FORMAT) {
        const host = hosts.find(h => h.container === target)
        if (host === undefined) return undefined
        const id = createHash('sha256').update(host.container).digest('hex')
        return JSON.stringify([id, `/${host.container}`, endpointOf(host.ip, host.aliases)])
      }
      if (argv.includes('--command=SHOW port')) return `${input.port ?? 5432}\n`
      const name = argv[argv.indexOf('--name') + 1] ?? ''
      if (verb === 'run' && name.startsWith('kovo-lab-pgwire-')) {
        proxyRuns.push([...argv])
        proxyIps.set(name, proxyIp(proxyIps.size))
        return `${name}-id\n`
      }
      if (verb === 'exec' && proxyIps.has(argv[1] ?? '')) return ''
      if (verb === 'inspect' && argv[2] === PROXY_STATE_FORMAT && proxyIps.has(target))
        return JSON.stringify([true, endpointOf(proxyIps.get(target)!, [])])
      return undefined
    },
  }
}
