/**
 * In-process target for the real `RequestBroker`: a `BrokerOptions.transport` + `resolve` pair over the records twin
 * (`synth-records-twin.ts`), vulnerable or hardened. Only the network edge is replaced; no socket is opened, and the
 * origin, tokens and record ids are all functions of `(mode, seed)`. {@link createSimTarget} is a remote host;
 * {@link createLoopbackSimTarget} is a local lab whose forks answer on their own loopback ports.
 */
import type {
  PublicAddress,
  Resolver,
  Transport,
} from '../../src/server/boundary/transport/broker.ts'
import { InvariantFailure } from './stateful-sim.ts'
import { createRecordsApp, type RecordsApp } from './synth-records-twin.ts'

export interface SimTarget {
  readonly origin: string
  readonly tokens: { readonly a: string; readonly b: string }
  readonly resolve: Resolver
  readonly transport: Transport
  /** `<METHOD> <request target>` of every request that reached the target, in arrival order. */
  readonly requests: readonly string[]
}

const HOST = 'records.kovo-sim.example'
const ADDRESS: PublicAddress = { address: '93.184.216.34', family: 4 }

/** A socket error as Node raises it. */
export const netError = (code: string, detail: string): Error =>
  Object.assign(new Error(`${code}: ${detail}`), { code })

const headerOf = (headers: Readonly<Record<string, string>>, name: string): string =>
  Object.entries(headers).find(([key]) => key.toLowerCase() === name)?.[1] ?? ''

type RawResponse = Awaited<ReturnType<Transport>>
type TransportOptions = NonNullable<Parameters<Transport>[3]>

const requestTargetOf = (url: URL, options: TransportOptions): string =>
  options.rawPath ?? `${url.pathname}${url.search}`

/** One request answered by `app` as its wire response, `stamp` headers added at the outer edge. */
function serve(
  app: RecordsApp,
  url: URL,
  address: PublicAddress,
  options: TransportOptions,
  stamp: Readonly<Record<string, string>> = {},
): RawResponse {
  const method = options.method ?? 'GET'
  const { status, json } = app({
    method,
    target: requestTargetOf(url, options),
    authorization: headerOf(options.headers ?? {}, 'authorization'),
    body: options.body?.toString() ?? '',
  })
  const wire = Buffer.from(JSON.stringify(json))
  const read = options.readBody === true && method !== 'HEAD'
  const rawBytes = read ? wire.subarray(0, options.maxBodyBytes ?? wire.length) : Buffer.alloc(0)
  return {
    status,
    headers: {
      'content-type': 'application/json',
      'content-length': String(wire.length),
      ...stamp,
    },
    body: rawBytes.toString('utf8'),
    rawBytes,
    bodyBytes: rawBytes.length,
    bodyTruncated: read && rawBytes.length < wire.length,
    egressIp: address.address,
  }
}

const tokensOf = (seed: number) => ({
  a: `rec-a-sim-token-${seed}`,
  b: `rec-b-sim-token-${seed}`,
})

/** `collections`: the app's resource paths (default: the twin's one). */
export function createSimTarget(
  mode: 'vulnerable' | 'hardened',
  seed: number,
  collections?: readonly string[],
): SimTarget {
  const tokens = tokensOf(seed)
  const app = createRecordsApp(mode, tokens, collections)
  const requests: string[] = []
  return {
    origin: `https://${HOST}`,
    tokens,
    requests,
    resolve: async host => {
      if (host !== HOST) throw netError('ENOTFOUND', host)
      return [ADDRESS]
    },
    transport: async (url, address, signal, options = {}) => {
      options.killSwitch?.assertAllowed(options.tenantId)
      signal.throwIfAborted()
      if (url.host !== HOST || address.address !== ADDRESS.address)
        throw netError('ECONNREFUSED', `${url.host} at ${address.address}`)
      requests.push(`${options.method ?? 'GET'} ${requestTargetOf(url, options)}`)
      return serve(app, url, address, options)
    },
  }
}

/** Response header naming the universe that answered: the persisted exchange then says where its socket went. */
export const SIM_UNIVERSE_HEADER = 'x-kovo-sim-universe'

export type SimUniverse = 'canonical' | `fork:${string}`

/** One request as it arrived at a loopback port. */
export interface SimDelivery {
  /** `<METHOD> <request target>`. */
  readonly request: string
  readonly universe: SimUniverse
  /** The `Host` the app would see (the dialed authority when the request names none). */
  readonly host: string
  /** `false`: the fork behind the port was already closed, so the dial was refused. */
  readonly served: boolean
}

export interface LoopbackSimTarget extends SimTarget {
  readonly deliveries: readonly SimDelivery[]
  /** `S_0`: a copy of the live app's current state that no request ever reaches. */
  freeze(): RecordsApp
  /** Serve a fresh copy of `s0` on the next loopback port; returns its origin. Fork ids are never reused. */
  openFork(forkId: string, s0: RecordsApp): string
  /** Close the fork's port (idempotent): later dials are refused and fail {@link assertIsolated}. */
  closeFork(forkId: string): void
  /** Forks whose port still serves, in opening order. */
  openForks(): readonly string[]
  /** Throws unless no request dialed a closed fork and every request carried the canonical `Host`. */
  assertIsolated(): void
}

const LOOPBACK_HOST = '127.0.0.1'
const LOOPBACK: PublicAddress = { address: LOOPBACK_HOST, family: 4 }

/**
 * The records twin as a local lab: the live app on `http://127.0.0.1:<basePort>`, its `n`-th fork on `<basePort + n>`,
 * routed by port alone. No socket is opened.
 */
export function createLoopbackSimTarget(
  mode: 'vulnerable' | 'hardened',
  seed: number,
  basePort: number,
  collections?: readonly string[],
): LoopbackSimTarget {
  const tokens = tokensOf(seed)
  const live = createRecordsApp(mode, tokens, collections)
  const canonicalHost = `${LOOPBACK_HOST}:${basePort}`
  /** Every fork ever opened, by port; a closed one stays listed so a late dial is attributed to it. */
  const forks = new Map<number, { readonly forkId: string; app: RecordsApp | null }>()
  const requests: string[] = []
  const deliveries: SimDelivery[] = []
  const forkOf = (forkId: string) => {
    const fork = [...forks.values()].find(f => f.forkId === forkId)
    if (fork === undefined) throw new Error(`sim target: no fork ${forkId} was opened`)
    return fork
  }
  const universeAt = (port: number): { universe: SimUniverse; app: RecordsApp | null } | null => {
    if (port === basePort) return { universe: 'canonical', app: live }
    const fork = forks.get(port)
    return fork === undefined ? null : { universe: `fork:${fork.forkId}`, app: fork.app }
  }
  return {
    origin: `http://${canonicalHost}`,
    tokens,
    requests,
    deliveries,
    freeze: () => live.clone(),
    openFork: (forkId, s0) => {
      if ([...forks.values()].some(f => f.forkId === forkId))
        throw new Error(`sim target: fork ${forkId} was already opened`)
      const port = basePort + forks.size + 1
      forks.set(port, { forkId, app: s0.clone() })
      return `http://${LOOPBACK_HOST}:${port}`
    },
    closeFork: forkId => void (forkOf(forkId).app = null),
    openForks: () => [...forks.values()].filter(f => f.app !== null).map(f => f.forkId),
    assertIsolated: () => {
      const stray = deliveries.filter(d => !d.served || d.host !== canonicalHost)
      if (stray.length > 0) throw new InvariantFailure('sim:fork_isolation', JSON.stringify(stray))
    },
    resolve: async host => {
      if (host !== LOOPBACK_HOST) throw netError('ENOTFOUND', host)
      return [LOOPBACK]
    },
    transport: async (url, address, signal, options = {}) => {
      options.killSwitch?.assertAllowed(options.tenantId)
      signal.throwIfAborted()
      const dialed = `${url.origin} at ${address.address}`
      const reachable =
        url.protocol === 'http:' &&
        url.hostname === LOOPBACK_HOST &&
        address.address === LOOPBACK.address
      const at = reachable ? universeAt(Number(url.port)) : null
      if (at === null) throw netError('ECONNREFUSED', dialed)
      const { universe, app } = at
      const request = `${options.method ?? 'GET'} ${requestTargetOf(url, options)}`
      const host = headerOf(options.headers ?? {}, 'host') || url.host
      deliveries.push({ request, universe, host, served: app !== null })
      if (app === null) throw netError('ECONNREFUSED', dialed)
      requests.push(request)
      return serve(app, url, address, options, { [SIM_UNIVERSE_HEADER]: universe })
    },
  }
}
