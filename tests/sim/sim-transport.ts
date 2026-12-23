/**
 * In-process target for the real `RequestBroker`: a `BrokerOptions.transport` + `resolve` pair over the records twin
 * (`synth-records-twin.ts`), vulnerable or hardened. Only the network edge is replaced; no socket is opened, and the
 * origin, tokens and record ids are all functions of `(mode, seed)`.
 */
import type {
  PublicAddress,
  Resolver,
  Transport,
} from '../../src/server/boundary/transport/broker.ts'
import { createRecordsApp } from './synth-records-twin.ts'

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

const netError = (code: string, detail: string): Error =>
  Object.assign(new Error(`${code}: ${detail}`), { code })

const headerOf = (headers: Readonly<Record<string, string>>, name: string): string =>
  Object.entries(headers).find(([key]) => key.toLowerCase() === name)?.[1] ?? ''

/** `collections`: the app's resource paths (default: the twin's one). */
export function createSimTarget(
  mode: 'vulnerable' | 'hardened',
  seed: number,
  collections?: readonly string[],
): SimTarget {
  const tokens = { a: `rec-a-sim-token-${seed}`, b: `rec-b-sim-token-${seed}` }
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
      const method = options.method ?? 'GET'
      const target = options.rawPath ?? `${url.pathname}${url.search}`
      requests.push(`${method} ${target}`)
      const { status, json } = app({
        method,
        target,
        authorization: headerOf(options.headers ?? {}, 'authorization'),
        body: options.body ?? '',
      })
      const wire = Buffer.from(JSON.stringify(json))
      const read = options.readBody === true && method !== 'HEAD'
      const rawBytes = read
        ? wire.subarray(0, options.maxBodyBytes ?? wire.length)
        : Buffer.alloc(0)
      return {
        status,
        headers: { 'content-type': 'application/json', 'content-length': String(wire.length) },
        body: rawBytes.toString('utf8'),
        rawBytes,
        bodyBytes: rawBytes.length,
        bodyTruncated: read && rawBytes.length < wire.length,
        egressIp: address.address,
      }
    },
  }
}
