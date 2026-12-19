/**
 * c57 M2 split-horizon resolver map: ONE authoritative `alias:canonicalPort -> 127.0.0.1:<loopbackPort>` table for the
 * lab's external-party mocks, rendered identically for every client that must observe the canonical issuer URL:
 *
 * - Chromium: loopback-proxy virtual upstreams (`http://mock-idp:8080` -> `127.0.0.1:<idpPort>`), dialed by the proxy.
 * - Node host clients: {@link LabExtResolverMap.fetch} dials the registered loopback port directly (no host
 *   `/etc/hosts` or DNS change) while the request line and `Host` header keep the canonical `alias:port` bytes.
 * - Worker sandbox: `--add-host alias:127.0.0.1` entries; inside the container the canonical port is served by the lab
 *   relay on the container's own loopback, so the hostname mapping is byte-identical to the host-side one.
 *
 * Only the closed lab alias set below can ever be bound, each to exactly one service; any other hostname, a service
 * mismatch, a disabled loopback listener, or an unbound `alias:port` fails closed.
 */
import { request as httpRequest } from 'node:http'
import type { LabHostTransport } from '../../boundary/auth/persona-auth.ts'
import { virtualUpstreamKey } from '../../boundary/egress/gateway-virtual-upstream.ts'
import type { VirtualUpstreamMap } from '../../boundary/egress/gateway-virtual-upstream.ts'
import type { LabExternalEndpoints } from './lab-external-host.ts'

type LabExtService = keyof LabExternalEndpoints

/** Closed alias allowlist: the only hostnames the lab resolver map binds, each owned by exactly one service. */
const LAB_EXT_ALIAS_SERVICE: Readonly<Record<string, LabExtService>> = Object.freeze({
  'mock-idp': 'oidc',
  'kovo-ext': 'http',
  'mock-smtp': 'smtp',
})

const LAB_EXT_LOOPBACK_ADDRESS = '127.0.0.1'

/** Canonical origin the lab advertises for one service (e.g. the OIDC issuer `http://mock-idp:8080`). */
export interface LabExtCanonicalOrigin {
  service: LabExtService
  origin: string
}

export interface LabExtBinding {
  alias: string
  service: LabExtService
  protocol: string
  canonicalPort: number
  address: typeof LAB_EXT_LOOPBACK_ADDRESS
  loopbackPort: number
}

export interface LabExtFetchLimits {
  timeoutMs: number
  maxResponseBytes: number
}

const NULL_BODY_STATUSES = new Set([204, 205, 304])

function bindingOf(
  endpoints: LabExternalEndpoints,
  canonical: LabExtCanonicalOrigin,
): LabExtBinding {
  let url: URL
  try {
    url = new URL(canonical.origin)
  } catch {
    throw new Error(
      `lab ext resolver: ${canonical.service} origin ${canonical.origin} is not a URL`,
    )
  }
  const alias = url.hostname.toLowerCase()
  const owner = Object.hasOwn(LAB_EXT_ALIAS_SERVICE, alias)
    ? LAB_EXT_ALIAS_SERVICE[alias]
    : undefined
  if (owner === undefined)
    throw new Error(`lab ext resolver: hostname ${alias} is not an allowlisted lab external alias`)
  if (owner !== canonical.service)
    throw new Error(
      `lab ext resolver: alias ${alias} belongs to ${owner}, not ${canonical.service}`,
    )
  const expectedProtocol = canonical.service === 'smtp' ? 'smtp:' : 'http:'
  if (url.protocol !== expectedProtocol || url.username !== '' || url.password !== '')
    throw new Error(
      `lab ext resolver: ${canonical.origin} must be a credential-free ${expectedProtocol} origin`,
    )
  const canonicalPort = url.port !== '' ? Number(url.port) : url.protocol === 'http:' ? 80 : 0
  if (canonicalPort === 0)
    throw new Error(`lab ext resolver: ${canonical.origin} must carry an explicit port`)
  const loopback = endpoints[canonical.service].loopback
  if (loopback === null)
    throw new Error(
      `lab ext resolver: ${canonical.service} has no loopback listener (loopback disabled)`,
    )
  return {
    alias,
    service: canonical.service,
    protocol: url.protocol,
    canonicalPort,
    address: LAB_EXT_LOOPBACK_ADDRESS,
    loopbackPort: loopback.port,
  }
}

export class LabExtResolverMap implements LabHostTransport {
  readonly #bindings: readonly LabExtBinding[]

  constructor(bindings: readonly LabExtBinding[]) {
    this.#bindings = Object.freeze(bindings.map(binding => Object.freeze({ ...binding })))
  }

  /** Validated map over a started `LabExternalServicesHost`'s endpoints (fail closed on any non-lab alias). */
  static fromEndpoints(
    endpoints: LabExternalEndpoints,
    canonical: readonly LabExtCanonicalOrigin[],
  ): LabExtResolverMap {
    const bindings = canonical.map(entry => bindingOf(endpoints, entry))
    const seen = new Set<string>()
    for (const binding of bindings) {
      if (seen.has(binding.service) || seen.has(binding.alias))
        throw new Error(`lab ext resolver: ${binding.service} / ${binding.alias} bound twice`)
      seen.add(binding.service).add(binding.alias)
    }
    return new LabExtResolverMap(bindings)
  }

  bindings(): readonly LabExtBinding[] {
    return this.#bindings
  }

  /**
   * Chromium reach of the bound HTTP aliases (`http://mock-idp:8080`): loopback-proxy virtual upstreams keyed by the
   * canonical `http://alias:port`, each dialing only its `127.0.0.1:<loopbackPort>`. A plain-HTTP lab alias is never a
   * CONNECT target; non-HTTP services (SMTP) have no browser upstream.
   */
  virtualUpstreams(): VirtualUpstreamMap {
    return new Map(
      this.#bindings
        .filter(b => b.protocol === 'http:')
        .map(b => [
          virtualUpstreamKey('http:', b.alias, b.canonicalPort),
          { host: b.address, port: b.loopbackPort, allowConnect: false },
        ]),
    )
  }

  /** Docker `--add-host` arguments: the alias resolves to the sandbox's own loopback (lab relay). */
  sandboxAddHostArgs(): string[] {
    return this.#bindings.flatMap(b => ['--add-host', `${b.alias}:${b.address}`])
  }

  handles(url: URL): boolean {
    const host = url.hostname.toLowerCase()
    return this.#bindings.some(b => b.alias === host)
  }

  /** Host-side HTTP fetch to a bound `alias:canonicalPort`; never follows redirects; bounded response bytes. */
  async fetch(url: URL, init: RequestInit, limits: LabExtFetchLimits): Promise<Response> {
    const port = url.port !== '' ? Number(url.port) : url.protocol === 'http:' ? 80 : 0
    const binding = this.#bindings.find(
      b =>
        b.alias === url.hostname.toLowerCase() &&
        b.canonicalPort === port &&
        b.protocol === url.protocol,
    )
    if (
      binding === undefined ||
      binding.protocol !== 'http:' ||
      url.username !== '' ||
      url.password !== ''
    )
      throw new Error(
        `lab ext resolver: ${url.protocol}//${url.host} is not a bound lab HTTP alias`,
      )
    const request = new Request(url, { ...init, redirect: 'manual' })
    const body = Buffer.from(await request.arrayBuffer())
    const headers: Record<string, string> = {}
    request.headers.forEach((value, key) => {
      headers[key] = value
    })
    headers['host'] = url.host
    if (body.length > 0 || !['GET', 'HEAD'].includes(request.method))
      headers['content-length'] = String(body.length)
    const signal = AbortSignal.any([
      ...(init.signal ? [init.signal] : []),
      AbortSignal.timeout(limits.timeoutMs),
    ])
    return await new Promise<Response>((resolve, reject) => {
      const req = httpRequest(
        {
          host: binding.address,
          port: binding.loopbackPort,
          method: request.method,
          path: `${url.pathname}${url.search}`,
          headers,
          setHost: false,
          signal,
        },
        res => {
          const chunks: Buffer[] = []
          let bytes = 0
          res.on('data', (chunk: Buffer) => {
            bytes += chunk.length
            if (bytes > limits.maxResponseBytes) {
              res.destroy(
                new Error(
                  `lab ext resolver: ${url.host} response exceeded ${limits.maxResponseBytes} bytes`,
                ),
              )
              return
            }
            chunks.push(chunk)
          })
          res.on('error', reject)
          res.on('end', () => {
            const out = new Headers()
            for (let i = 0; i + 1 < res.rawHeaders.length; i += 2)
              out.append(res.rawHeaders[i] ?? '', res.rawHeaders[i + 1] ?? '')
            const status = res.statusCode ?? 502
            resolve(
              new Response(NULL_BODY_STATUSES.has(status) ? null : Buffer.concat(chunks), {
                status,
                statusText: res.statusMessage ?? '',
                headers: out,
              }),
            )
          })
        },
      )
      req.on('error', reject)
      req.end(body)
    })
  }
}
