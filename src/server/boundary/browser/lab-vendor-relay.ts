/**
 * Lab vendor relay: the context-level route of every browser connection to a lab's faked vendor host
 * (`boundary/egress/lab-vendor-route.ts`). Request routing (`context.route`) sees only the first URL of a redirect chain,
 * so an app's `307` to `https://billing.stripe.com` and every portal `303` after it reach Chromium's own network. The
 * relay closes that gap below routing: a lab context's loopback proxy registers each declared vendor host's
 * `https://<host>:443` as a virtual upstream dialing only this relay, so the proxy never resolves a vendor name and
 * Chromium cannot open any other connection to it, whatever the navigation path (redirect, meta refresh, script, form
 * post, subresource).
 *
 *   http     the lab's own OpenID Connect provider (`http://mock-idp:8080`, `labVendorEndpoint`) has no certificate: its
 *            relay is a second, plain loopback server the proxy forwards that one origin's requests to.
 *   tls      the relay presents a leaf for the exact declared host, signed by a process-held ephemeral CA whose private
 *            key never leaves this process; a lab-vendor launch pins only that CA's SPKI
 *            (`buildLabVendorRelayPlaywrightChromiumLaunchOptions`). An undeclared SNI name gets no certificate.
 *   exchange each request is sent through the lab gate by the context's {@link LabVendorSession} (credentialless,
 *            persona-secret refusal, the rules of the lab's own Firebase services, lab-CA TLS, vendor cookies kept
 *            host-side), the same session the context's route handler answers routed vendor requests with.
 *   end      closing the relay, or aborting its `signal`, ends the session: what the route handler sends goes with it.
 *   refusal  a refused hop is answered with an `x-kovo-egress-denied` error page and reported, never sent elsewhere.
 */
import { createHash } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer as createHttpServer } from 'node:http'
import type { RequestListener } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { createSecureContext } from 'node:tls'
import type { SecureContext, TLSSocket } from 'node:tls'
import { labVendorEndpoint } from '../../../domain.ts'
import type { LabVendorRoutes } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { err, flatMapResult, isErr, ok, tryResultAsync } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { CONNECTION_SPECIFIC } from '../../core/http/hop-by-hop.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { EgressLoopbackProxy } from '../egress/gateway-types.ts'
import { virtualUpstreamKey } from '../egress/gateway-virtual-upstream.ts'
import type { VirtualUpstream, VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import { matchLabVendorHost } from '../egress/lab-vendor-route.ts'
import type {
  LabGateRoutes,
  LabVendorRefusal,
  LabVendorSession,
  VendorSecret,
} from '../egress/lab-vendor-route.ts'
import { certificatePem, mintEphemeralCa, mintEphemeralLeaf } from './cross-site-proxy.ts'
import type { MintedCa } from './cross-site-proxy.ts'
import type { LabVendorRelaySpkiPin } from './launch.ts'

/** One browser context's vendor custody: its vendor cookie session and the persona secrets no vendor hop may carry. */
export interface LabVendorCustody {
  readonly session: LabVendorSession
  readonly secrets: () => readonly VendorSecret[]
}

export interface LabVendorRelayOptions {
  readonly custody: LabVendorCustody
  /** Aborted when the browser is stopped (the kill switch, the end of a visit): its session ends at once. */
  readonly signal: AbortSignal
  /** Every refused vendor hop (the proxy-side audit trail of the context). */
  readonly onRefused: (url: URL, code: LabVendorRefusal) => void
}

/** A context's relay: the virtual upstreams its loopback proxy registers (empty without lab routes). */
export interface LabVendorRelay {
  readonly upstreams: VirtualUpstreamMap
  close(): Promise<void>
}

const NO_RELAY: LabVendorRelay = Object.freeze({
  upstreams: new Map(),
  close: async () => undefined,
})

let relayCa: MintedCa | null = null
/** The process-held relay CA, minted once; its private key never leaves this process. */
function relayCaOf(): MintedCa {
  relayCa ??= mintEphemeralCa('kovo lab vendor relay CA')
  return relayCa
}

/** The SPKI pin a browser that may visit faked vendor pages is launched with. */
export function labVendorRelayPin(): LabVendorRelaySpkiPin {
  return {
    kind: 'lab_vendor_relay_ca_spki',
    spkiSha256Base64: createHash('sha256').update(relayCaOf().spki).digest('base64'),
  }
}

/** A host as the gate holds it: lowercase, no trailing dot. */
function bareHost(hostname: string): string {
  let host = hostname.toLowerCase()
  while (host.endsWith('.')) host = host.slice(0, -1)
  return host
}

/**
 * Open the relay for one browser context: `none` routes open nothing; `gate` routes start a loopback HTTPS server
 * serving exactly the declared hosts. Close it with the context's loopback proxy.
 */
export async function openLabVendorRelay(
  routes: LabVendorRoutes,
  options: LabVendorRelayOptions,
): Promise<LabVendorRelay> {
  switch (routes.kind) {
    case 'none':
      return NO_RELAY
    case 'gate':
      return await openGateRelay(routes, options)
    default:
      return assertNever(routes, 'LabVendorRoutes')
  }
}

async function openGateRelay(
  routes: LabGateRoutes,
  options: LabVendorRelayOptions,
): Promise<LabVendorRelay> {
  const ca = relayCaOf()
  const hosts = [...new Set(routes.hosts.map(h => bareHost(h.host)))]
  const byScheme = Map.groupBy(hosts, host => labVendorEndpoint(host).scheme)
  const declared = new Set(byScheme.get('https') ?? [])
  const contexts = new Map<string, SecureContext>()
  const contextFor = (host: string): SecureContext => {
    const known = contexts.get(host)
    if (known !== undefined) return known
    const leaf = mintEphemeralLeaf(ca, host)
    const made = createSecureContext({
      key: leaf.key.export({ type: 'pkcs8', format: 'pem' }),
      cert: certificatePem(leaf.der) + certificatePem(ca.der),
    })
    contexts.set(host, made)
    return made
  }
  const { custody, signal } = options
  const end = (): void => custody.session.end()
  signal.addEventListener('abort', end, { once: true })
  if (signal.aborted) end()
  const relayed =
    (scheme: 'http' | 'https'): RequestListener =>
    (req, res) =>
      void relayRequest(routes, options, scheme, req, res)
  const plain = createHttpServer(relayed('http'))
  const secure = createHttpsServer(
    {
      // No default certificate: a handshake naming no declared vendor host never completes.
      SNICallback: (servername, cb) => {
        const host = bareHost(servername)
        if (declared.has(host)) cb(null, contextFor(host))
        else cb(new Error(`lab_vendor_relay_unknown_host: ${host}`), undefined)
      },
    },
    relayed('https'),
  )
  const servers = { http: plain, https: secure }
  const upstreams = new Map<string, VirtualUpstream>()
  for (const [scheme, names] of byScheme) {
    const server = servers[scheme]
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', () => {
        server.off('error', reject)
        resolve()
      })
    })
    const { port } = server.address() as AddressInfo
    for (const host of names)
      upstreams.set(virtualUpstreamKey(`${scheme}:`, host, labVendorEndpoint(host).port), {
        host: '127.0.0.1',
        port,
        allowConnect: scheme === 'https',
      })
  }
  let closed: Promise<void> | null = null
  return {
    upstreams,
    close: () =>
      (closed ??= (async () => {
        signal.removeEventListener('abort', end)
        end()
        plain.closeAllConnections()
        secure.closeAllConnections()
        // A server that never listened reports so to its callback at once.
        await Promise.all(
          [plain, secure].map(s => new Promise<void>(resolve => s.close(() => resolve()))),
        )
      })()),
  }
}

/** `proxy` whose `close()` also closes `relay` (after the proxy, so no tunnel outlives its relay). */
export function withLabVendorRelay(
  proxy: EgressLoopbackProxy,
  relay: LabVendorRelay,
): EgressLoopbackProxy {
  return {
    ...proxy,
    close: async () => {
      try {
        await proxy.close()
      } finally {
        await relay.close()
      }
    },
  }
}

function refusalStatus(code: LabVendorRefusal): number {
  switch (code) {
    case 'persona_secret_in_request':
    case 'sign_in_service_refused':
    case 'request_undecodable':
      return 403
    case 'request_too_large':
      return 413
    case 'aborted':
      return 504
    case 'gate_refused':
    case 'gate_unreachable':
    case 'tls_untrusted':
    case 'vendor_unreachable':
    case 'response_too_large':
      return 502
    default:
      return assertNever(code, 'LabVendorRefusal')
  }
}

function writeRefusal(res: ServerResponse, code: LabVendorRefusal, reason: string): void {
  if (res.headersSent) return void res.destroy()
  res.writeHead(refusalStatus(code), {
    'content-type': 'text/plain; charset=utf-8',
    'x-kovo-egress-denied': code,
    connection: 'close',
  })
  res.end(reason)
}

/** The request body, bounded by the vendor hop's physical byte ceiling. `client_left`: its connection ended before the body did. */
async function readBody(
  req: IncomingMessage,
): Promise<Result<Buffer, 'request_too_large' | 'client_left'>> {
  const read = await tryResultAsync(
    async () => {
      const chunks: Buffer[] = []
      let size = 0
      for await (const chunk of req as AsyncIterable<Buffer>) {
        size += chunk.length
        if (size > BROKER_RESPONSE_BODY_HARD_MAX_BYTES) return err('request_too_large' as const)
        chunks.push(chunk)
      }
      return ok(Buffer.concat(chunks))
    },
    () => 'client_left' as const,
  )
  return flatMapResult(read, body => body)
}

async function relayRequest(
  routes: LabGateRoutes,
  options: LabVendorRelayOptions,
  scheme: 'http' | 'https',
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const url = URL.parse(`${scheme}://${req.headers.host ?? ''}${req.url ?? '/'}`)
  const match = url === null ? null : matchLabVendorHost(routes, url)
  // A TLS request names the very host its session was opened for (no coalescing across vendor names).
  const servername = scheme === 'https' ? (req.socket as TLSSocket).servername : url?.hostname
  if (
    url === null ||
    match?.kind !== 'vendor' ||
    typeof servername !== 'string' ||
    bareHost(servername) !== match.host
  ) {
    res.writeHead(421, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' })
    res.end('Misdirected request.')
    return
  }
  const read = await readBody(req)
  if (isErr(read)) {
    // Nobody is there to answer, and Kovo refused nothing.
    if (read.error === 'client_left') return
    options.onRefused(url, 'request_too_large')
    writeRefusal(
      res,
      'request_too_large',
      `The request body to ${match.host} exceeded ${BROKER_RESPONSE_BODY_HARD_MAX_BYTES} bytes.`,
    )
    return
  }
  const body = read.value
  const headers = new Map<string, string>()
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined) continue
    headers.set(name, Array.isArray(value) ? value.join(', ') : value)
  }
  const hasBody =
    body.length > 0 || headers.has('content-length') || headers.has('transfer-encoding')
  const outcome = await options.custody.session.exchange(
    match,
    {
      method: (req.method ?? 'GET').toUpperCase(),
      url,
      headers: asRawCallerHeaders(Object.fromEntries(headers)),
      body: hasBody ? body : null,
    },
    options.custody.secrets(),
    options.signal,
  )
  switch (outcome.kind) {
    case 'answered': {
      const { status, headers: lines, body: page } = outcome.response
      const raw: string[] = []
      for (const [name, value] of lines) {
        const lower = name.toLowerCase()
        if (lower === 'content-length' || CONNECTION_SPECIFIC.has(lower)) continue
        raw.push(name, value)
      }
      raw.push('content-length', String(page.length))
      res.writeHead(status, raw)
      res.end(page)
      return
    }
    case 'refused':
      options.onRefused(url, outcome.code)
      writeRefusal(res, outcome.code, outcome.reason)
      return
    default:
      return assertNever(outcome, 'LabVendorOutcome')
  }
}
