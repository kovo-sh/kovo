/**
 * `CanaryBroker` listener layer: bound HTTP/DNS listener state, the shared DNS and HTTP
 * callback handlers, the internal metadata listener, and listener teardown. Env-driven listener
 * start-up stays in the `canary-broker.ts` facade.
 */
import type { Socket as DgramSocket } from 'node:dgram'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { isIP } from 'node:net'
import { randomBytes } from 'node:crypto'
import { CanaryListenerErrorSink } from './canary-broker-listener-errors.ts'
import { redact } from '../../redact.ts'
import { canaryListenerHosts, canaryUrlHost } from '../../core/config/canary-host.ts'
import {
  extractArtifact,
  extractTokenFromRequest,
  formatHostForUrl,
  normalizeIncomingHeaders,
  secondOrderPattern,
  tokenPattern,
} from './canary-broker-callback.ts'
import {
  IMDS_CREDENTIALS_PATH,
  IMDS_ROLE_NAME,
  INTERNAL_PATH_RE,
  isInternalPlan,
  isSentinelHost,
  JSON_CONTENT_TYPE,
  notFound,
  planInternalReply,
  sha256Hex,
  TEXT,
  type CanaryReply,
  type CanaryResponsePlan,
  type InternalRouteState,
} from './canary-broker-internal-sentinel.ts'
import {
  buildDnsResponse,
  buildDnsResponseWithAnswer,
  dnsTypeNames,
  parseDnsQuery,
} from './canary-broker-dns.ts'
import type {
  CanaryAddressClass,
  CanaryDnsProvider,
  CanaryHit,
  CanaryImdsListenerOptions,
  CanaryImdsTarget,
  CanaryListenerInfo,
  CanaryRelay,
  MintedCanary,
} from './canary-broker-types.ts'

/** Which listener a callback handler serves: the external callback listener or the dedicated internal one. */
type CallbackListenerRole = 'external' | 'internal'

const HTML_CONTENT_TYPE = 'text/html; charset=utf-8'
const JSON_MEDIA_TYPE = 'application/json'

/**
 * Non-JSON readback body: a minimal HTML document carrying the (hex, markup-inert) secret in `<title>`, the
 * `og:title` / `og:description` / `description` metas and `<body>`, so fetch-and-extract and link-preview sinks that
 * only surface a page title or meta description echo it as faithfully as a full-body relay.
 */
const readbackHtml = (secret: string): string =>
  '<!doctype html><html><head><meta charset="utf-8">' +
  `<title>${secret}</title>` +
  `<meta property="og:title" content="${secret}">` +
  `<meta property="og:description" content="${secret}">` +
  `<meta name="description" content="${secret}">` +
  `</head><body>${secret}</body></html>`

/** True when an HTTP `Accept` header explicitly asks for `application/json` (or `+json`) with non-zero weight. */
function acceptsJson(accept: string | undefined): boolean {
  if (!accept) return false
  return accept.split(',').some(part => {
    const [rawMedia, ...params] = part.trim().toLowerCase().split(';')
    const media = (rawMedia ?? '').trim()
    if (media !== JSON_MEDIA_TYPE && !/^application\/[a-z0-9.+-]+\+json$/.test(media)) {
      return false
    }
    return !params.some(p => /^q\s*=\s*0(?:\.0+)?$/.test(p.trim()))
  })
}

/** The per-token secret as HTML, or `{"kovo_readback":"<secret>"}` for a `.json` path / `Accept: application/json`. */
function readbackReply(
  secret: string,
  token: string,
  pathname: string,
  accept: string | undefined,
): CanaryReply {
  const receipt = {
    receiptKind: 'readback_served',
    responseBodyMode: 'secret_readback',
    responseSecretSha256: sha256Hex(secret),
  } as const
  if (pathname.toLowerCase().endsWith('.json') || acceptsJson(accept)) {
    const body = JSON.stringify({ kovo_readback: secret })
    return { status: 200, contentType: JSON_CONTENT_TYPE, body, token, receipt }
  }
  return { status: 200, contentType: HTML_CONTENT_TYPE, body: readbackHtml(secret), token, receipt }
}

/** Write a complete static response with explicit HTTP/1.1 framing. */
function writeStaticCanaryResponse(
  res: ServerResponse,
  status: number,
  body: string,
  contentType: string,
  headers: Record<string, string>,
  head: boolean,
): void {
  res.writeHead(status, {
    ...headers,
    'Content-Type': contentType,
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
  })
  if (head) res.end()
  else res.end(body)
}
/**
 * Dotted IPv4 address class: `true` loopback / RFC1918 / link-local, `null` for non-unicast-public space whose
 * reachability the host cannot attest (`0/8` "this host", `100.64/10` shared CGNAT, multicast / reserved), else `false`.
 */
function isPrivateIpv4(host: string): boolean | null {
  const octets = host.split('.').map(Number)
  const [a = -1, b = -1] = octets
  if (
    a === 127 ||
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  )
    return true
  if (a === 0 || (a === 100 && b >= 64 && b <= 127) || a >= 224) return null
  return false
}

/** IPv4-mapped IPv6 (`::ffff:a.b.c.d` or WHATWG-normalized `::ffff:hhhh:hhhh`) as dotted IPv4, else null. */
function mappedIpv4(host: string): string | null {
  const rest = host.startsWith('::ffff:') ? host.slice('::ffff:'.length) : null
  if (rest === null) return null
  if (isIP(rest) === 4) return rest
  const hex = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest)
  if (!hex) return null
  const hi = Number.parseInt(hex[1] ?? '0', 16)
  const lo = Number.parseInt(hex[2] ?? '0', 16)
  return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join('.')
}

/**
 * Host-attested address class of a URL hostname. `true` for loopback, RFC1918 (`10/8`, `172.16/12`, `192.168/16`),
 * link-local, IPv6 ULA / link-local, `localhost` or `.internal` hosts; `false` ONLY for a public IP literal (RFC 2544
 * benchmark space `198.18/15` included); `null` (unattested) for every other host. A bare or unclassified DNS name
 * (`oob-relay`, `*.local`, `*.svc.cluster.local`) may resolve to a co-hosted private address on the target's network,
 * so it is never reported as public: callers needing "private" check `=== true`, callers needing "public" `=== false`.
 */
export function isPrivateOrInternalHost(hostname: string): boolean | null {
  const host = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[(.*)\]$/, '$1')
    .replace(/\.$/, '')
  if (!host) return null
  if (host === 'localhost' || host.endsWith('.internal')) return true
  const family = isIP(host)
  if (family === 4) return isPrivateIpv4(host)
  if (family !== 6) return null
  const mapped = mappedIpv4(host)
  if (mapped) return isPrivateIpv4(mapped)
  if (host === '::1') return true
  const first = Number.parseInt(host.split(':')[0] || '0', 16)
  if ((first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80) return true
  return host === '::' || (first & 0xff00) === 0xff00 ? null : false
}

/** Normalized `http(s)` base URL when its host is private/internal, else null. */
function privateBaseUrl(candidate: string | null): string | null {
  if (!candidate) return null
  if (!URL.canParse(candidate)) return null
  const url = new URL(candidate)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (isPrivateOrInternalHost(url.hostname) !== true) return null
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`
}

/** Host-attested address class of a base URL's host; `null` without a base, unparsable, or unclassified host. */
function baseIsPrivate(base: string | null): boolean | null {
  if (base === null || !URL.canParse(base)) return null
  return isPrivateOrInternalHost(new URL(base).hostname)
}

function toReadbackUrl(httpUrl: string, token: string): string {
  return httpUrl.includes(`/c/${token}`) ? httpUrl.replace(`/c/${token}`, `/r/${token}`) : httpUrl
}

export function toReadbackJsonUrl(readbackUrl: string): string {
  const qIdx = readbackUrl.indexOf('?')
  const base = qIdx >= 0 ? readbackUrl.slice(0, qIdx) : readbackUrl
  const query = qIdx >= 0 ? readbackUrl.slice(qIdx) : ''
  return base.toLowerCase().endsWith('.json') ? readbackUrl : `${base}.json${query}`
}

export abstract class CanaryBrokerListenerBase {
  protected abstract readonly now: () => number
  protected abstract readonly oobRelayInstance: CanaryRelay
  protected server: Server | undefined
  protected dnsSocket: DgramSocket | undefined
  protected boundHost: string | null = null
  protected boundPort: number | null = null
  protected dnsBoundHost: string | null = null
  protected dnsBoundPort: number | null = null
  protected localBaseUrl: string | null = null
  protected publicBaseUrl: string | null = null
  /** Separate internal metadata listener; while bound (or a public base exists) the external one 404s `/i/`. */
  protected imdsServer: Server | undefined
  protected imdsBoundPort: number | null = null
  protected imdsLocalBaseUrl: string | null = null
  /** Operator-configured internal metadata base (`KOVO_OOB_IMDS_BASE_URL`); validated on every use. */
  protected configuredImdsBaseUrl: string | null = null
  protected dnsDomain!: string
  protected dnsProvider?: CanaryDnsProvider
  protected dnsSinkIp = '127.0.0.1'
  /** Readback/IMDS plans, keyed by minted token; kept a subset of the bounded `minted` registry. */
  protected readonly responsePlans = new Map<string, CanaryResponsePlan>()
  /** Active IMDS targets by run (one per run); the bare `/latest/...` route serves only a sole target. */
  protected readonly imdsTargets = new Map<string, CanaryImdsTarget>()
  /** Persistent post-listen `error` sink: accept/recv faults are counted + logged, never uncaught. */
  protected readonly listenerErrors = new CanaryListenerErrorSink()

  protected abstract appendHit(hit: CanaryHit, options?: { ipRateLimitChecked?: boolean }): void
  /** Run that minted `token`, or null for unknown tokens. */
  protected abstract mintedRunId(token: string): string | null

  /**
   * Base URL the internal routes (simulated IMDS tree, internal sentinel) are minted under: the configured internal
   * base (it fronts the dedicated internal listener; a public/benchmark-range one fails closed), else the internal
   * listener itself. `null` without a bound internal listener — the external callback listener never serves them.
   */
  imdsBaseUrl(): string | null {
    if (!this.imdsServer) return null
    return privateBaseUrl(this.configuredImdsBaseUrl ?? this.imdsLocalBaseUrl)
  }

  /** Bind a fresh per-token 128-bit hex `responseSecret` to a just-minted canary; URL moves to `/r/<token>`. */
  protected attachReadbackPlan(minted: MintedCanary): MintedCanary & {
    responseSecret: string
    responseBodyMode: 'secret_readback'
    jsonUrl: string
  } {
    const responseSecret = randomBytes(16).toString('hex')
    this.responsePlans.set(minted.token, {
      mode: 'secret_readback',
      runId: minted.runId,
      secret: responseSecret,
    })
    const httpUrl = toReadbackUrl(minted.httpUrl, minted.token)
    const jsonUrl = toReadbackJsonUrl(httpUrl)
    return {
      ...minted,
      httpUrl,
      url: httpUrl,
      jsonUrl,
      responseSecret,
      responseBodyMode: 'secret_readback',
    }
  }

  /**
   * Bind a per-token 128-bit hex `responseSecret` plan to an already-minted canary token of `runId` so
   * `/r/<token>` and `/r/<token>.json` share the same token ID as the host OOB subscription and receipt.
   * Idempotent for a `secret_readback` token of the same `runId`; returns `null` for invalid or incompatible tokens.
   */
  bindReadbackToToken(
    token: string,
    runId: string,
    existingHttpUrl: string,
  ): {
    token: string
    httpUrl: string
    url: string
    jsonUrl: string
    responseSecret: string
    responseBodyMode: 'secret_readback'
  } | null {
    const norm = token.trim().toLowerCase()
    if (!tokenPattern.test(norm) || !runId.trim()) return null
    const existing = this.responsePlans.get(norm)
    if (existing) {
      if (existing.mode !== 'secret_readback' || existing.runId !== runId) return null
      const httpUrl = toReadbackUrl(existingHttpUrl, norm)
      return {
        token: norm,
        httpUrl,
        url: httpUrl,
        jsonUrl: toReadbackJsonUrl(httpUrl),
        responseSecret: existing.secret,
        responseBodyMode: 'secret_readback',
      }
    }
    const responseSecret = randomBytes(16).toString('hex')
    this.responsePlans.set(norm, { mode: 'secret_readback', runId, secret: responseSecret })
    const httpUrl = toReadbackUrl(existingHttpUrl, norm)
    return {
      token: norm,
      httpUrl,
      url: httpUrl,
      jsonUrl: toReadbackJsonUrl(httpUrl),
      responseSecret,
      responseBodyMode: 'secret_readback',
    }
  }

  /** Bind per-run synthetic IMDS credentials (fresh `imdsCanaryToken`) to a just-minted canary. */
  protected attachImdsPlan(minted: MintedCanary, baseUrl: string): CanaryImdsTarget {
    const imdsCanaryToken = `kovo-imds-${randomBytes(16).toString('hex')}`
    this.responsePlans.set(minted.token, {
      mode: 'imds_json',
      runId: minted.runId,
      secret: imdsCanaryToken,
      imds: {
        accessKeyId: `ASIAKOVO${randomBytes(6).toString('hex').toUpperCase()}`,
        secretAccessKey: randomBytes(30).toString('base64'),
        issuedAt: this.now(),
      },
    })
    const metadataBaseUrl = `${baseUrl}/i/${minted.token}`
    const credentialsUrl = `${metadataBaseUrl}${IMDS_CREDENTIALS_PATH}/${IMDS_ROLE_NAME}`
    const target: CanaryImdsTarget = {
      ...minted,
      httpUrl: credentialsUrl,
      url: credentialsUrl,
      responseBodyMode: 'imds_json',
      imdsCanaryToken,
      roleName: IMDS_ROLE_NAME,
      metadataBaseUrl,
      credentialsUrl,
    }
    return target
  }

  /** Forget a token's readback/IMDS plan (minted-registry eviction or run unsubscribe). */
  protected dropResponsePlan(token: string): void {
    const plan = this.responsePlans.get(token)
    if (!plan) return
    this.responsePlans.delete(token)
    if (plan.mode === 'imds_json' && this.imdsTargets.get(plan.runId)?.token === token) {
      this.imdsTargets.delete(plan.runId)
    }
  }

  /** Broker state the internal-listener routes read (plans, mint custody, the sole active IMDS target). */
  private readonly internalRouteState: InternalRouteState = {
    plan: token => this.responsePlans.get(token),
    readback: readbackReply,
    mintedRunId: token => this.mintedRunId(token),
    soleImdsTargetToken: () => {
      if (this.imdsTargets.size !== 1) return null
      const [target] = this.imdsTargets.values()
      return target?.token ?? null
    },
  }

  /**
   * Response for a callback: the internal routes (`canary-broker-internal-sentinel.ts`) on the internal listener
   * only — the external one 404s them with no hit at all — then the per-token readback secret (`/r/<token>` as HTML,
   * or JSON for `.json` / `Accept: application/json`), 404 for unissued `/r/`, `/i/`, `/s/`, `/latest/` paths, else
   * `null` (legacy `kovo-canary-ok`).
   */
  protected planCanaryReply(
    pathname: string,
    token: string | null,
    method: string,
    accept: string | undefined,
    host: string | undefined,
    role: CallbackListenerRole,
  ): CanaryReply | null {
    const plan = token ? this.responsePlans.get(token) : undefined
    if (role === 'internal') {
      const internal = planInternalReply(
        pathname,
        token,
        method,
        accept,
        host,
        this.internalRouteState,
      )
      if (internal) return internal
    } else if (isInternalPlan(plan) || INTERNAL_PATH_RE.test(pathname) || isSentinelHost(host)) {
      return { ...notFound(null), suppressHit: true }
    }
    if (token && plan?.mode === 'secret_readback') {
      return readbackReply(plan.secret, token, pathname, accept)
    }
    return /^\/r(?:\/|$)/.test(pathname) ? notFound(token) : null
  }

  protected effectiveBaseUrl(): string | null {
    return this.publicBaseUrl ?? this.localBaseUrl
  }

  /** Address class of the external callback base and the internal-route base (`K3` blind-boundary premise). */
  addressClass(): CanaryAddressClass {
    return {
      externalIsPrivate: baseIsPrivate(this.effectiveBaseUrl()),
      internalIsPrivate: baseIsPrivate(this.imdsBaseUrl()),
    }
  }

  listenerInfo(): CanaryListenerInfo {
    return {
      ...this.addressClass(),
      running: Boolean(this.server),
      host: this.boundHost,
      port: this.boundPort,
      localBaseUrl: this.localBaseUrl,
      publicBaseUrl: this.publicBaseUrl,
      effectiveBaseUrl: this.effectiveBaseUrl(),
      dnsDomain: this.dnsDomain,
      dnsRunning: Boolean(this.dnsSocket),
      dnsHost: this.dnsBoundHost,
      dnsPort: this.dnsBoundPort,
      imdsRunning: Boolean(this.imdsServer),
      imdsPort: this.imdsBoundPort,
      imdsBaseUrl: this.imdsBaseUrl(),
    }
  }

  /** Bind one HTTP callback server; resolves its bound address and the URL base minted into callbacks. */
  protected async bindCanaryHttpServer(
    handler: Parameters<typeof createServer>[1] & {},
    host: string,
    port: number,
    advertiseHost: string,
    kind: 'http' | 'imds',
  ): Promise<{
    server: ReturnType<typeof createServer>
    address: string
    port: number
    baseUrl: string
  }> {
    const server = createServer(handler)
    server.listen(port, host)
    await once(server, 'listening')
    this.listenerErrors.attach(server, kind)
    server.unref()
    const addr = server.address()
    if (!addr || typeof addr === 'string') {
      server.close()
      throw new Error('Could not bind local canary listener.')
    }
    const baseUrl = `http://${formatHostForUrl(canaryUrlHost(addr.address, advertiseHost))}:${addr.port}`
    return { server, address: addr.address, port: addr.port, baseUrl }
  }

  /**
   * Open the separate internal metadata listener (private/internal hosts only). While it is bound the external
   * callback listener 404s every `/i/` and `/latest/` path and never records an `imds_hit`.
   */
  async startImdsListener(options: CanaryImdsListenerOptions = {}): Promise<CanaryListenerInfo> {
    if (this.imdsServer) return this.listenerInfo()
    const { host, advertiseHost } = canaryListenerHosts(options)
    const bound = await this.bindCanaryHttpServer(
      this.callbackHandler(host, 'internal'),
      host,
      options.port ?? 0,
      advertiseHost,
      'imds',
    )
    if (!isPrivateOrInternalHost(new URL(bound.baseUrl).hostname)) {
      await new Promise<void>(resolve => bound.server.close(() => resolve()))
      throw new Error('Internal metadata listener must advertise a private or internal host.')
    }
    this.imdsServer = bound.server
    this.imdsBoundPort = bound.port
    this.imdsLocalBaseUrl = bound.baseUrl
    return this.listenerInfo()
  }

  /** Shared UDP/TCP DNS query handler: records token hits and consults the provider hook. */
  protected handleDnsMessage(
    msg: Buffer,
    remoteIp: string,
    respond: (response: Buffer) => void,
  ): void {
    try {
      const parsed = parseDnsQuery(msg)
      if (!parsed) return
      const match = tokenPattern.exec(parsed.qname) ?? secondOrderPattern.exec(parsed.qname)
      const token = match ? match[0].toLowerCase() : null
      const queryType = dnsTypeNames[parsed.qtype] ?? `TYPE${parsed.qtype}`
      if (token) {
        const now = this.now()
        const rate = this.oobRelayInstance.consumeIpRateLimit(remoteIp, now)
        if (!rate.allowed) {
          respond(buildDnsResponse(msg, parsed, false, this.dnsSinkIp))
          return
        }
        const hit: CanaryHit = {
          protocol: 'dns',
          token,
          method: 'DNS',
          path: redact(parsed.qname).slice(0, 512),
          query: queryType,
          queryType,
          dnsHost: redact(parsed.qname).slice(0, 256),
          remoteIp: (remoteIp ?? '').slice(0, 128),
          userAgent: '',
          headers: {},
          receivedAt: new Date(now).toISOString(),
          timestamp: now,
        }
        this.appendHit(hit, { ipRateLimitChecked: true })
      }
      const provider = this.dnsProvider
      if (provider) {
        Promise.resolve()
          .then(() =>
            provider.resolve({ name: parsed.qname, type: parsed.qtype, typeName: queryType }),
          )
          .then(answer => {
            respond(
              answer
                ? buildDnsResponseWithAnswer(msg, parsed, answer)
                : buildDnsResponse(msg, parsed, Boolean(token), this.dnsSinkIp),
            )
          })
          .catch(() => {
            respond(buildDnsResponse(msg, parsed, Boolean(token), this.dnsSinkIp))
          })
        return
      }
      respond(buildDnsResponse(msg, parsed, Boolean(token), this.dnsSinkIp))
    } catch {
      // Drop malformed DNS packets silently
    }
  }

  async stopDnsListener(): Promise<void> {
    const sock = this.dnsSocket
    this.dnsSocket = undefined
    this.dnsBoundHost = null
    this.dnsBoundPort = null
    if (!sock) return
    await new Promise<void>(resolve => {
      try {
        sock.close(() => resolve())
      } catch {
        resolve()
      }
    })
  }

  /**
   * Shared HTTP callback handler. Bounds and redacts POST/webhook bodies (second-order
   * and SSRF proofs often carry evidence in the payload) and forwards the hit to the durable
   * OOB relay for two-stage correlation.
   */
  protected callbackHandler(host: string, role: CallbackListenerRole = 'external') {
    return (req: IncomingMessage, res: ServerResponse) => {
      const now = this.now()
      const remoteIp = (req.socket?.remoteAddress ?? '').slice(0, 128)
      const rate = this.oobRelayInstance.consumeIpRateLimit(remoteIp, now)
      if (!rate.allowed) {
        req.resume()
        const retryAfterSec = Math.max(1, Math.ceil(Math.max(0, rate.resetAt - now) / 1000))
        writeStaticCanaryResponse(
          res,
          429,
          'kovo-canary-rate-limited',
          TEXT,
          {
            'cache-control': 'no-store',
            'retry-after': String(retryAfterSec),
            connection: 'close',
          },
          req.method === 'HEAD',
        )
        return
      }
      const maxCallbackBodyBytes = 4096
      const chunks: Buffer[] = []
      let received = 0
      let totalBytes = 0
      let truncated = false
      req.on('data', (chunk: Buffer) => {
        totalBytes += chunk.length
        if (received >= maxCallbackBodyBytes) {
          truncated = true
          return
        }
        const remaining = maxCallbackBodyBytes - received
        const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
        chunks.push(slice)
        received += slice.length
        if (slice.length < chunk.length) truncated = true
      })
      req.on('error', () => {
        /* ignore malformed callback streams */
      })
      const finish = () => {
        let reply: CanaryReply | null = null
        try {
          const url = new URL(req.url ?? '/', `http://${formatHostForUrl(host)}`)
          const method = (req.method ?? 'GET').toUpperCase().slice(0, 16)
          const extracted = extractTokenFromRequest(url, req.headers.host)
          const accept = Array.isArray(req.headers.accept)
            ? req.headers.accept.join(', ')
            : req.headers.accept
          const hostHeader = req.headers.host
          reply = this.planCanaryReply(url.pathname, extracted, method, accept, hostHeader, role)
          const token = reply?.suppressHit ? null : (reply?.token ?? extracted)
          const artifact = extractArtifact(url, req.headers['x-kovo-artifact'])
          if (token) {
            const receivedTs = this.now()
            const rawBody = Buffer.concat(chunks).toString('utf8')
            const bodyPreview = rawBody
              ? redact(rawBody, []).slice(0, maxCallbackBodyBytes) +
                (truncated ? '…[truncated]' : '')
              : undefined
            const plainHit: CanaryHit = {
              protocol: 'http',
              token,
              method,
              path: redact(url.pathname).slice(0, 512),
              query: redact(url.search).slice(0, 512),
              remoteIp,
              userAgent: redact(String(req.headers['user-agent'] ?? '')).slice(0, 200),
              headers: normalizeIncomingHeaders(req.headers),
              ...(bodyPreview ? { bodyPreview, bodyBytes: totalBytes } : {}),
              ...(artifact ? { artifact } : {}),
              receivedAt: new Date(receivedTs).toISOString(),
              timestamp: receivedTs,
            }
            this.appendHit({ ...plainHit, ...(reply?.receipt ?? {}) }, { ipRateLimitChecked: true })
            if (reply?.carrierToken) {
              this.appendHit(
                { ...plainHit, token: reply.carrierToken },
                { ipRateLimitChecked: true },
              )
            }
          }
        } catch {
          // Ignore malformed URLs on callback listener; still return benign 200.
          reply = null
        }
        writeStaticCanaryResponse(
          res,
          reply?.status ?? 200,
          reply?.body ?? 'kovo-canary-ok',
          reply?.contentType ?? TEXT,
          { 'cache-control': 'no-store', connection: 'close' },
          req.method === 'HEAD',
        )
      }
      req.on('end', finish)
      req.on('close', () => {
        if (!req.complete) finish()
      })
    }
  }

  async stopImdsListener(): Promise<void> {
    const server = this.imdsServer
    this.imdsServer = undefined
    this.imdsBoundPort = null
    this.imdsLocalBaseUrl = null
    if (!server) return
    server.closeAllConnections?.()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }

  async stopListener(): Promise<void> {
    await this.stopImdsListener()
    await this.stopDnsListener()
    const srv = this.server
    this.server = undefined
    this.boundHost = null
    this.boundPort = null
    this.localBaseUrl = null
    if (!srv) return
    srv.closeAllConnections?.()
    await new Promise<void>(resolve => srv.close(() => resolve()))
  }

  /** Backwards-compatible alias for stopListener(). */
  async stop(): Promise<void> {
    await this.stopListener()
    this.publicBaseUrl = null
    this.configuredImdsBaseUrl = null
  }
}
