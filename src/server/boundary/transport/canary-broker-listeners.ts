/**
 * `CanaryBroker` listener layer: bound HTTP/DNS listener state, the shared DNS and HTTP
 * callback handlers, the internal metadata listener, and listener teardown. Env-driven listener
 * start-up stays in the `canary-broker.ts` facade.
 */
import type { Socket as DgramSocket } from 'node:dgram'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https'
import { randomBytes } from 'node:crypto'
import { ListenerDropLedger, type ListenerDrop } from './canary-broker-listener-drops.ts'
import { writeStaticCanaryResponse } from './canary-broker-static-response.ts'
import { listenCanaryServer } from './canary-broker-listener-bind.ts'
import { CanaryListenerErrorSink } from './canary-broker-listener-errors.ts'
import { CallbackBodyCapture, registerServedPlanSource } from './canary-broker-egress-capture.ts'
import { captureEvaluatedProductHit } from './canary-broker-product-witness.ts'
import {
  declareReadbackReplyIn,
  type DeclaredReadbackReply,
  planReadbackReply,
  readbackReply,
  SECRET_READBACK_REPLY,
} from './canary-broker-readback-reply.ts'
import { ipRangeOf, type IpRange } from '../../core/ports/floor-and-load.ts'
import { canaryListenerHosts, canaryUrlHost } from '../../core/config/canary-host.ts'
import {
  extractTokenFromRequest,
  formatHostForUrl,
  tokenPattern,
} from './canary-broker-callback.ts'
import {
  ephemeralTlsCredentials,
  IMDS_CREDENTIALS_PATH,
  IMDS_ROLE_NAME,
  INTERNAL_PATH_RE,
  isInternalPlan,
  isSentinelHost,
  notFound,
  planInternalReply,
  sha256Hex,
  TcpSentinelPorts,
  TEXT,
  type CanaryReply,
  type CanaryTlsCredentials,
  type CanaryResponsePlan,
  type InternalRouteState,
} from './canary-broker-internal-sentinel.ts'
import {
  buildDnsResponse,
  buildDnsResponseWithAnswer,
  dnsCallbackTokenOf,
  dnsTypeNameOf,
  parseDnsQuery,
} from './canary-broker-dns.ts'
import {
  classifyInternalBindAddress,
  internalSentinelPortOf,
  isCoBoundInternalSource,
} from './canary-broker-internal-bind.ts'
import type {
  CanaryAddressClass,
  CanaryDnsProvider,
  CanaryHit,
  CanaryImdsListenerOptions,
  CanaryImdsTarget,
  CanaryInternalSentinelSource,
  CanaryListenerInfo,
  CanaryRelay,
  InternalSentinelPort,
  InternalSentinelUnavailableReason,
  MintedCanary,
} from './canary-broker-types.ts'

/** A `carrier: 'redirect'` live token's 3xx plan: its run, host-held internal sentinel and the full internal target. */
interface CanaryRedirectPlan {
  readonly runId: string
  readonly sentinel: string
  readonly location: string
}

/** The external listener's 3xx into a redirect carrier's sentinel, with its `redirect_served` receipt. */
interface CanaryRedirectReply {
  readonly status: 302 | 307
  readonly location: string
  readonly token: string
  readonly receipt: Pick<CanaryHit, 'receiptKind' | 'redirectSentinelTokenSha256'>
}

/** Which listener a callback handler serves: the external callback listener or the dedicated internal one. */
type CallbackListenerRole = 'external' | 'internal'
/** Wire transport of an HTTP callback listener (stamped on every hit and receipt it records). */
type CallbackListenerProtocol = 'http' | 'https'
/** A bound HTTP(S) callback listener. */
type CallbackServer = Server | HttpsServer

/**
 * IPv4 address class: `true` loopback / RFC1918 / link-local, `null` for non-unicast-public space whose reachability
 * the host cannot attest (`0/8` "this host", `100.64/10` shared CGNAT, multicast / reserved `>= 224`), else `false`.
 */
function ipv4Class(ip: IpRange): boolean | null {
  if (ip.range === 'loopback' || ip.range === 'private' || ip.range === 'linkLocal') return true
  if (ip.range === 'unspecified' || ip.range === 'carrierGradeNat' || (ip.bytes[0] ?? 0) >= 224)
    return null
  return false
}

/**
 * Host-attested address class of a URL hostname. `true` for loopback, RFC1918 (`10/8`, `172.16/12`, `192.168/16`),
 * link-local, IPv6 ULA / link-local, `localhost` or `.internal` hosts; `false` ONLY for a public IP literal (RFC 2544
 * benchmark space `198.18/15` included); `null` (unattested) for every other host. A bare or unclassified DNS name
 * (`oob-relay`, `*.local`, `*.svc.cluster.local`) may resolve to a co-hosted private address on the target's network,
 * so it is never reported as public: callers needing "private" check `=== true`, callers needing "public" `=== false`.
 */
export function isPrivateOrInternalHost(hostname: string): boolean | null {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '')
  if (!host) return null
  if (host === 'localhost' || host.endsWith('.internal')) return true
  const ip = ipRangeOf(host)
  if (!ip) return null
  if (ip.kind === 'ipv4') return ipv4Class(ip)
  if (ip.embeddedIpv4) return ipv4Class(ip.embeddedIpv4)
  if (ip.range === 'loopback' || ip.range === 'uniqueLocal' || ip.range === 'linkLocal') return true
  return ip.range === 'unspecified' || ip.range === 'multicast' ? null : false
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
  private internalHttpRequests = 0
  /** Topology that bound the internal listener (null while unbound). */
  protected internalSentinelSource: CanaryInternalSentinelSource | null = null
  /** The last co-bind refusal (a wildcard / non-private OS address beside a public base), reported while unbound. */
  protected internalSentinelRefusal: InternalSentinelUnavailableReason | null = null
  /** Operator-configured internal metadata base (`KOVO_OOB_IMDS_BASE_URL`); validated on every use. */
  protected configuredImdsBaseUrl: string | null = null
  protected dnsDomain!: string
  protected dnsProvider?: CanaryDnsProvider
  protected dnsSinkIp = '127.0.0.1'
  /** Readback/IMDS plans, keyed by minted token; kept a subset of the bounded `minted` registry. */
  protected readonly responsePlans = registerServedPlanSource(new Map<string, CanaryResponsePlan>())
  /** Redirect plans by live carrier token (host-only: the sentinel never leaves the broker); a subset of `minted`. */
  protected readonly redirectPlans = new Map<string, CanaryRedirectPlan>()
  /** Active IMDS targets by run (one per run); the bare `/latest/...` route serves only a sole target. */
  protected readonly imdsTargets = new Map<string, CanaryImdsTarget>()
  /** Persistent post-listen `error` sink: accept/recv faults are counted + logged, never uncaught. */
  protected readonly listenerErrors = new CanaryListenerErrorSink()
  /** External TLS callback listener (same routes as `server`, `https` hits); unused under a public base. */
  protected httpsServer: CallbackServer | undefined
  protected httpsLocalBaseUrl: string | null = null
  /** Internal TLS listener (same internal routes as `imdsServer`, `https` receipts). */
  protected internalHttpsServer: CallbackServer | undefined
  protected internalHttpsLocalBaseUrl: string | null = null
  /** Internal TCP sentinel ports (one private port per sentinel); closed with their plan or the internal listener. */
  protected readonly tcpSentinels = new TcpSentinelPorts({
    plan: token => this.responsePlans.get(token),
    admit: remoteIp => this.admitIngress(remoteIp, this.now()).allowed,
    record: hit => this.appendHit(hit, { ipRateLimitChecked: true }),
    now: () => this.now(),
    attachErrors: server => this.listenerErrors.attach(server, 'imds'),
  })
  private tls: CanaryTlsCredentials | null = null
  /** Every listener receipt the broker dropped (throttled ingress, per-token hit ceiling), by window. */
  protected readonly listenerDrops = new ListenerDropLedger()
  /** Dropped listener receipts overlapping `[openMs, closeMs]`: a silence check over that watch fails closed. */
  listenerDropsBetween(openMs: number, closeMs: number): readonly ListenerDrop[] {
    return this.listenerDrops.between(openMs, closeMs)
  }
  /** The IP rate-limit decision of one listener ingress; a refusal is stamped as a dropped receipt. */
  private admitIngress(remoteIp: string, now: number) {
    return this.listenerDrops.admit(this.oobRelayInstance.consumeIpRateLimit(remoteIp, now), now)
  }

  protected abstract appendHit(hit: CanaryHit, options?: { ipRateLimitChecked?: boolean }): void
  /** Run that minted `token`, or null for unknown tokens. */
  protected abstract mintedRunId(token: string): string | null
  /** Run a callback token belongs to (minted canary or second-order marker), or null for unknown tokens. */
  protected abstract callbackRunId(token: string): string | null

  /**
   * Base URL the internal routes (simulated IMDS tree, internal sentinel) are minted under: the configured internal
   * base (it fronts the dedicated internal listener; a public/benchmark-range one fails closed), else the internal
   * listener itself. `null` without a bound internal listener — the external callback listener never serves them.
   */
  imdsBaseUrl(): string | null {
    if (!this.imdsServer) return null
    return privateBaseUrl(this.configuredImdsBaseUrl ?? this.imdsLocalBaseUrl)
  }

  /** External TLS callback base (`https://<host>:<port>`), else null (unbound, or a public base fronts the broker). */
  httpsBaseUrl(): string | null {
    return this.httpsServer && !this.publicBaseUrl ? this.httpsLocalBaseUrl : null
  }

  /** Private internal TLS base the internal sentinel routes are also served under, else null. */
  internalHttpsBaseUrl(): string | null {
    return this.imdsServer && this.internalHttpsServer
      ? privateBaseUrl(this.internalHttpsLocalBaseUrl)
      : null
  }

  /** The broker's in-process ephemeral TLS credentials (one self-signed key pair per broker). */
  protected tlsCredentials(): CanaryTlsCredentials {
    this.tls ??= ephemeralTlsCredentials(this.now())
    return this.tls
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
      reply: SECRET_READBACK_REPLY,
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
    const plan = { mode: 'secret_readback', runId, secret: responseSecret } as const
    this.responsePlans.set(norm, { ...plan, reply: SECRET_READBACK_REPLY })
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

  /** `kovo.mint('oobCanary', { reply })`: swap a fresh live readback token to its declared reply (fail closed). */
  declareReadbackReply(token: string, runId: string, reply: DeclaredReadbackReply): boolean {
    return declareReadbackReplyIn(this.responsePlans, token, runId, reply)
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

  /** A redirect carrier's 3xx on the external listener while its sentinel is still armed, else null (302 GET/HEAD). */
  private planRedirectReply(
    token: string | null,
    method: string,
    role: CallbackListenerRole,
  ): CanaryRedirectReply | null {
    const plan = token && role === 'external' ? this.redirectPlans.get(token) : undefined
    if (!token || !plan || this.responsePlans.get(plan.sentinel)?.mode !== 'internal_sentinel')
      return null
    const receipt = {
      receiptKind: 'redirect_served',
      redirectSentinelTokenSha256: sha256Hex(plan.sentinel),
    } as const
    const status = method === 'GET' || method === 'HEAD' ? 302 : 307
    return { status, location: plan.location, token, receipt }
  }

  /** Forget a token's readback/IMDS/redirect plan (minted-registry eviction or run unsubscribe). */
  protected dropResponsePlan(token: string): void {
    this.redirectPlans.delete(token)
    const plan = this.responsePlans.get(token)
    if (!plan) return
    this.responsePlans.delete(token)
    if (plan.mode === 'imds_json' && this.imdsTargets.get(plan.runId)?.token === token) {
      this.imdsTargets.delete(plan.runId)
    }
    if (plan.mode === 'internal_tcp_sentinel') this.tcpSentinels.close(token)
  }

  /** Hand `token` the armed private TCP sentinel port: `tcp://<internal host>:<port>`, or null (fail closed). */
  protected bindTcpSentinel(token: string): string | null {
    const base = this.imdsServer ? privateBaseUrl(this.imdsLocalBaseUrl) : null
    const port = base ? this.tcpSentinels.take(token) : null
    return base && port !== null ? `tcp://${new URL(base).hostname}:${port}` : null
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
      if (!token && pathname === '/') return notFound(null)
    } else if (isInternalPlan(plan) || INTERNAL_PATH_RE.test(pathname) || isSentinelHost(host)) {
      return { ...notFound(null), suppressHit: true }
    }
    if (token && plan?.mode === 'secret_readback') {
      return planReadbackReply(plan, token, pathname, accept)
    }
    return /^\/r(?:\/|$)/.test(pathname) ? notFound(token) : null
  }

  protected effectiveBaseUrl(): string | null {
    return this.publicBaseUrl ?? this.localBaseUrl
  }

  /**
   * Address class of the external callback base and the internal-route base (`K3` blind-boundary premise). A sentinel
   * co-bound beside a public base (`auto_private_sibling` / `relay_internal_socket`) reports `externalIsPrivate: null`:
   * the host cannot prove that base (e.g. a co-hosted `198.18/15` relay) disjoint from the internal network.
   */
  addressClass(): CanaryAddressClass {
    return {
      externalIsPrivate: isCoBoundInternalSource(this.internalSentinelSource)
        ? null
        : baseIsPrivate(this.effectiveBaseUrl()),
      internalIsPrivate: baseIsPrivate(this.imdsBaseUrl()),
    }
  }

  /** The socket-verified internal sentinel: the internal listener's live OS-bound address, never a configured name. */
  internalSentinelPort(): InternalSentinelPort {
    const addr = this.imdsServer?.address()
    return internalSentinelPortOf({
      address: addr && typeof addr !== 'string' ? addr.address : null,
      source: this.internalSentinelSource,
      refusal: this.internalSentinelRefusal,
      tls: this.internalHttpsBaseUrl() !== null,
      basePrivate: this.imdsBaseUrl() !== null,
    })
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
      internalHttpRequests: this.internalHttpRequests,
      internalSentinel: this.internalSentinelPort(),
    }
  }

  /** Bind one HTTP(S) callback server; resolves its bound address and the URL base minted into callbacks. */
  protected async bindCanaryHttpServer(
    handler: Parameters<typeof createServer>[1] & {},
    host: string,
    port: number,
    advertiseHost: string,
    kind: 'http' | 'imds' | 'https',
    tls: CanaryTlsCredentials | null = null,
  ): Promise<{
    server: CallbackServer
    address: string
    port: number
    baseUrl: string
  }> {
    const create = (): CallbackServer => {
      const server = tls ? createHttpsServer(tls, handler) : createServer(handler)
      return server
    }
    const server = await listenCanaryServer(kind, create, port, host)
    this.listenerErrors.attach(server, kind)
    server.unref()
    const addr = server.address()
    if (!addr || typeof addr === 'string') {
      server.close()
      throw new Error('Could not bind local canary listener.')
    }
    const urlHost = formatHostForUrl(canaryUrlHost(addr.address, advertiseHost))
    const baseUrl = `${tls ? 'https' : 'http'}://${urlHost}:${addr.port}`
    return { server, address: addr.address, port: addr.port, baseUrl }
  }

  /**
   * Open the separate internal metadata listener (private/internal hosts only). While it is bound the external
   * callback listener 404s every `/i/` and `/latest/` path and never records an `imds_hit`.
   */
  async startImdsListener(options: CanaryImdsListenerOptions = {}): Promise<CanaryListenerInfo> {
    await this.bindInternalListener(options, 'operator_configured')
    return this.listenerInfo()
  }

  /**
   * Bind the internal listener for `source`. A co-bound source (beside a public base) keeps the bind only when the
   * actual OS `server.address().address` is a non-wildcard loopback / private literal; otherwise the listener is closed
   * before any route, TLS or TCP sentinel opens and the refusal is reported by `internalSentinelPort()` (never thrown).
   */
  protected async bindInternalListener(
    options: CanaryImdsListenerOptions,
    source: CanaryInternalSentinelSource,
  ): Promise<InternalSentinelPort> {
    if (this.imdsServer) return this.internalSentinelPort()
    const { host, advertiseHost } = canaryListenerHosts(options)
    const bound = await this.bindCanaryHttpServer(
      this.callbackHandler(host, 'internal'),
      host,
      options.port ?? 0,
      advertiseHost,
      'imds',
    )
    const closeBound = () => new Promise<void>(resolve => bound.server.close(() => resolve()))
    const verified = classifyInternalBindAddress(bound.address)
    const advertisedPrivate = isPrivateOrInternalHost(new URL(bound.baseUrl).hostname) === true
    if (isCoBoundInternalSource(source) && (verified.kind === 'rejected' || !advertisedPrivate)) {
      // Co-binds beside a public base are opportunistic: refuse (reported, never thrown) so the external start holds.
      await closeBound()
      this.internalSentinelRefusal =
        verified.kind === 'rejected' ? verified.reason : 'internal_base_not_private'
      return this.internalSentinelPort()
    }
    if (!advertisedPrivate) {
      await closeBound()
      throw new Error('Internal metadata listener must advertise a private or internal host.')
    }
    this.internalSentinelSource = source
    this.internalSentinelRefusal = null
    this.imdsServer = bound.server as Server
    this.imdsBoundPort = bound.port
    this.imdsLocalBaseUrl = bound.baseUrl
    const tls = await this.bindCanaryHttpServer(
      this.callbackHandler(host, 'internal', 'https'),
      bound.address,
      0,
      advertiseHost,
      'https',
      this.tlsCredentials(),
    )
    this.internalHttpsServer = tls.server
    this.internalHttpsLocalBaseUrl = tls.baseUrl
    await this.tcpSentinels.open(bound.address, bound.server.headersTimeout)
    return this.internalSentinelPort()
  }

  /** Bind the external TLS callback listener beside the plain one (same host, own ephemeral port). */
  protected async startTlsCallbackListener(host: string, advertiseHost: string): Promise<void> {
    if (this.httpsServer) return
    const handler = this.callbackHandler(host, 'external', 'https')
    const tls = this.tlsCredentials()
    const bound = await this.bindCanaryHttpServer(handler, host, 0, advertiseHost, 'https', tls)
    this.httpsServer = bound.server
    this.httpsLocalBaseUrl = bound.baseUrl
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
      const { rawQname, canonicalQname } = parsed
      const token = dnsCallbackTokenOf(canonicalQname)
      const queryType = dnsTypeNameOf(parsed.qtype)
      if (token) {
        const now = this.now()
        const rate = this.admitIngress(remoteIp, now)
        if (!rate.allowed) {
          respond(buildDnsResponse(msg, parsed, false, this.dnsSinkIp))
          return
        }
        const peer = { kind: 'unattested', reason: 'missing' } as const
        const source = { kind: 'dns', token, rawQname, queryType, peer } as const
        const hit = captureEvaluatedProductHit(
          { ...source, plans: this.responsePlans, remoteIp: remoteIp ?? '', receivedAtMs: now },
          this.callbackRunId(token),
        )
        this.appendHit(hit, { ipRateLimitChecked: true })
      }
      const provider = this.dnsProvider
      if (provider) {
        Promise.resolve()
          .then(() =>
            provider.resolve({ name: canonicalQname, type: parsed.qtype, typeName: queryType }),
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
  protected callbackHandler(
    host: string,
    role: CallbackListenerRole = 'external',
    protocol: CallbackListenerProtocol = 'http',
  ) {
    return (req: IncomingMessage, res: ServerResponse) => {
      // Tally ingress at dispatch so route misses, incomplete bodies, and throttled requests are visible.
      if (role === 'internal') this.internalHttpRequests += 1
      const now = this.now()
      const remoteIp = (req.socket?.remoteAddress ?? '').slice(0, 128)
      const rate = this.admitIngress(remoteIp, now)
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
      const body = new CallbackBodyCapture()
      req.on('data', (chunk: Buffer) => body.push(chunk))
      req.on('error', () => {
        /* ignore malformed callback streams */
      })
      const finish = () => {
        let reply: CanaryReply | null = null
        let redirect: CanaryRedirectReply | null = null
        try {
          const url = new URL(req.url ?? '/', `http://${formatHostForUrl(host)}`)
          const method = (req.method ?? 'GET').toUpperCase().slice(0, 16)
          const extracted = extractTokenFromRequest(url, req.headers.host)
          const accept = Array.isArray(req.headers.accept)
            ? req.headers.accept.join(', ')
            : req.headers.accept
          const hostHeader = req.headers.host
          redirect = this.planRedirectReply(extracted, method, role)
          reply = redirect
            ? null
            : this.planCanaryReply(url.pathname, extracted, method, accept, hostHeader, role)
          const token = redirect?.token ?? (reply?.suppressHit ? null : (reply?.token ?? extracted))
          if (token) {
            const plainHit = captureEvaluatedProductHit(
              {
                ...{ kind: 'http', protocol, token, method, remoteIp, url, headers: req.headers },
                ...{ body, plans: this.responsePlans },
                receivedAtMs: this.now(),
              },
              this.callbackRunId(token),
            )
            const receipt = redirect?.receipt ?? reply?.receipt ?? {}
            this.appendHit({ ...plainHit, ...receipt }, { ipRateLimitChecked: true })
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
          redirect = null
        }
        writeStaticCanaryResponse(
          res,
          redirect?.status ?? reply?.status ?? 200,
          redirect ? '' : (reply?.body ?? 'kovo-canary-ok'),
          reply?.contentType ?? TEXT,
          {
            'cache-control': 'no-store',
            connection: 'close',
            ...(redirect ? { location: redirect.location } : {}),
          },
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
    const internal = [this.internalHttpsServer, this.imdsServer]
    this.imdsServer = undefined
    this.imdsBoundPort = null
    this.imdsLocalBaseUrl = null
    this.internalSentinelSource = null
    this.tcpSentinels.closeAll()
    this.internalHttpsServer = undefined
    this.internalHttpsLocalBaseUrl = null
    for (const server of internal) {
      if (!server) continue
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
  }

  async stopListener(): Promise<void> {
    await this.stopImdsListener()
    await this.stopDnsListener()
    const https = this.httpsServer
    this.httpsServer = undefined
    this.httpsLocalBaseUrl = null
    if (https) {
      https.closeAllConnections()
      await new Promise<void>(resolve => https.close(() => resolve()))
    }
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
