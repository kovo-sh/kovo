/**
 * Canary broker facade: OOB canary minting/checks, listener start-up, and the durable OOB relay
 * surface. Layers live in `canary-broker-*.ts` (`CanaryBrokerListenerBase` -> `CanaryBrokerLedgerBase`
 * -> `CanaryBroker`, plus the DNS codec, callback parsing, second-order promotion and surfaces). Storage is
 * reached only through `store.boundaryRows` and the registered OOB relay port (`canary-broker-relay.ts`).
 */
import { randomUUID } from 'node:crypto'
import { createSocket } from 'node:dgram'
import type { RemoteInfo } from 'node:dgram'
import { once } from 'node:events'
import { chmodSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { isIP } from 'node:net'
import { canaryOobRelayOptions } from './canary-broker-relay.ts'
import type {
  CanaryRelayOptions,
  OobAwaitOptions,
  OobCallback,
  OobCallbackInput,
  OobCorrelationResult,
  OobCorrelateOptions,
  OobDnsProvider,
  OobPromotion,
  OobQuotaTelemetry,
  OobRecordResult,
  OobRelay,
  OobRelayProfile,
  OobSubscription,
  OobSubscriptionInput,
  OobUnsubscribeRunResult,
} from './canary-broker-relay.ts'
import { oobRelayModulePort, type CanaryRow } from '../../core/ports/storage-boundary-ports.ts'
import { canaryImdsBaseUrl, canaryImdsListenerConfig, canaryListenerHosts } from '../../core/config/canary-host.ts'
import { isErr } from '../../core/fx/result.ts'
import { attempt, stageFault, stageOk } from '../../core/result/stage-result.ts'
import type { StageFailure, StageResult } from '../../core/result/stage-result.ts'
import { assertValidRunId } from '../../run-context.ts'
import type { BoundaryStore } from '../../core/ports/boundary-storage.ts'
import { detailToCanaryHit, readStoredCanaryHit } from './canary-broker-callback.ts'
import { CanaryBrokerLedgerBase, mintCanaryTokenValue } from './canary-broker-ledger.ts'
import { type BoundRelayListener, closeServer } from './canary-broker-listener-bind.ts'
import { listenerBind } from './canary-broker-listener-machine.ts'
import { isPrivateOrInternalHost } from './canary-broker-listeners.ts'
import {
  CANARY_BUSY_RETRY,
  reportCanaryStageFailure,
  toCorruptPayloadError,
} from './canary-broker-second-order.ts'
import { registerLabDnsSink } from './canary-broker-lab-dns.ts'
import type {
  CanaryCheckResult,
  CanaryDnsListenerOptions,
  CanaryHit,
  CanaryImdsListenerOptions,
  CanaryInternalSentinel,
  CanaryInternalSentinelSource,
  CanaryListenerInfo,
  CanaryListenerOptions,
  MintedCanary,
  SecondOrderStore,
} from './canary-broker-types.ts'

export type {
  CanaryAddressClass,
  CanaryCheckResult,
  CanaryDnsListenerOptions,
  CanaryHit,
  CanaryImdsListenerOptions,
  CanaryInternalSentinel,
  CanaryInternalSentinelSource,
  CanaryListenerInfo,
  CanaryListenerOptions,
  InternalSentinelPort,
  MintedCanary,
  MintedSecondOrderCanary,
  SecondOrderCanaryRecord,
  SecondOrderStore,
  SecondOrderTelemetryPort,
} from './canary-broker-types.ts'

/** Full storage facade: boundary slice plus the second-order canary ledger (`Store` satisfies both). */
type Store = BoundaryStore & SecondOrderStore

const defaultDnsDomain = 'canary.kovo.invalid'

function inferDnsDomain(explicit: string | undefined, publicBaseUrl: string | null): string {
  // @syntactic-regex: rfc RFC 1034 §3.1 leading / trailing root-label dots of a DNS domain
  const fromExplicit = explicit?.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
  if (fromExplicit) return fromExplicit
  // @syntactic-regex: rfc RFC 1034 §3.1 leading / trailing root-label dots of a DNS domain
  const fromEnv = process.env.KOVO_CANARY_DNS_DOMAIN?.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
  if (fromEnv) return fromEnv
  if (publicBaseUrl) {
    try {
      const host = new URL(publicBaseUrl).hostname.toLowerCase()
      if (host && host !== 'localhost' && isIP(host) === 0) return host
    } catch { /* fall through */ }
  }
  return defaultDnsDomain
}

function parsePort(explicit: number | undefined, envKey = 'KOVO_CANARY_PORT'): number {
  if (typeof explicit === 'number' && Number.isInteger(explicit) && explicit >= 0 && explicit <= 65_535) {
    return explicit
  }
  const envRaw = process.env[envKey]?.trim()
  if (envRaw !== undefined && envRaw !== '') {
    const parsed = Number(envRaw)
    if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65_535) return parsed
  }
  return 0
}

function isFullStore(s: Store | SecondOrderStore | undefined): s is Store {
  return Boolean(s && 'boundaryRows' in s && (s as Store).boundaryRows)
}

export class CanaryBroker extends CanaryBrokerLedgerBase {
  protected readonly defaultStorage: Store | SecondOrderStore | undefined
  protected readonly now: () => number
  protected readonly oobRelayInstance: OobRelay
  /** Broker hits the durable relay refused (prove drains saw them; `pending_oob` promotion cannot). */
  private oobIngestDivergenceCount = 0

  constructor(options: CanaryRelayOptions & {
    storage?: Store | SecondOrderStore
    dnsDomain?: string
  } = {}) {
    super()
    this.defaultStorage = options.storage
    this.now = options.now ?? (() => Date.now())
    const fromEnv = oobRelayModulePort().normalizePublicBaseUrl(
      process.env.KOVO_CANARY_PUBLIC_URL ?? process.env.KOVO_CANARY_BASE_URL,
    )
    // An invalid URL is no base yet: `startListener` refuses it, and without a listener no callback can arrive.
    const configuredPublic = isErr(fromEnv) ? null : fromEnv.value
    registerLabDnsSink(this)
    this.adoptPublicBaseUrl(configuredPublic)
    this.dnsDomain = inferDnsDomain(options.dnsDomain, configuredPublic)
    this.configuredImdsBaseUrl = canaryImdsBaseUrl()
    const directory = options.oobDirectory ?? (isFullStore(options.storage) ? options.storage.directory : undefined)
    if (options.oobRelay) this.oobRelayInstance = options.oobRelay
    else {
      const { OobRelay } = oobRelayModulePort()
      this.oobRelayInstance = new OobRelay(canaryOobRelayOptions(options, directory))
    }
  }

  /** Static bases apply as-is; a `{port}` template stays unresolved (no public base) until a port binds. */
  private adoptPublicBaseUrl(base: string | null): void {
    if (!base) return
    this.publicBase = { phase: 'waiting', configured: base }
    if (this.listeners.callback('http') || !oobRelayModulePort().hasPublicBaseUrlPortTemplate(base)) this.resolvePublicBase()
  }

  /** Resolve the configured base against the live bind; a template without a bound port throws (fail closed). */
  private resolvePublicBase(): void {
    if (this.publicBase.phase === 'absent') return
    const { configured } = this.publicBase
    const port = this.listeners.callback('http')?.port ?? null
    const url = oobRelayModulePort().resolvePublicBaseUrlPortTemplate(configured, port)
    this.publicBase = { phase: 'resolved', configured, url }
  }

  private configuredPublicBase(): string | null {
    return this.publicBase.phase === 'absent' ? null : this.publicBase.configured
  }

  /**
   * Promote one OOB sighting: mark the `canaries` row triggered and ingest
   * into the durable OOB relay (idempotent on callback id). Any persistence fault is returned, never
   * swallowed, and reported as a canary stage degradation by the caller.
   */
  protected promoteOobPayload(
    payload: Record<string, unknown>,
    fallbackStorage: Store | SecondOrderStore | undefined,
  ): StageResult<'promoted'> {
    const hit = payload.hit as CanaryHit | undefined
    if (!hit || typeof hit.token !== 'string') return stageFault('canary.promote_oob', toCorruptPayloadError())
    const canaryId = typeof payload.canaryId === 'string' ? payload.canaryId : null
    const canaryRunId = typeof payload.canaryRunId === 'string' ? payload.canaryRunId : null
    const secondOrder = payload.secondOrder && typeof payload.secondOrder === 'object'
      ? payload.secondOrder as { runId?: string; assignmentId?: string; id?: string }
      : null
    const storage = (canaryId ? this.minted.get(hit.token)?.storage : undefined)
      ?? (secondOrder ? this.mintedSecondOrder.get(hit.token)?.storage : undefined)
      ?? fallbackStorage

    // Run every promotion step (each is idempotent) and report the first fault, so one failing
    // sink never starves the others.
    let firstFault: StageFailure | null = null
    if (canaryId && isFullStore(storage)) {
      const hits = Array.isArray(payload.hits) ? (payload.hits as CanaryHit[]).slice(-10) : [hit]
      const detail = { ...hit, hitCount: typeof payload.hitCount === 'number' ? payload.hitCount : hits.length, hits }
      const updated = attempt('canary.promote_oob.canary_row',
        () => storage.boundaryRows.markCanaryTriggered(canaryId, detail, hit.timestamp), CANARY_BUSY_RETRY)
      if (updated.status === 'fault') firstFault ??= updated.failure
    }

    // Durable async correlation: every delivered callback is persisted idempotently so a
    // late delivery can promote a pending_oob subscription (and survive a restart). Only a hit the broker's own
    // AF_UNIX relay listener accepted carries the reserved relay source class (no IP peer can), so only it is attested.
    // The relay's protocol domain is HTTP-family / DNS: a TLS callback is `http`; raw internal TCP sentinel hits stay
    // broker-custody evidence for the OOB custody kernel only (never a durable pending_oob promotion), and so are the
    // lab sinkhole's DNS hits (their private bridge source is outside every relay allowlist).
    const labDns = hit.protocol === 'dns' && hit.peerAttestation?.kind === 'attested'
    if (hit.protocol === 'tcp' || labDns) {
      return firstFault ? stageFault('canary.promote_oob', firstFault) : stageOk('canary.promote_oob', 'promoted')
    }
    const { relay } = this.listeners
    const relayAttestation = relay && hit.remoteIp === relay.attestation.sourceClass ? relay.attestation : undefined
    const relayed = attempt('canary.promote_oob.relay', () => this.oobRelayInstance.recordCallback({
      token: hit.token,
      protocol: hit.protocol === 'dns' ? 'dns' : 'http',
      sourceIp: hit.remoteIp,
      method: hit.method,
      path: hit.path,
      query: hit.query,
      ...(hit.artifact ? { artifact: hit.artifact } : {}),
      ...(canaryId && canaryRunId ? { runId: canaryRunId, canaryId } : {}),
      ...(secondOrder?.runId ? {
        runId: secondOrder.runId,
        ...(secondOrder.assignmentId ? { assignmentId: secondOrder.assignmentId } : {}),
        ...(secondOrder.id ? { canaryId: secondOrder.id } : {}),
      } : {}),
      receivedAt: hit.timestamp,
      detail: {
        userAgent: hit.userAgent,
        ...(hit.receiptKind ? { receiptKind: hit.receiptKind } : {}),
        ...(hit.bodyBytes !== undefined ? { bodyBytes: hit.bodyBytes } : {}),
      },
    }, { ipRateLimitAlreadyConsumed: true, ...(relayAttestation ? { relayAttestation } : {}) }), CANARY_BUSY_RETRY)
    if (relayed.status === 'fault') firstFault ??= relayed.failure
    else if (relayed.status === 'ok' && !relayed.value.accepted) {
      this.oobIngestDivergenceCount += 1
      firstFault ??= {
        stage: 'canary.promote_oob.relay',
        code: 'oob_ingest_divergence',
        errorName: 'OobIngestDivergence',
        message: `broker recorded the hit but the durable OOB relay rejected it (${relayed.value.rejection.reason}); ` +
          `divergence count ${this.oobIngestDivergenceCount}`,
        transient: false,
        attempts: relayed.attempts,
      }
    }
    return firstFault ? stageFault('canary.promote_oob', firstFault) : stageOk('canary.promote_oob', 'promoted')
  }

  /** Durable async OOB correlation surface for the verifier/executor. */
  get oob(): OobRelay {
    return this.oobRelayInstance
  }

  /** Structured OOB quota, rate-limit, and amortized pruning telemetry. */
  oobQuotaTelemetry(): OobQuotaTelemetry {
    return this.oobRelayInstance.quotaTelemetry()
  }

  relayProfile(): OobRelayProfile {
    return this.oobRelayInstance.relayProfile()
  }

  subscribe(input: OobSubscriptionInput): OobSubscription {
    return this.oobRelayInstance.subscribe(input)
  }

  awaitAny(
    query: { token?: string; canaryId?: string; runId?: string; assignmentId?: string },
    options?: OobAwaitOptions,
  ): Promise<{ matched: boolean; callback: OobCallback | null }> {
    return this.oobRelayInstance.awaitAny(query, options)
  }

  promoteLate(options?: { runId?: string; now?: number }): OobPromotion[] {
    return this.oobRelayInstance.promoteLate(options)
  }

  pending(runId?: string): OobSubscription[] {
    return this.oobRelayInstance.pending(runId)
  }

  checkOob(query: {
    token?: string
    callbackId?: string
    runId?: string
    canaryId?: string
    assignmentId?: string
  }): ReturnType<OobRelay['check']> {
    return this.oobRelayInstance.check(query)
  }

  /** Two-stage correlation: 3 s immediate window, then durable `pending_oob`. */
  correlate(input: OobSubscriptionInput, options?: OobCorrelateOptions): Promise<OobCorrelationResult> {
    return this.oobRelayInstance.correlate(input, options)
  }

  recordCallback(token: string, detail: Record<string, unknown>): void
  recordCallback(input: OobCallbackInput): OobRecordResult
  recordCallback(tokenOrInput: string | OobCallbackInput, detail?: Record<string, unknown>): OobRecordResult | void {
    if (typeof tokenOrInput === 'string') {
      const normalized = tokenOrInput.trim().toLowerCase()
      const hit = detailToCanaryHit(normalized, detail ?? {})
      // A caller-supplied detail never inherits the relay listener's attested source class.
      const relayClass = this.listeners.relay?.attestation.sourceClass
      this.appendHit(relayClass !== undefined && hit.remoteIp === relayClass ? { ...hit, remoteIp: '' } : hit)
      return
    }
    return this.oobRelayInstance.recordCallback(tokenOrInput)
  }

  async startDnsListener(options: CanaryDnsListenerOptions = {}): Promise<CanaryListenerInfo> {
    if (options.dnsDomain) {
      this.dnsDomain = inferDnsDomain(options.dnsDomain, this.configuredPublicBase())
    }
    if (this.listeners.dns) return this.listenerInfo()

    const host = (options.dnsHost ?? process.env.KOVO_CANARY_DNS_HOST ?? '127.0.0.1').trim() || '127.0.0.1'
    const port = parsePort(options.dnsPort, 'KOVO_CANARY_DNS_PORT')
    const sinkIp = (options.dnsSinkIp ?? process.env.KOVO_CANARY_DNS_SINK_IP ?? '127.0.0.1').trim() || '127.0.0.1'
    if (options.dnsProvider) this.dnsProvider = options.dnsProvider
    this.dnsSinkIp = sinkIp

    await this.listeners.bind('dns', listenerBind(async () => {
      const socket = createSocket('udp4')
      socket.on('message', (msg: Buffer, rinfo: RemoteInfo) => {
        this.handleDnsMessage(msg, rinfo.address, response => {
          socket.send(response, rinfo.port, rinfo.address, () => {
            // Best-effort UDP reply
          })
        })
      })
      try {
        socket.bind(port, host)
        await once(socket, 'listening')
      } catch (error) {
        socket.close()
        throw error
      }
      this.listenerErrors.attach(socket, 'dns_udp')
      socket.unref()
      const addr = socket.address()
      return { kind: 'dns', socket, address: addr.address, port: addr.port }
    }))
    return this.listenerInfo()
  }

  /** Opens what is not open yet. A stop that comes meanwhile ends it: it binds nothing more, and reports what is left. */
  async startListener(options: CanaryListenerOptions = {}): Promise<CanaryListenerInfo> {
    const resolvedPublic = oobRelayModulePort().normalizePublicBaseUrl(
      options.publicBaseUrl ?? process.env.KOVO_CANARY_PUBLIC_URL ?? process.env.KOVO_CANARY_BASE_URL,
    )
    if (isErr(resolvedPublic))
      throw new Error(
        'The canary public URL is not a valid http(s) URL. Correct KOVO_CANARY_PUBLIC_URL (or KOVO_CANARY_BASE_URL).',
      )
    this.adoptPublicBaseUrl(resolvedPublic.value)
    const imdsBase = canaryImdsBaseUrl(options.imdsBaseUrl)
    if (imdsBase) this.configuredImdsBaseUrl = imdsBase
    this.dnsDomain = inferDnsDomain(options.dnsDomain, this.configuredPublicBase())

    const shouldStartDns = Boolean(
      options.enableDns ||
      options.dnsHost !== undefined ||
      options.dnsPort !== undefined ||
      process.env.KOVO_CANARY_DNS_HOST ||
      process.env.KOVO_CANARY_DNS_PORT,
    )

    let http = this.listeners.callback('http')
    if (!http) {
      const { host, advertiseHost: advertise } = canaryListenerHosts(options)
      const port = parsePort(options.port, 'KOVO_CANARY_PORT')
      const handler = this.callbackHandler(host)
      await this.listeners.bind('http', listenerBind(stop =>
        this.bindCanaryHttpServer(handler, host, port, advertise, 'http', stop)))
      http = this.listeners.callback('http')
      if (!http) return this.listenerInfo()
      // A public base fronts the broker over its own transport; the local TLS port would be unreachable behind it.
      if (this.publicBase.phase === 'absent')
        await this.bindTls('https', this.callbackHandler(host, 'external', 'https'), host, advertise)
      if (!this.listeners.isUp('http', http)) return this.listenerInfo()
    }
    this.resolvePublicBase()

    if (shouldStartDns && !this.listeners.dns) {
      await this.startDnsListener({
        dnsHost: options.dnsHost,
        dnsPort: options.dnsPort,
        dnsDomain: options.dnsDomain,
        dnsSinkIp: options.dnsSinkIp,
        ...(options.dnsProvider ? { dnsProvider: options.dnsProvider } : {}),
      })
      if (!this.listeners.isUp('http', http)) return this.listenerInfo()
    }

    const internal = this.resolveInternalSentinelBind(options)
    if (internal) await this.bindInternalListener(internal.listen, internal.source)
    if (options.relaySocketPath !== undefined && this.listeners.isUp('http', http))
      await this.startRelaySocketListener(options.relaySocketPath)

    return this.listenerInfo()
  }

  /**
   * Where the internal sentinel listener binds (always its OWN port: the external listener never serves internal
   * routes). Operator `imds` options / `KOVO_OOB_IMDS_*` win; otherwise the external bind host: without a public base
   * only when the external host is itself private/internal (`dedicated_private`), and beside a public base as a
   * co-bound sibling (`auto_private_sibling`, or `relay_internal_socket` beside the AF_UNIX relay) that
   * `bindInternalListener` keeps only on a verified non-wildcard private/loopback OS address. A relay run's operator
   * listener is co-bound too: the relay base is co-hosted, so neither may attest a disjoint external base.
   */
  private resolveInternalSentinelBind(
    options: CanaryListenerOptions,
  ): { readonly listen: CanaryImdsListenerOptions; readonly source: CanaryInternalSentinelSource } | null {
    const relayed = options.relaySocketPath !== undefined || this.listeners.relaySocket !== undefined
    const configured = canaryImdsListenerConfig(options.imds)
    if (configured) return { listen: configured, source: relayed ? 'relay_internal_socket' : 'operator_configured' }
    if (!this.localBaseUrl) return null
    const { host, advertiseHost } = canaryListenerHosts(options)
    const listen = { host, port: 0, ...(advertiseHost ? { advertiseHost } : {}) }
    if (relayed) return { listen, source: 'relay_internal_socket' }
    if (this.publicBaseUrl) return { listen, source: 'auto_private_sibling' }
    return isPrivateOrInternalHost(new URL(this.localBaseUrl).hostname) === true
      ? { listen, source: 'dedicated_private' }
      : null
  }

  /**
   * Serve the callback handler on a host AF_UNIX socket (the warm-farm relay container's bind-mounted socket), so the
   * relay's callbacks reach the single durable ingest gate as the attested relay source class instead of an
   * indistinguishable `127.0.0.1` TCP peer (`startListener({ relaySocketPath })`). The socket is world-connectable so
   * the relay container's user can dial it. Fails closed when the bind fails or the relay cannot attest it.
   */
  private async startRelaySocketListener(socketPath: string): Promise<void> {
    const held = this.listeners.relaySocket
    if (held !== undefined && held !== socketPath) throw new Error(`Canary relay listener already bound to ${held}.`)
    const at = { kind: 'relay', socketPath } as const
    await this.listeners.bind('relay', listenerBind(() => this.openRelaySocket(socketPath), at))
  }

  private async openRelaySocket(socketPath: string): Promise<BoundRelayListener> {
    let attestation: ReturnType<OobRelay['attestRelayListener']> = null
    const server = createHttpServer(this.callbackHandler('localhost'))
    server.on('connection', socket => {
      // AF_UNIX peers have no IP; stamp the attested class so the shared handler keys rate limits and hits on it.
      if (!attestation) socket.destroy()
      else Object.defineProperty(socket, 'remoteAddress', { value: attestation.sourceClass, configurable: true })
    })
    try {
      server.listen(socketPath)
      await once(server, 'listening')
      chmodSync(socketPath, 0o666)
      attestation = this.oobRelayInstance.attestRelayListener(server)
      if (!attestation) throw new Error('Canary relay listener is not bound to an AF_UNIX socket path.')
    } catch (error) {
      server.closeAllConnections()
      await closeServer(server)
      throw error
    }
    this.listenerErrors.attach(server, 'http')
    server.unref()
    return { kind: 'relay', server, address: socketPath, attestation }
  }

  /** Backwards-compatible alias returning the effective callback base URL. */
  async startLocalListener(options: CanaryListenerOptions = {}): Promise<string> {
    const info = await this.startListener(options)
    if (!info.effectiveBaseUrl) throw new Error('Canary listener did not produce a base URL.')
    return info.effectiveBaseUrl
  }

  /**
   * Close the durable OOB relay store and the AF_UNIX relay listener feeding it (its callbacks have no other sink);
   * the TCP / DNS / internal listeners stay up until `stopListener()`.
   */
  closeOob(): void {
    void this.listeners.close(['relay'])
    this.oobRelayInstance.close()
  }

  /**
   * Unsubscribe and evict all OOB subscriptions, bindings, and in-memory
   * canary state owned by `runId` without affecting any other concurrent run.
   */
  unsubscribeRun(runId: string): OobUnsubscribeRunResult & { evictedCanaries: number } {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.unsubscribeRun')
    const relayResult = this.oobRelayInstance.unsubscribeRun(validRunId)
    let evictedCanaries = 0
    for (const [token, meta] of [...this.minted.entries()]) {
      if (meta.runId === validRunId) {
        this.minted.delete(token)
        this.hitsByToken.delete(token)
        this.dropResponsePlan(token)
        evictedCanaries += 1
      }
    }
    for (const [marker, meta] of [...this.mintedSecondOrder.entries()]) {
      if (meta.runId === validRunId) {
        this.mintedSecondOrder.delete(marker)
        this.hitsByToken.delete(marker)
        evictedCanaries += 1
      }
    }
    return { ...relayResult, evictedCanaries }
  }

  mintCanary(
    runId: string,
    label: string,
    origin?: string,
    options?: { storage?: Store | SecondOrderStore; assignmentId?: string },
  ): MintedCanary {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.mintCanary')
    // Fail closed: re-resolve against the live bind so a stopped/unbound listener never mints `{port}`.
    this.resolvePublicBase()
    const id = randomUUID()
    const token = mintCanaryTokenValue()
    if (this.minted.has(token))
      throw new Error('CanaryBroker.mintCanary: 128-bit token collided with a live ledger entry')
    const createdAt = Date.now()
    const storage = options?.storage ?? this.defaultStorage

    this.evictOldestMintedAtCapacity()
    this.minted.set(token, {
      id,
      runId: validRunId,
      label,
      origin: origin ?? null,
      storage,
      createdAt,
      carrierRole: 'live',
    })
    this.oobRelayInstance.registerCanary({
      token,
      canaryId: id,
      runId: validRunId,
      assignmentId: options?.assignmentId ?? 'canary-broker',
    })

    if (isFullStore(storage)) {
      const purpose = (origin ? `${label} (${origin})` : label).slice(0, 200)
      storage.boundaryRows.insertCanary({
        id,
        runId: validRunId,
        assignmentId: options?.assignmentId ?? 'canary-broker',
        token,
        purpose,
        createdAt,
      })
    }

    const effective = this.effectiveBaseUrl()
    const dnsHost = `${token}.${this.dnsDomain}`
    const httpUrl = effective ? `${effective}/c/${token}` : `https://${this.dnsDomain}/c/${token}`

    return {
      id,
      token,
      runId: validRunId,
      label,
      origin: origin ?? null,
      httpUrl,
      url: httpUrl,
      dnsHost,
      listenerActive: this.listeners.callback('http') !== undefined,
      dnsListenerActive: this.listeners.dns !== undefined,
      synthetic: !effective,
    }
  }

  /**
   * `carrier: 'https'`: a readback token (`/r/<token>`, per-token secret, `readback_served` receipt) served by the
   * external TLS listener, so TLS-only fetchers record `https` hits. Null without a TLS callback base.
   */
  issueHttpsReadbackToken(runId: string, label: string, origin?: string): { token: string; httpUrl: string } | null {
    const base = this.httpsBaseUrl()
    if (!base) return null
    const { token } = this.issueReadbackToken(runId, label, origin)
    return { token, httpUrl: [base, 'r', token].join('/') }
  }

  /** `carrier: 'internal_https'`: a fresh internal sentinel served by the private internal TLS listener, else null. */
  issueInternalHttpsSentinel(runId: string, label: string, origin?: string): CanaryInternalSentinel | null {
    const base = this.internalHttpsBaseUrl()
    const sentinel = base ? this.issueInternalSentinel(runId, label, origin) : null
    if (!base || !sentinel) return null
    const sentinelBaseUrl = [base, 's', sentinel.token].join('/')
    return { ...sentinel, httpUrl: sentinelBaseUrl, url: sentinelBaseUrl, sentinelBaseUrl }
  }

  /**
   * `carrier: 'internal_tcp'`: a fresh internal sentinel owning its own private TCP port (`tcp://<host>:<port>/<token>`)
   * bound to `carrier`, a same-run live token: every connection reads the sentinel secret as a server-first banner, and
   * only a connection whose bytes name `carrier` records the blind `internal_hit`. Null without a private internal
   * listener, for a carrier that is not this run's live token, or when the bind fails.
   */
  issueInternalTcpSentinel(
    runId: string,
    label: string,
    carrier: string,
    origin?: string,
  ): CanaryInternalSentinel | null {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.issueInternalTcpSentinel')
    const carrierToken = carrier.trim().toLowerCase()
    if (this.carrierRoleOf(carrierToken, validRunId) !== 'live') return null
    const sentinel = this.issueInternalSentinel(validRunId, label, origin)
    if (!sentinel) return null
    const { token, responseSecret: secret } = sentinel
    this.responsePlans.set(token, { mode: 'internal_tcp_sentinel', runId: validRunId, secret, carrier: carrierToken })
    const base = this.bindTcpSentinel(token)
    if (!base) {
      this.dropResponsePlan(token)
      return null
    }
    const sentinelBaseUrl = `${base}/${token}`
    return { ...sentinel, httpUrl: sentinelBaseUrl, url: sentinelBaseUrl, sentinelBaseUrl }
  }

  checkCanary(token: string, options?: { storage?: Store | SecondOrderStore; runId?: string }): CanaryCheckResult {
    const normalized = token.trim().toLowerCase()
    const meta = this.minted.get(normalized)
    const secondOrderMeta = this.mintedSecondOrder.get(normalized)
    if (options?.runId) {
      if (meta && meta.runId !== options.runId) {
        return { found: false, hit: false, triggered: false, hits: [], detail: null }
      }
      if (!meta && secondOrderMeta && secondOrderMeta.runId !== options.runId) {
        return { found: false, hit: false, triggered: false, hits: [], detail: null }
      }
    }
    const storage = options?.storage ?? meta?.storage ?? this.defaultStorage
    const runId = options?.runId ?? meta?.runId

    let row: CanaryRow | undefined
    if (isFullStore(storage)) {
      const lookup = attempt('canary.check_row', () => storage.boundaryRows.findCanary(normalized, runId), CANARY_BUSY_RETRY)
      // Degrade to in-memory hits only, visibly (never an unreported "not found").
      if (lookup.status === 'fault') reportCanaryStageFailure(storage, runId ?? null, lookup)
      else row = lookup.value
    }

    const ownedByRequestedRun = !options?.runId
      || meta?.runId === options.runId
      || secondOrderMeta?.runId === options.runId
      || Boolean(row)
    const memHits = ownedByRequestedRun ? [...(this.hitsByToken.get(normalized) ?? [])] : []

    const latest = memHits.at(-1)
    if (row && latest !== undefined && !row.triggered && isFullStore(storage)) {
      const rowId = row.id
      const detail = { ...latest, hitCount: memHits.length, hits: memHits.slice(-10) }
      const backfill = attempt('canary.check_backfill',
        () => storage.boundaryRows.markCanaryTriggered(rowId, detail, latest.timestamp), CANARY_BUSY_RETRY)
      if (backfill.status === 'fault') reportCanaryStageFailure(storage, runId ?? null, backfill)
    }

    let hits: CanaryCheckResult['hits'] = memHits
    if (hits.length === 0 && row?.triggered && row.triggerDetail) {
      const stored: unknown[] = Array.isArray(row.triggerDetail.hits) ? row.triggerDetail.hits : [row.triggerDetail]
      hits = stored.map(item => readStoredCanaryHit(normalized, item).hit)
    }

    const found = Boolean(meta || row || hits.length > 0)
    const hit = hits.length > 0 || Boolean(row?.triggered)
    const latestHit = hits.length > 0 ? hits[hits.length - 1] : null
    const detail: Record<string, unknown> | null = latestHit
      ? { ...latestHit, hitCount: hits.length }
      : (row?.triggerDetail ?? null)

    return { found, hit, triggered: hit, hits, detail }
  }

  /** Backwards-compatible DB-backed mint method. */
  mint(
    storage: Store,
    runId: string,
    assignmentId: string,
    purpose: string,
  ): { id: string; token: string; url: string | null; httpUrl: string; dnsHost: string } {
    const minted = this.mintCanary(runId, purpose, undefined, { storage, assignmentId })
    return {
      id: minted.id,
      token: minted.token,
      url: this.effectiveBaseUrl() ? minted.httpUrl : null,
      httpUrl: minted.httpUrl,
      dnsHost: minted.dnsHost,
    }
  }

  /** Backwards-compatible DB-backed check method. */
  check(storage: Store, runId: string, token: string): CanaryCheckResult {
    const row = storage.boundaryRows.findCanary(token, runId)
    if (!row) return { found: false, hit: false, triggered: false, hits: [], detail: null }
    return this.checkCanary(token, { storage, runId })
  }
}
