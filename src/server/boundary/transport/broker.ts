/**
 * Request broker: the single egress chokepoint for scanner HTTP / HTTP2 / WebSocket exchanges.
 *
 * `RequestBroker` is the concrete class; its behavior is layered across `broker-*.ts` base classes
 * (recording -> jar -> admission -> http -> race -> ws). This module also re-exports every public symbol
 * that moved into those modules, so existing `./broker.ts` imports keep working unchanged.
 */
import { requireCanonicalOrigin, toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import {
  type ApprovalPolicy, type ApprovedEndpointPattern, type CapabilityTier, type LabGateway, type LabVendorRoutes,
} from '../../../domain.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { hasFieldValueCtl } from '../../core/http/field-syntax.ts'
import { EgressGateway } from '../egress/gateway.ts'
import { type StateChangeApprovalContext } from './approval-judge.ts'
import { type CanaryBroker, type SecondOrderStore } from './canary-broker.ts'
import { buildPersonaHeader, personaSecrets, type ResolvedPersona } from '../custody/vault.ts'
import type { CredentialPlace } from '../custody/vault-types.ts'
import { resolvePrivilegeClass } from '../custody/principal.ts'
import {
  BROKER_REAUTH_DEADLINE_MS, type IsolatedFreshMint, type IsolatedPersonaSession, type MintIsolatedSessionHandler,
  type MintIsolatedSessionInput,
} from '../../broker-session-isolation.ts'
import { readCompleteBrokerBody } from './broker-response-custody.ts'
import { jarCookieHeaderOf, madeUpTwinExchangeOf } from './broker-host-cookie-custody.ts'
import { createCustodyHost, type CustodyHost } from './persona-auth-custody.ts'
import type {
  OriginQuiesceBarrier,
  OriginQuiesceHoldDeadline,
  OriginQuiesceLeaseSnapshot,
  QuiesceHoldKind,
} from './origin-quiesce-barrier.ts'
import { type PersonaAuthCounters, type QuiesceHopGrant, quiesceLaneOf } from './broker-origin-quiesce.ts'
import { type NamedSecret } from '../../redact.ts'
import {
  type AggregateBucketKind, classifyTargetClass, EXTERNAL_APEX_MAX_RPS_CAP,
  EXTERNAL_ORIGIN_MAX_IN_FLIGHT, EXTERNAL_ORIGIN_MAX_RPS_CAP, isLoopbackOrigin, LOOPBACK_ORIGIN_MAX_IN_FLIGHT,
  LOOPBACK_ORIGIN_MAX_RPS_CAP, normalizeIpBucketKey, resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap, resolveExternalApexBucketKey, resolveExternalApexRpsCap,
  resolveExternalIpConcurrencyCap, resolveExternalIpRpsCap, type TargetClass,
} from '../../target-load-policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { RequestAdmissionEngine, type StateChangeDecision } from './request-admission.ts'
import { type GlobalKillSwitch } from '../../kill-switch.ts'
import { extractTlsMetadata, type TransportConfig } from './transport.ts'
import { requireExchangeResult } from './pipeline.ts'
import type { BrokerPort, ExchangeCtx, ExchangeHooks, ExchangeRequest, PipelineTrace, Protocol } from './spi.ts'
import { type BrokerForkDial, forkDialExchangeHooks, requestForkDialOf } from './broker-fork-dial.ts'
import { underDeadline } from './broker-wire-deadline.ts'
import { acquireOriginWirePermit, type OriginBudgetBreakerConfig } from './origin-budget-breaker.ts'
import { computeTokenWaitMs, refillTokenBucket } from './broker-admission-helpers.ts'
import { resolveJarKey } from './broker-jar.ts'
import {
  type BrokerAuditMeta, BrokerCircuitOpen, BrokerDenied, type BrokerExchangeResult, type BrokerHttpRequest,
  type BrokerLoadEvent, type BrokerReauthHandler, BrokerThrottled, defaultMaxBodyBytes, hardMaxBodyBytes, maxRedirects,
  normalizeRunKey, type PublicAddress, type PublicObservation, type RawHttpResponse, type Resolver, type RouteScope,
} from './broker-types.ts'
import { defaultWsTransport, type WebsocketTransport } from './broker-ws.ts'
import {
  addVaultSecretDigests,
  extractCandidateEphemeralTokens,
  sha256Hex,
} from './broker-ephemeral-tokens.ts'
import { BrokerH1ExchangeBase } from './broker-exchange-h1.ts'
import type { WireBindingHmac } from './wire-auth-atoms.ts'
import { type RedeemedTokenRegistration, type RedeemedTokenScope, targetCopyOf } from './broker-redeemed-tokens.ts'
import { isRedeemedTokenAdmitted, vaultSecretValues } from './broker-redeemed-admission.ts'
import { type CompanionProofHop, probeOnOwnSession } from './broker-renewal-proof.ts'
import type { ExchangeHopState } from './broker-exchange-stages.ts'

// Public surface re-exported from the split broker modules (every symbol `broker.ts` exported before the split).
export {
  BrokerApprovalRequired, BrokerCircuitOpen, BrokerDenied, BrokerThrottled, collectExchangeSecretMatches,
  DEFAULT_MAX_REDACTED_SECRETS_PER_RUN, HARD_MAX_REDACTED_SECRETS_PER_RUN, RedactionCapacityError, routeCircuitKey,
  routeScopeForHop, routeTemplateForPath,
} from './broker-types.ts'
export type {
  AllowedAdmissionDecision, BrokerAuditMeta, BrokerExchangeResult, BrokerHttpRequest, BrokerLoadEvent,
  BrokerLoadEventKind, BrokerMultipartPart, GrantScopeCheck, PublicAddress, PublicObservation, RawHttpResponse,
  Resolver, RouteScope, SetCookieSummary, TlsMetadata, WireCredentialProvenance, WireCredentialSource,
} from './broker-types.ts'
export { resolveJarKey } from './broker-jar.ts'
export type { JarRotationDelta, ResolvedJarKey } from './broker-jar.ts'
export type {
  BrokerWebsocketFrame, BrokerWebsocketRequest, BrokerWebsocketResult, BrokerWebsocketSend, WebsocketTransport,
} from './broker-ws.ts'

export type { IsolatedPersonaSession, MintIsolatedSessionHandler, MintIsolatedSessionInput }
export { websocketResultToExchange } from './wire-helpers.ts'

export type Transport = (
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  options?: {
    method?: string
    headers?: Record<string, string>
    body?: string | Buffer
    maxBodyBytes?: number
    /** Also deliver a body past `maxBodyBytes` whole (`RawHttpResponse.wholeBytes`), up to this many bytes. */
    wholeBodyMaxBytes?: number
    readBody?: boolean
    rejectUnauthorized?: boolean
    /** H-2: Tenant namespace for per-tenant kill-switch checks. */
    tenantId?: string | null
    /** H-2: Optional kill-switch instance. */
    killSwitch?: GlobalKillSwitch
    /** Host-only local-lab raw wire request-target set strictly by admission (`prove.fileBoundary`). */
    rawPath?: string
  },
) => Promise<RawHttpResponse>

export type Grant = {
  origin?: string
  tier?: CapabilityTier
  maxRpsPerOrigin?: number
  /** Optional live getter for dynamic mid-run RPS updates (survives `{ ...grant }` spreads). */
  getMaxRpsPerOrigin?: () => number
  allowLocalLab?: boolean
  /**
   * R2-16: Optional per-grant `TargetClass` override (`'external' | 'loopback' | 'local_lab'`)
   * forcing load-policy caps (e.g. external caps on loopback fixtures without toggling env-wide
   * `KOVO_ALLOW_LOCAL_LAB`). Takes precedence over `BrokerOptions.targetClassOverride`.
   */
  targetClassOverride?: TargetClass
  personas?: ReadonlyMap<string, ResolvedPersona>
  secrets?: readonly NamedSecret[]
  sandboxWriteAllowlist?: ApprovedEndpointPattern[]
  scopeRevision?: number
  /** Explicit operator-approved non-default target ports (e.g. 8080/8443) for authorized staging origins. */
  allowedPorts?: number[]
  /** H-3: Host-confirmed GraphQL endpoints for read-only GraphQL exceptions. */
  confirmedGraphqlEndpoints?: readonly string[]
  storage?: SecondOrderStore
  canaryBroker?: CanaryBroker
  mintCanary?: (purpose: string, origin?: string) => { httpUrl?: string; url?: string } | null
  canRead: (origin: string) => boolean
  /** The one page-asset host `canRead` was widened for (`assetScopedGrant`): no scan target, so a lab page's CDN stays public. */
  pageAssetOrigin?: string
  /**
   * v6 Layer-1 three-tier scope + environment contract. When supplied, auth/asset origins are
   * reachable only through their narrow verbs and `prod_readonly`/`staging_isolated` decide
   * mutations without per-request approval. Omitted grants keep legacy v5 behavior exactly.
   */
  scopePolicy?: ScopePolicy
  /** Optional Tier-3 approval policy (`auto_review` | `yolo` | `strict`) when supplied directly. */
  approvalPolicy?: ApprovalPolicy
  /** v7 M4: optional tenant namespace used for tenant-scoped kill-switch checks. */
  tenantId?: string
  /**
   * Local-lab only: the project's faked vendor routes (`boundary/egress/lab-vendor-route.ts`). The scoped browser answers
   * their pages through the lab's egress gate, outside the broker (never a scan target). Absent = no routes: vendor
   * hosts keep their ordinary (out-of-scope) verdict.
   */
  labVendorRoutes?: LabVendorRoutes
  /**
   * Local-lab only: where a scan asks for what the app keeps at a service that its pages call elsewhere (`domain/lab-gateway.ts`).
   * Absent = nowhere: no page of the scan changes anything there.
   */
  labGateway?: LabGateway
  /**
   * Durable, route-scoped operator lease (Run approval_leases). A match authorizes the normalized
   * route across probe iterations and replays; it never widens origin scope.
   */
  approvalLeases?: (origin: string, method: string, pathAndQuery: string, personaHandle?: string | null) => boolean
  /**
   * Exact-fingerprint Tier-3 authorization. The optional context carries the bytes/flags of the
   * precise request so auto-approvals cannot be replayed against a different path, persona, body,
   * or multipart/race/rce shape. Callers must not return `approved` without matching that fingerprint.
   */
  isStateChangeApproved?: (
    origin: CanonicalOrigin,
    method: string,
    pathAndQuery: string,
    context?: StateChangeApprovalContext,
  ) => StateChangeDecision
  audit: (
    outcome: 'allowed' | 'denied' | 'observed' | 'circuit_open',
    origin: string,
    status?: number,
    meta?: BrokerAuditMeta,
  ) => void
}

export type BrokerOptions = {
  resolve?: Resolver
  transport?: Transport
  wsTransport?: WebsocketTransport
  source?: PublicObservation['source']
  circuit5xxThreshold?: number
  circuit429Threshold?: number
  circuitWindowMs?: number
  /** Half-open route cooldown in ms (clamped to 15–30s). Defaults to 15s. */
  circuitCooldownMs?: number
  /**
   * Exponential per-origin backoff: first cooldown after a trip, doubled per consecutive trip.
   * `circuitCooldownMs` (the legacy any-trip cooldown) takes precedence for route circuits.
   */
  circuitBackoffBaseMs?: number
  /** Ceiling for the per-origin exponential backoff. Defaults to 30s. */
  circuitBackoffMaxMs?: number
  rejectUnauthorized?: boolean
  storage?: SecondOrderStore
  canaryBroker?: CanaryBroker
  maxCookiesPerJar?: number
  /** Per-run fail-closed cap on dynamically registered redaction secrets (defaults to `resolveRunSafetyBudgets().maxRedactedSecretsPerRun`). */
  maxRedactedSecretsPerRun?: number
  /** Optional planned assignment workload used to scale `RunSafetyBudgets` (including `maxRedactedSecretsPerRun`). */
  maxAssignments?: number
  /** Clock + timer source of every broker wait, deadline and stamp (default: the process `liveHostRuntime`). */
  runtime?: HostRuntime
  /**
   * Layer-1 transport configuration. Merged over `KOVO_HTTP2` / `KOVO_EGRESS_PROXY` /
   * `KOVO_MTLS_*` / `KOVO_USER_AGENT` / `KOVO_AUTHORIZED_HEADERS` (/`KOVO_UA_PROFILE`).
   * Invalid configuration fails closed at construction time.
   */
  transportConfig?: Partial<TransportConfig>
  /** Diagnostics observer of every exchange's Section 3.2 stage trace (success or failure). */
  onExchangeTrace?: (protocol: Protocol, trace: Readonly<PipelineTrace>) => void
  /**
   * Rate-limited persona re-authentication invoked by the broker on a persona-bound 401.
   * Returning true retries the request once with freshly resolved persona headers.
   */
  reauth?: BrokerReauthHandler
  /** Mint an isolated, non-persisted persona session for control / isolated session requests. */
  mintIsolatedSession?: MintIsolatedSessionHandler
  /** v7 M4: optional kill-switch instance (defaults to process-wide `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
  /** Canonical request admission engine (defaults to `defaultRequestAdmissionEngine`). */
  admissionEngine?: RequestAdmissionEngine
  /** R2-H-19: TTL in ms for per-origin batch/race burst owner locks (defaults to 60_000 ms). */
  batchLockTtlMs?: number
  /** Optional override for the shared external registrable-apex RPS safety ceiling (defaults to `KOVO_EXTERNAL_APEX_MAX_RPS` or `EXTERNAL_APEX_MAX_RPS_CAP`). */
  externalApexMaxRps?: number
  /** R2-16: Optional override for the shared external per-IP aggregate RPS ceiling (defaults to `KOVO_EXTERNAL_IP_MAX_RPS` or 45). */
  externalIpMaxRps?: number
  /** R2-16: Optional override for the shared external per-IP aggregate concurrent in-flight ceiling (defaults to `KOVO_EXTERNAL_IP_MAX_IN_FLIGHT` or 8). */
  externalIpMaxInFlight?: number
  /**
   * R2-16: Optional `TargetClass` override (`'external' | 'loopback' | 'local_lab'`) forcing
   * load-policy enforcement (e.g. external caps on loopback fixtures without toggling env-wide flags).
   */
  targetClassOverride?: TargetClass
  /** R2-16: Structured throttle / breaker / aggregate-cap telemetry callback. */
  onLoadEvent?: (event: BrokerLoadEvent) => void
  /** C14: opt-in run-scoped pre-dial wire budget + tarpit quarantine (`origin-budget-breaker.ts`); runless calls are exempt. */
  originBudgetBreaker?: OriginBudgetBreakerConfig
}

export interface JarKeyScope {
  runId?: string | undefined
  assignmentId?: string | undefined
  sessionGroupRole?: string | undefined
  persona?: string | undefined
  personaHandle?: string | undefined
  session?: string | undefined
  /** A `sessionGroupRole` fork of this parent session label's jar, cloned on first use (`getOrCreateSessionJar`). */
  forkFromRound?: string | undefined
  /** DJ-AFL S2.5: a `frozen_jar` fork of this source session label's jar (`BrokerHttpRequest.frozenForkFromJarId`). */
  frozenForkFromJarId?: string | undefined
  /** The lab fork universe the hop dials: its jars are the fork's own (`resolveJarKey`). Absent = the live target. */
  forkDial?: RuntimeForkDial | undefined
  scopePolicy?: Pick<ScopePolicy, 'runId'>
}

/** URL-decode double-submit CSRF cookie values (e.g. `XSRF-TOKEN=abc%3D`) defensively. */
function decodeCsrfValue(raw: string): string {
  if (!raw.includes('%')) return raw
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

const defaultTransport: Transport = (url, address, signal, options) => {
  // W0-NEG c60-54db0bb06b: no default `Accept`; the recorded caller negotiation plane is the wire one.
  const headers: Record<string, string> = {
    Host: url.host,
    'Accept-Encoding': 'gzip, deflate, br',
    'User-Agent': 'Kovo/2 defensive evidence review',
    ...(options?.headers ?? {}),
  }
  if (options?.body !== undefined) headers['Content-Length'] = String(Buffer.byteLength(options.body))
  return EgressGateway.egressRawHttp1(url, address, {
    method: options?.method ?? 'GET',
    headers,
    ...(options?.body !== undefined ? { body: options.body } : {}),
    maxBodyBytes: Math.min(options?.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes),
    ...(options?.wholeBodyMaxBytes !== undefined ? { wholeBodyMaxBytes: options.wholeBodyMaxBytes } : {}),
    readBody: options?.readBody ?? false,
    rejectUnauthorized: options?.rejectUnauthorized ?? true,
    signal,
    ...(options?.tenantId !== undefined ? { tenantId: options.tenantId } : {}),
    ...(options?.killSwitch ? { killSwitch: options.killSwitch } : {}),
    ...(options?.rawPath !== undefined ? { rawPath: options.rawPath } : {}),
    extractTls: extractTlsMetadata,
  })
}

function setHeaderCaseInsensitive(headers: Record<string, string>, key: string, value: string): void {
  const lower = key.toLowerCase()
  for (const existing of Object.keys(headers)) {
    if (existing.toLowerCase() === lower) delete headers[existing]
  }
  headers[key] = value
}

const { maxRuns: MAX_EPHEMERAL_RUNS, maxTokensPerRun: MAX_EPHEMERAL_TOKENS_PER_RUN } = EPHEMERAL_TOKEN_SCAN_BUDGETS

function collectSecrets(req: BrokerHttpRequest, grant: Grant): NamedSecret[] {
  const all: NamedSecret[] = []
  if (grant.personas) all.push(...personaSecrets(grant.personas))
  if (grant.secrets) all.push(...grant.secrets)
  if (req.secrets) all.push(...req.secrets)
  return all
}

export {
  EXTERNAL_APEX_MAX_RPS_CAP,
  EXTERNAL_ORIGIN_MAX_IN_FLIGHT,
  EXTERNAL_ORIGIN_MAX_RPS_CAP,
  isLoopbackOrigin,
  LOOPBACK_ORIGIN_MAX_IN_FLIGHT,
  LOOPBACK_ORIGIN_MAX_RPS_CAP,
}

/**
 * Concrete request broker (the only subclass of the `broker-*.ts` layers). Members that stay here are slot
 * acquisition, the H1 exchange entry points, ephemeral-token retention, and the process-level accessors
 * (`process.env`, clone-baselined / non-literal-RegExp helpers) that the lower layers reach
 * through the constructor or `protected` methods.
 */
export class RequestBroker extends BrokerH1ExchangeBase implements BrokerPort {
  constructor(options: BrokerOptions = {}) {
    super(options, {
      env: process.env,
      defaultTransport,
      defaultWsTransport,
    })
  }

  protected resolveScopeRunKey(
    req?: Pick<BrokerHttpRequest, 'runId'> & { scopePolicy?: Pick<ScopePolicy, 'runId'> },
    grant?: Pick<Grant, 'scopePolicy'>,
  ): string {
    return normalizeRunKey(req?.runId ?? grant?.scopePolicy?.runId ?? req?.scopePolicy?.runId)
  }

  /**
   * A hop that re-entered its caller's `EXCLUSIVE_PROVE` hold (stamp `exclusive`) is counted live on its origin until its
   * quiesce release, so `acquireSlot` admits a host-synchronized burst of holder hops together instead of pacing them.
   */
  protected override async enterOriginQuiesceHop(
    req: BrokerHttpRequest,
    grant: Grant,
    hop: { readonly url: URL; readonly initialOrigin: string },
    method: string,
    signal: AbortSignal,
  ): Promise<QuiesceHopGrant> {
    const admitted = await super.enterOriginQuiesceHop(req, grant, hop, method, signal)
    if (admitted.stamp.leaseMode !== 'exclusive') return admitted
    const lane = quiesceLaneOf({ origin: hop.url.origin, forkDial: req.forkDial ?? null })
    const drop = this.trackExclusiveHolderHop(this.resolveScopeRunKey(req, grant), lane)
    return { ...admitted, release: () => (drop(), admitted.release()) }
  }

  /** The single exchange chokepoint (H1 / WS): a hop's lab fork dial rewrites only its own wire request. */
  protected override runPipeline(request: ExchangeRequest, hooks: ExchangeHooks, hopLimit: number): Promise<ExchangeCtx> {
    let dial: BrokerForkDial | null
    try {
      dial = requestForkDialOf(request)
    } catch (err) {
      return Promise.reject(err)
    }
    return super.runPipeline(request, dial ? forkDialExchangeHooks(hooks, dial) : hooks, hopLimit)
  }

  /** C93 M1: after every capture, a detached jar that learned custody joins the jar table (`settleDetachedSessionJar`). */
  protected override captureExchangeJar(
    s: ExchangeHopState,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    body: string | Buffer | undefined,
  ): void {
    super.captureExchangeJar(s, grant, method, body)
    if (s.jar) s.jar = this.settleDetachedSessionJar(s.jar, this.options.storage ?? grant.storage, s.extraSecrets)
  }

  protected async acquireSlot(
    origin: string,
    maxRps: number | (() => number),
    signal: AbortSignal,
    bypassConcurrency = false,
    routeTemplate?: RouteScope,
    localLab = false,
    runKey?: string,
    slotOptions?: {
      resolvedIp?: string | undefined
      targetClassOverride?: TargetClass | undefined
      storage?: SecondOrderStore | undefined
      /** Max admission wait: a Retry-After longer than this fails fast with `BrokerThrottled` instead of sleeping. */
      admissionBudgetMs?: number
      /** Rate-limit probe hop (`BrokerHttpRequest.rawRateLimitProbe`): admitted without waiting out a Retry-After. */
      rawRateLimitProbe?: boolean
      /** Whose pacing and breaker state admits the hop (`ForkAdmissionLanes`): a fork's own lane, else the origin. */
      lane?: string
    },
  ): Promise<() => void> {
    const lane = slotOptions?.lane ?? origin
    const targetClassOverride = slotOptions?.targetClassOverride ?? this.options.targetClassOverride
    const targetClass = classifyTargetClass(origin, {
      allowLocalLab: localLab,
      ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
    })
    const inFlightCap = resolveBrokerPerOriginConcurrencyCap(origin, localLab, process.env, targetClassOverride)
    const readConfiguredRps = () =>
      resolveBrokerPerOriginRpsCap(
        origin,
        typeof maxRps === 'function' ? maxRps() : maxRps,
        localLab,
        targetClassOverride,
      )
    const apexKey = resolveExternalApexBucketKey(origin, localLab, targetClassOverride)
    let fallbackHostIp: string | null = null
    if (!slotOptions?.resolvedIp && targetClass === 'external') {
      try {
        fallbackHostIp = new URL(origin).hostname
      } catch { /* ignore invalid origin */ }
    }
    const ipKey = targetClass === 'external'
      ? normalizeIpBucketKey(slotOptions?.resolvedIp ?? fallbackHostIp)
      : null
    const readApexRps = () => resolveExternalApexRpsCap(process.env, this.options.externalApexMaxRps)
    const readIpRps = () => resolveExternalIpRpsCap(process.env, this.options.externalIpMaxRps)
    const readIpInFlightCap = () => resolveExternalIpConcurrencyCap(process.env, this.options.externalIpMaxInFlight)
    const telemetryRunId = runKey && runKey !== 'default' ? runKey : null
    const groupRunKey = normalizeRunKey(runKey)
    const state = this.health(lane, readConfiguredRps())
    this.assertOriginAdmissible(origin, state)
    if (!state.openReason) state.openUntil = undefined
    if (routeTemplate) this.assertRouteCircuit(origin, routeTemplate, lane)

    for (;;) {
      signal.throwIfAborted()
      this.assertOriginAdmissible(origin, state)
      if (routeTemplate) this.assertRouteCircuit(origin, routeTemplate, lane)
      const now = this.now()
      const configuredRps = readConfiguredRps()
      const rps = Math.max(1, Math.min(configuredRps, state.adaptiveRps ?? configuredRps))
      refillTokenBucket(state, rps, now)

      const apexRps = apexKey ? readApexRps() : 0
      const apexBucket = apexKey ? this.acquireAggregateBucket('apex', apexKey, apexRps, now, runKey) : undefined
      const ipRps = ipKey ? readIpRps() : 0
      const ipInFlightCap = ipKey ? readIpInFlightCap() : 0
      const ipBucket = ipKey ? this.acquireAggregateBucket('ip', ipKey, ipRps, now, runKey) : undefined

      const retryAfterWait =
        slotOptions?.rawRateLimitProbe === true ? 0 : this.retryAfterWaitMs(lane, state, routeTemplate, now)
      if (slotOptions?.admissionBudgetMs !== undefined && retryAfterWait > slotOptions.admissionBudgetMs) throw new BrokerThrottled(origin, retryAfterWait, 'Retry-After exceeds the admission budget')
      const concurrencyOk = bypassConcurrency || state.inFlight < inFlightCap
      const apexTokensOk = !apexBucket || apexBucket.tokens >= 1
      const ipTokensOk = !ipBucket || ipBucket.tokens >= 1
      const ipConcurrencyOk = bypassConcurrency || !ipBucket || ipBucket.inFlight < ipInFlightCap
      const admissible = retryAfterWait <= 0 && concurrencyOk && apexTokensOk && ipTokensOk && ipConcurrencyOk
      // A live exclusive-holder burst rides token debt (still debited) so its arms reach the wire together, not 1/rps apart.
      if (admissible && (state.tokens >= 1 || this.claimHolderBurstDebt(groupRunKey, lane, state.tokens, inFlightCap))) {
        const emitBudget = this.originBudgetEmitter(origin, telemetryRunId, slotOptions?.storage, targetClass)
        const wire = acquireOriginWirePermit(
          telemetryRunId, requireCanonicalOrigin(origin), this.options.originBudgetBreaker, emitBudget, this.runtime,
        )
        if (!wire.ok) throw new BrokerCircuitOpen(origin, `pre-dial ${wire.reason}`, 'unsent')
        const settleHalfOpenProbe = this.claimHalfOpenProbe(state)
        state.tokens -= 1
        if (apexBucket) apexBucket.tokens -= 1
        if (ipBucket) {
          ipBucket.tokens -= 1
          ipBucket.inFlight += 1
        }
        state.inFlight += 1
        let released = false
        return () => {
          if (released) return
          released = true
          state.inFlight = Math.max(0, state.inFlight - 1)
          if (ipBucket) ipBucket.inFlight = Math.max(0, ipBucket.inFlight - 1)
          wire.settle()
          settleHalfOpenProbe()
        }
      }

      let waitMs = 40
      let aggregateWaitKind: AggregateBucketKind | null = null
      let aggregateWaitKey: string | null = null
      if (retryAfterWait > 0) {
        waitMs = Math.min(1_000, Math.max(50, retryAfterWait))
      } else {
        const tokenWait = Math.max(
          computeTokenWaitMs(state.tokens, rps),
          apexBucket ? computeTokenWaitMs(apexBucket.tokens, apexRps) : 0,
          ipBucket ? computeTokenWaitMs(ipBucket.tokens, ipRps) : 0,
        )
        if (tokenWait > 0) waitMs = tokenWait
        if (ipBucket && (!ipTokensOk || !ipConcurrencyOk)) {
          aggregateWaitKind = 'ip'
          aggregateWaitKey = ipKey
        } else if (apexBucket && !apexTokensOk) {
          aggregateWaitKind = 'apex'
          aggregateWaitKey = apexKey
        }
      }
      if (aggregateWaitKind && aggregateWaitKey) {
        const dedupeKey = `${aggregateWaitKind}:${aggregateWaitKey}`
        const lastEmitted = this.lastAggregateWaitEventAt.get(dedupeKey) ?? -Infinity
        if (now - lastEmitted >= 500) {
          this.lastAggregateWaitEventAt.set(dedupeKey, now)
          this.emitLoadEvent(
            {
              kind: 'broker.aggregate_cap_wait',
              runId: telemetryRunId,
              origin,
              targetClass,
              bucketKind: aggregateWaitKind,
              bucketKey: aggregateWaitKey,
              waitMs,
              reason: `Pacing request for ${origin} against shared external ${aggregateWaitKind} bucket "${aggregateWaitKey}" (${waitMs}ms).`,
            },
            slotOptions?.storage,
          )
        }
      }
      await new Promise<void>((resolve, reject) => {
        const settle = (): void => {
          timer.dispose()
          signal.removeEventListener('abort', onAbort)
          unpark()
        }
        const timer = this.runtime.schedule(waitMs, () => (settle(), resolve()), 'ref')
        const onAbort = () => (settle(), reject(signal.reason))
        // A holder burst forming on this origin wakes the waiter at once (its first arm may have arrived alone).
        const unpark = this.parkForHolderBurst(groupRunKey, lane, () => (settle(), resolve()))
        signal.addEventListener('abort', onAbort, { once: true })
      })
    }
  }

  protected observeEphemeralResponseTokens(input: {
    req: BrokerHttpRequest
    grant: Grant
    url: URL
    status: number
    rawResponseHeaders: Record<string, string>
    rawBody: string
    mediaType: string
    includePersona: boolean
    personaHandle: string | undefined
    effectiveSecrets: readonly NamedSecret[]
  }): void {
    if (input.status < 200 || input.status >= 400) return
    if (input.includePersona && input.personaHandle) {
      // Typed persona config (`privilege`, `tenantRef`) is the sole privilege authority; never handle/label spelling.
      const persona = input.grant.personas?.get(input.personaHandle)
      if (persona && resolvePrivilegeClass(persona.handle, persona.roleLabel, persona.privilege, persona.tenantRef).elevated) return
    }
    const scan = extractCandidateEphemeralTokens(input.rawResponseHeaders, input.rawBody, input.mediaType)
    if (scan.truncated) {
      const runId = this.resolveScopeRunKey(input.req, input.grant)
      const store = this.options.storage ?? input.grant.storage
      store?.event(runId === 'default' ? null : runId, 'broker.ephemeral_tokens.truncated',
        'Ephemeral-token response scan clipped by EPHEMERAL_TOKEN_SCAN_BUDGETS.', { runId, candidates: scan.tokens.length })
    }
    const candidates = scan.tokens
    if (candidates.length === 0) return

    const vaultDigests = new Set<string>()
    for (const s of input.effectiveSecrets) addVaultSecretDigests(vaultDigests, s.value)

    const runKey = this.resolveScopeRunKey(input.req, input.grant)
    let runTokens = this.ephemeralTokenDigestsByRun.get(runKey)
    if (!runTokens) {
      while (this.ephemeralTokenDigestsByRun.size >= MAX_EPHEMERAL_RUNS) {
        const oldestRun = this.ephemeralTokenDigestsByRun.keys().next().value
        if (oldestRun === undefined) break
        this.ephemeralTokenDigestsByRun.delete(oldestRun)
      }
      runTokens = new Map()
      this.ephemeralTokenDigestsByRun.set(runKey, runTokens)
    } else {
      // Refresh run LRU order
      this.ephemeralTokenDigestsByRun.delete(runKey)
      this.ephemeralTokenDigestsByRun.set(runKey, runTokens)
    }

    const now = this.now()
    for (const token of candidates) {
      const digest = sha256Hex(token)
      // H-8: Never allow a Vault/pre-seeded persona secret to enter the ephemeral caller channel.
      if (vaultDigests.has(digest)) continue
      if (runTokens.has(digest)) {
        runTokens.delete(digest)
      } else if (runTokens.size >= MAX_EPHEMERAL_TOKENS_PER_RUN) {
        const oldest = runTokens.keys().next().value
        if (oldest !== undefined) runTokens.delete(oldest)
      }
      runTokens.set(digest, { origin: input.url.origin, observedAt: now })
    }
  }

  /**
   * Host registration of captured non-vault token digests (SHA-256 hex of the bare token) an anonymous caller may redeem
   * on exactly `scope` (`round` = the round's broker handle, `req.egress.roundId`). Digests
   * of any run custody value (`runCustodyDigests`) are refused here; every admission re-checks the request's full vault.
   */
  registerRedeemedTokenDigests(scope: RedeemedTokenScope, digests: readonly string[]): RedeemedTokenRegistration {
    const runKey = normalizeRunKey(scope.runId)
    if (this.retiredCredentials.saturated(runKey)) return { kind: 'custody_saturated' }
    return this.redeemedTokens.register(runKey, scope, digests, this.runCustodyDigests(runKey), this.options.storage)
  }

  /** The `authorization` atom HMAC of a hop sending `Bearer <token>`; `null` when `token` is not registered on `scope`. */
  bindRedeemedBearer(scope: RedeemedTokenScope, token: string): WireBindingHmac | null {
    const runKey = normalizeRunKey(scope.runId)
    if (!this.redeemedTokens.has(runKey, scope, sha256Hex(token))) return null
    return this.wireAuthCustody.bind(runKey, `Bearer ${token}`)
  }

  /** Anonymous-only redemption of a registered token on `origin` (`isRedeemedTokenAdmitted`). */
  protected isRedeemedTokenAdmitted(
    runKey: string,
    tokenDigestSha256: string,
    req: BrokerHttpRequest,
    grant: Grant,
    origin: string,
  ): boolean {
    const custody = {
      ...{ runKey, allowlist: this.redeemedTokens, saturated: this.retiredCredentials.saturated(runKey) },
      ...{ vaultDigests: () => this.collectVaultSecretDigests(req, grant), store: this.options.storage ?? grant.storage },
    }
    const canonical = toCanonicalOrigin(origin)
    return canonical !== null && isRedeemedTokenAdmitted(custody, req, canonical, tokenDigestSha256)
  }

  /** The persona vault secrets of the run as values (`vaultSecretValues`); no jar value, which a page may echo. */
  protected personaVaultValues(req: BrokerHttpRequest, grant: Grant): ReadonlySet<string> {
    const runKey = this.resolveScopeRunKey(req, grant)
    const secrets = [...this.collectRequestSecrets(req, grant), ...this.personaCustodySecrets(runKey)]
    const scope = targetCopyOf(req)
    return vaultSecretValues(secrets, grant.personas, value => this.appShippedValues.has(runKey, scope, value))
  }

  protected async executePreparedHttp(
    prepared: ReturnType<RequestBroker['prepareHttpRequest']> | null,
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
    options: {
      bypassConcurrency: boolean
      preResolvedAddresses?: PublicAddress[] | undefined
      reauthAttempted?: boolean
      refreshedPersonaHeaders?: Record<string, string>
      /** Host read that asks what the app takes (`credential-place.ts`): send exactly these credentials. */
      credentialPlace?: CredentialPlace
      raceBurst?: boolean
      /** The host's own identity read (`broker-renewal-proof.ts`): it rides the unproven cookie it asks about. */
      renewalProof?: boolean
      /** The cookies that read asks about: it carries them, by exact value, and no other credential. */
      renewalProofOnlyCookies?: readonly { readonly name: string; readonly valueHmac: string }[]
      /** That read asks which of the persona's cookies sign it in (`settleHopRenewals`). */
      companionProof?: CompanionProofHop
      /** The host's own identity baseline read (`broker-identity-baseline.ts`). */
      identityBaseline?: boolean
      /** The request goes out as an account nobody has (`broker-refused-session.ts`): no ledger compares it with a real one. */
      madeUpTwin?: boolean
    },
  ): Promise<BrokerExchangeResult> {
    // W2-A: EXCHANGE_PIPELINE -> HOP_PIPELINE (once per redirect hop) -> h1 Transport -> PROJECTORS.
    const hooks = this.h1ExchangeHooks(prepared, req, grant, options)
    return requireExchangeResult(await this.runPipeline({ protocol: 'h1', http: req, grant, signal }, hooks, maxRedirects))
  }

  async executeHttp(req: BrokerHttpRequest, grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult> {
    if (req.hostMadeUpTwinOf === undefined)
      return this.executePreparedHttp(null, req, grant, signal, { bypassConcurrency: false })
    const { persona: _persona, personaHandle: _handle, ...anonymous } = req
    const twin = madeUpTwinExchangeOf(req, grant, {
      placeAt: (real, url) => this.credentialPlaceAt(real, req.method, url),
      jarCookieHeaderAt: (session, url) =>
        jarCookieHeaderOf(this.sessionJars.get(resolveJarKey({ ...anonymous, session }, grant).jarKey)?.cookies.values(), url),
    })
    const options = { bypassConcurrency: false, reauthAttempted: true, madeUpTwin: true }
    return this.executePreparedHttp(null, twin.req, twin.grant, signal, options)
  }

  /** Persona, grant, and request secrets for one exchange (`collectSecrets`, kept here with its clone-baseline entry). */
  protected collectRequestSecrets(req: BrokerHttpRequest, grant: Grant): NamedSecret[] {
    return collectSecrets(req, grant)
  }

  /** Double-submit CSRF value decoder (`decodeCsrfValue`, kept here with its clone-baseline entry). */
  protected decodeCsrfToken(raw: string): string {
    return decodeCsrfValue(raw)
  }

  /** Case-insensitive outbound header write (`setHeaderCaseInsensitive`, kept here with its clone-baseline entry). */
  protected setOutboundHeader(headers: Record<string, string>, key: string, value: string): void {
    setHeaderCaseInsensitive(headers, key, value)
  }

  /** {@link acquireQuiesceHold} of a standard `exclusive_prove` hold (foreign reads still pass). */
  acquireQuiesceLease(
    scope: { runId: string; assignmentId: string; origin: string },
    signal: AbortSignal | null,
  ): Promise<string> {
    return this.acquireQuiesceHold(scope, signal, 'exclusive_prove')
  }

  /**
   * C47: open an exclusive `hold` quiesce lease on `origin` for one worker (`assignmentId`), waiting (bounded by
   * `ORIGIN_QUIESCE_WAIT_MAX_MS` and `signal`) until foreign in-flight mutations drain. Requests carrying the returned
   * `leaseToken` re-enter the hold; every other worker's mutation on the origin waits until `releaseQuiesceLease` (and,
   * under an `exclusive_burst` hold, every other worker's read too).
   */
  acquireQuiesceHold(
    scope: { runId: string; assignmentId: string; origin: string },
    signal: AbortSignal | null,
    hold: QuiesceHoldKind,
  ): Promise<string> {
    const runKey = normalizeRunKey(scope.runId)
    const workerId = scope.assignmentId
    const { origin } = scope
    return this.originQuiesce.acquireHoldLease({ runKey, origin, workerId, signal, hold })
  }

  /** Current window of a quiesce lease (own / foreign mutations, `uncertainEpoch` after a stalled drain retirement). */
  snapshotQuiesceLease(runId: string, leaseToken: string): OriginQuiesceLeaseSnapshot {
    return this.originQuiesce.snapshotLease(normalizeRunKey(runId), leaseToken)
  }

  /** C93 M1: read-only revocation deadline of a quiesce lease's live exclusive hold (settlement clock bound). */
  quiesceHoldDeadline(runId: string, leaseToken: string): OriginQuiesceHoldDeadline {
    return this.originQuiesce.holdDeadlineMs(normalizeRunKey(runId), leaseToken)
  }

  /** Restart the revocation clock of a quiesce lease's live exclusive hold (a round's private fork lane). */
  renewQuiesceHold(runId: string, leaseToken: string): OriginQuiesceHoldDeadline {
    return this.originQuiesce.renewHold(normalizeRunKey(runId), leaseToken)
  }

  /** C93 M1: read-only per-worker quiesce telemetry of one run (barrier `telemetry()`) + its distinct worker buckets. */
  quiesceTelemetry(
    runId: string,
  ): ReturnType<OriginQuiesceBarrier['telemetry']> & { readonly distinctWorkerBuckets: number } {
    const telemetry = this.originQuiesce.forRun(normalizeRunKey(runId)).telemetry()
    return { ...telemetry, distinctWorkerBuckets: Object.keys(telemetry.workers).length }
  }

  /**
   * Close a quiesce lease window (dropping exclusivity); returns its final snapshot. The lease's own hops still in
   * flight (a timed-out / aborted round) are first retired as an uncertain epoch (`retireUncertainEpoch`).
   */
  releaseQuiesceLease(runId: string, leaseToken: string): OriginQuiesceLeaseSnapshot {
    const runKey = normalizeRunKey(runId)
    this.originQuiesce.forRun(runKey).retireUncertainEpoch(leaseToken)
    return this.originQuiesce.releaseLease(runKey, leaseToken)
  }

  /**
   * Close a LIVE round's quiesce lease window across a throttle yield; returns its final snapshot. Unlike
   * {@link releaseQuiesceLease} nothing is retired: a sibling hop of the round still on the wire stays a live,
   * certain mutation that keeps blocking every foreign exclusive drain until it lands, so no overlapping window is
   * tainted `uncertainEpoch` by a round that neither timed out nor aborted.
   */
  yieldQuiesceLease(runId: string, leaseToken: string): OriginQuiesceLeaseSnapshot {
    return this.originQuiesce.releaseLease(normalizeRunKey(runId), leaseToken)
  }

  /** Persona auth custody v2 counters of one run (`broker.persona_auth.<name>`). */
  personaAuthCounters(runId: string): Readonly<PersonaAuthCounters> {
    return this.personaAuthTally.counters(normalizeRunKey(runId))
  }

  /** Per-run teardown also disposes the run's quiesce barrier (rejecting its waiters) and custody counters. */
  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.originQuiesce.disposeRun(normalizeRunKey(runId))
    this.personaAuthTally.disposeRun(normalizeRunKey(runId))
  }

  /** Persona custody host: probes ride the full broker pipeline (never re-auth) on `rides`; events feed storage + the tally. */
  protected brokerCustodyHost(
    req: BrokerHttpRequest,
    grant: Grant,
    personaHandle: string,
    callerSignal: AbortSignal | undefined,
    fallbackSignal: AbortSignal,
    rides: 'run_session' | 'own_session' = 'run_session',
  ): CustodyHost {
    const runKey = this.resolveScopeRunKey(req, grant)
    const storage = this.options.storage ?? grant.storage
    return createCustodyHost({
      ...{ personaHandle, persona: grant.personas?.get(personaHandle), request: req, callerSignal, now: () => this.now() },
      send: async (probe, headers) => {
        const ask = rides === 'own_session' ? probeOnOwnSession(probe, req) : probe
        const res = await this.executePreparedHttp(null, ask, grant, callerSignal ?? fallbackSignal, {
          ...{ bypassConcurrency: true, reauthAttempted: true },
          ...(headers ? { refreshedPersonaHeaders: headers } : {}),
        })
        return { status: res.status, respHeaders: res.respHeaders, captured: readCompleteBrokerBody(res) }
      },
      registerSecret: (label, value) => this.registerSecret(runKey, label, value, storage),
      event: (kind, message, detail) => {
        this.personaAuthTally.noteCustodyEvent(runKey, kind, detail)
        storage?.event(runKey === 'default' ? null : runKey, kind, message, detail)
      },
    })
  }

  /** First login of an isolated session: ONE liveness GET of the shared session (single-session) + cookie escrow. */
  protected async probeIsolatedSiblingMint(
    req: BrokerHttpRequest,
    grant: Grant,
    personaHandle: string,
    mint: IsolatedFreshMint,
  ): Promise<void> {
    const persona = grant.personas?.get(personaHandle)
    const shared = persona ? buildPersonaHeader(persona, requireCanonicalOrigin(mint.origin)) : null
    await underDeadline(this.runtime, BROKER_REAUTH_DEADLINE_MS, deadline =>
      this.authCustody.probeSessionConcurrency(
        { runKey: this.resolveScopeRunKey(req, grant), handle: personaHandle, persona },
        mint.startedAt,
        this.brokerCustodyHost(req, grant, personaHandle, undefined, deadline),
        { mintedHeaders: mint.headers, sharedHeaders: shared ? { ...shared } : null },
      ))
  }

  /** Local-lab trace correlation header for HTTP hops (bounded header value). */
  protected applyLabTraceIdHeader(outboundHeaders: Record<string, string>, req: BrokerHttpRequest, localLab: boolean): void {
    if (localLab && req.traceId && !hasFieldValueCtl(req.traceId)) {
      outboundHeaders['x-kovo-trace-id'] = req.traceId.slice(0, 128)
    }
  }
}
