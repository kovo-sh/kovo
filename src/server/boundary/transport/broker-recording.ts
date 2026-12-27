/**
 * Request-broker base layer: all broker state (fields + constructor) and its per-run disposal, kill-switch
 * binding, load-event telemetry, persona-scope diagnostics, and the per-run secret registry that feeds redaction.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { ForkLoginLatches, type CloneLineage } from '../auth/fork-session-contracts.ts'
import { S0SessionVault } from '../auth/s0-session-vault.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import { personaSecrets } from '../custody/vault.ts'
import {
  CANONICAL_LOGIN,
  forkSessionKey,
  IsolatedSessionCache,
  mintRoundPersonaLogin,
  resolveIsolatedSessionKey,
  type RoundPersonaLoginOutcome,
} from '../../broker-session-isolation.ts'
import { type NamedSecret, redact } from '../../redact.ts'
import { resolveRunSafetyBudgets } from '../../run-safety-budgets.ts'
import type { AggregateBucketKind, TargetClass } from '../../target-load-policy.ts'
import {
  type AdmissionDecision,
  defaultRequestAdmissionEngine,
  RequestAdmissionEngine,
} from './request-admission.ts'
import {
  type GlobalKillSwitch,
  globalKillSwitch,
  KillSwitchTrippedError,
} from '../../kill-switch.ts'
import { createHttpTransport, resolveTransportConfig, type TransportConfig } from './transport.ts'
import { createTransportRegistry } from './pipeline.ts'
import type { TransportRegistry } from './spi.ts'
import { createH1Transport } from './transports/h1.ts'
import { createWsTransport } from './transports/ws.ts'
import type { PersonaCookiePresentation, SessionShareReading } from '../identity/cookie-ablation.ts'
import type { SessionJar } from './broker-jar.ts'
import { PersonaAuthCustody, type RunPersonaCustodyBinding } from './persona-auth-custody.ts'
import { noteSiblingCloneCollision } from './broker-fork-session.ts'
import { PersonaSessionOwners } from './persona-session-owners.ts'
import { brokerLoadEventFeed } from './run-keyed-feed.ts'
import {
  type AggregateRateBucket,
  type BrokerAuditMeta,
  type BrokerHttpRequest,
  type BrokerLoadEvent,
  DEFAULT_MAX_REDACTED_SECRETS_PER_RUN,
  HARD_MAX_REDACTED_SECRETS_PER_RUN,
  normalizeRunKey,
  type OriginHealth,
  RedactionCapacityError,
  type RouteHealth,
} from './broker-types.ts'
import { runScopeKey } from './broker-jar-scope.ts'
import type { WebsocketTransport } from './broker-ws.ts'
import { BrokerWireAuthCustody } from './wire-auth-atoms.ts'
import { RedeemedTokenAllowlist } from './broker-redeemed-tokens.ts'
import {
  RetiredCredentialDigests,
  runCustodyExclusionDigests,
} from './broker-retired-credentials.ts'
import { WsConversationCustody } from './broker-ws-plane1-custody.ts'
import { RunWireEventLogs } from '../../host-wire-event-log.ts'
import type { BrokerOptions, Grant, RequestBroker, Transport } from './broker.ts'

/**
 * Process-level defaults `RequestBroker` hands to the base constructor: the environment snapshot and the default
 * HTTP / WebSocket wires (kept in `broker.ts`, inside the WS-20 egress allowlist).
 */
interface BrokerCoreDefaults {
  readonly env: NodeJS.ProcessEnv
  readonly defaultTransport: Transport
  readonly defaultWsTransport: WebsocketTransport
}

/** Base layer of `RequestBroker`: owns all broker state (fields + constructor) and its per-run disposal. */
export abstract class BrokerRecordingBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  abstract purgeSessionJars(
    ...args: Parameters<RequestBroker['purgeSessionJars']>
  ): ReturnType<RequestBroker['purgeSessionJars']>
  protected abstract disposeAggregateBuckets(
    ...args: Parameters<RequestBroker['disposeAggregateBuckets']>
  ): ReturnType<RequestBroker['disposeAggregateBuckets']>
  protected abstract resolveScopeRunKey(
    ...args: Parameters<RequestBroker['resolveScopeRunKey']>
  ): ReturnType<RequestBroker['resolveScopeRunKey']>

  protected readonly options: BrokerOptions
  readonly runtime: HostRuntime
  protected readonly origins = new Map<string, OriginHealth>()
  protected readonly aggregateBuckets: Record<
    AggregateBucketKind,
    Map<string, AggregateRateBucket>
  > = {
    apex: new Map(),
    ip: new Map(),
  }
  protected readonly activeAggregateKeysByRun = new Map<
    string,
    Map<AggregateBucketKind, Set<string>>
  >()
  protected readonly lastAggregateWaitEventAt = new Map<string, number>()
  protected readonly routeCircuits = new Map<string, RouteHealth>()
  protected readonly sessionJars = new Map<string, SessionJar>()
  /** Per-run persona-scope mismatch diagnostics (cleared cleanly on `disposeRun`). */
  private readonly personaScopeMismatchesByRun = new Map<
    string,
    Array<{ origin: string; expected: string; observed: string; source: string }>
  >()
  private readonly personaScopeMismatchKeysByRun = new Map<string, Set<string>>()
  /** Per-run behavioral identity-cookie ledgers (value digests; the first presenter owns a session). */
  protected readonly personaSessionOwnersByRun = new Map<string, PersonaSessionOwners>()
  /** Per-run fail-closed redaction registries (never evict live-run secrets; cleared on `disposeRun`). */
  private readonly redactedSecretsByRun = new Map<string, Map<string, NamedSecret>>()
  /** Per-run lifecycle reference counts (`jarRefs` + `pinned`) for registered redaction secrets. */
  protected readonly redactedSecretRefsByRun = new Map<
    string,
    Map<string, { jarRefs: number; pinned: boolean }>
  >()
  /** Per-run one-shot high-watermark (>=80%) capacity warning tracker. */
  private readonly redactionCapacityWarnedByRun = new Set<string>()
  /** Per-run flag set if a post-send mutating response overflowed capacity; forces pre-send fail-closed until headroom returns. */
  private readonly redactionCapacitySaturatedByRun = new Set<string>()
  /** Resolved per-run redaction secret cap from `RunSafetyBudgets`. */
  private readonly resolvedMaxRedactedSecretsPerRun: number
  protected readonly seenGcbTokens = new Map<string, { probeClass: string; verifyUsed: boolean }>()
  /** Q4: Run-scoped SHA-256 digests of signed/opaque tokens observed in non-privileged in-scope responses (never raw tokens). */
  protected readonly ephemeralTokenDigestsByRun = new Map<
    string,
    Map<string, { origin: string; observedAt: number }>
  >()
  protected readonly transportConfig: TransportConfig
  protected readonly httpTransport: Transport
  /** Section 3.2 protocol transports (`h1` / `ws`) the exchange pipeline dispatches `wire` to. */
  protected readonly transports: TransportRegistry
  protected readonly admissionEngine: RequestAdmissionEngine
  private readonly scopeHopAdmissionEngine: RequestAdmissionEngine
  /** Per-run scope revision floor so bumping Run A's scope never invalidates Run B. */
  protected readonly latestScopeRevisionByRun = new Map<string, number>()
  protected reauthHandler?: BrokerOptions['reauth']
  protected mintIsolatedSessionHandler?: BrokerOptions['mintIsolatedSession']
  protected readonly isolatedSessions = new IsolatedSessionCache()
  /** Logins minted inside lab forks (`forkSessionKey`): their own table, so none ever evicts a live login. */
  protected readonly forkSessions = new IsolatedSessionCache(runId =>
    noteSiblingCloneCollision(this.options.storage, runId),
  )
  protected readonly forkLogins = new ForkLoginLatches()
  /** Each run's persona credentials as its first hop found them. */
  protected readonly s0Vault = new S0SessionVault()
  /** Always-on shared-persona auth custody (liveness, rotation escrow, self-brick quarantine, degraded health). */
  protected readonly authCustody = new PersonaAuthCustody()
  /** C92 M1/M4: run-scoped wire-auth HMAC keys + host JWS derivation ledger (released on `disposeRun`). */
  protected readonly wireAuthCustody = new BrokerWireAuthCustody()
  /** `(run, round, origin)` allowlist of captured non-vault token digests an anonymous caller may redeem. */
  protected readonly redeemedTokens = new RedeemedTokenAllowlist()
  /** Digests of jar credential values that left the run's redaction table (redeemed-token exclusion, `disposeRun`). */
  protected readonly retiredCredentials = new RetiredCredentialDigests()
  /** C100 M2: each run's ONE sealed wire-event log, shared by HTTP exchanges and WS conversations (`disposeRun`). */
  protected readonly wireEventLogs = new RunWireEventLogs()
  /** C91 M1/M3: WS Plane-1 credential custody, recording on the run's shared wire-event log. */
  protected readonly wsConversationCustody = new WsConversationCustody(
    this.wireAuthCustody,
    this.wireEventLogs,
  )
  protected csrfGeneration = 0

  constructor(options: BrokerOptions, defaults: BrokerCoreDefaults) {
    this.options = options
    this.runtime = options.runtime ?? liveHostRuntime
    this.reauthHandler = options.reauth
    this.mintIsolatedSessionHandler = options.mintIsolatedSession
    const safetyBudgets = resolveRunSafetyBudgets({
      ...(options.maxAssignments !== undefined ? { maxAssignments: options.maxAssignments } : {}),
      ...(options.maxRedactedSecretsPerRun !== undefined
        ? { overrides: { maxRedactedSecretsPerRun: options.maxRedactedSecretsPerRun } }
        : {}),
    })
    this.resolvedMaxRedactedSecretsPerRun = Math.max(
      1,
      Math.min(
        HARD_MAX_REDACTED_SECRETS_PER_RUN,
        safetyBudgets.maxRedactedSecretsPerRun || DEFAULT_MAX_REDACTED_SECRETS_PER_RUN,
      ),
    )
    this.transportConfig = resolveTransportConfig(defaults.env, options.transportConfig)
    this.httpTransport =
      options.transport ??
      createHttpTransport(this.transportConfig, defaults.defaultTransport, this.runtime)
    this.transports = createTransportRegistry([
      createH1Transport({ wire: this.httpTransport }),
      createWsTransport({ wire: () => this.options.wsTransport ?? defaults.defaultWsTransport }),
    ])
    this.admissionEngine = options.admissionEngine ?? defaultRequestAdmissionEngine
    this.scopeHopAdmissionEngine = new RequestAdmissionEngine({
      scopeHopValidator: (url, redirectHop) => this.validateScopeHop(url, redirectHop),
    })
  }

  getAdmissionEngine(): RequestAdmissionEngine {
    return this.admissionEngine
  }

  /** Attach or replace the broker's persona 401 re-authentication callback. */
  setReauth(reauth: BrokerOptions['reauth']): void {
    this.reauthHandler = reauth
  }

  /**
   * Bind one run's persona custody (per-persona `PersonaReauth` + the clone pool): it takes precedence over the
   * broker-wide `setReauth` handler for that run's shared persona sessions, so one run never replaces another's.
   * Returns the unbind (also released by `disposeRun`).
   */
  bindRunPersonaCustody(runId: string, binding: RunPersonaCustodyBinding): () => void {
    const key = normalizeRunKey(runId)
    this.authCustody.bindings.set(key, binding)
    return () => {
      if (this.authCustody.bindings.get(key) === binding) this.authCustody.bindings.delete(key)
    }
  }

  /** Attach or replace the broker's isolated persona session minter (non-persisted control/session isolation). */
  setMintIsolatedSession(handler: BrokerOptions['mintIsolatedSession']): void {
    this.mintIsolatedSessionHandler = handler
  }

  /**
   * C92 `persona_login`: one fresh upstream login of `personaHandle` for the isolated session a hop of `assignmentId`
   * carrying broker handle `session` to `origin` resolves (`resolveIsolatedSessionKey`), so those hops ride exactly it.
   * On a `forkDial` it signs in to that fork, under the fork's own session key and table: never a live login.
   */
  mintRoundPersonaLogin(input: {
    runId: string
    personaHandle: string
    session: string
    assignmentId: string
    origin: string
    forkDial: RuntimeForkDial | null
  }): Promise<RoundPersonaLoginOutcome> {
    const { personaHandle, session, assignmentId, origin, forkDial } = input
    const ownKey = resolveIsolatedSessionKey({ session, assignmentId }, { personaHandle })
    if (ownKey === null) return Promise.resolve({ kind: 'unisolatable' })
    const runId = this.resolveScopeRunKey({ runId: input.runId })
    const mint = this.mintIsolatedSessionHandler
    const key = { runId, personaHandle, origin }
    if (forkDial === null)
      return mintRoundPersonaLogin(this.isolatedSessions, mint, CANONICAL_LOGIN, {
        ...key,
        sessionKey: ownKey,
      })
    return mintRoundPersonaLogin(
      this.forkSessions,
      mint,
      { kind: 'fork', dial: forkDial },
      { ...key, sessionKey: forkSessionKey(forkDial.forkId, ownKey) },
    )
  }

  /** The injected kill switch (`BrokerOptions.killSwitch`), else the process-wide one; host probes gate on it too. */
  getKillSwitch(): GlobalKillSwitch {
    return this.options.killSwitch ?? globalKillSwitch
  }

  protected async withKillSwitch<T>(
    signal: AbortSignal,
    grant: Grant,
    fn: (boundSignal: AbortSignal, ks: GlobalKillSwitch) => Promise<T>,
  ): Promise<T> {
    const ks = this.getKillSwitch()
    const tenantId = grant.tenantId ?? null
    const bound = ks.bindSignal(signal, tenantId)
    try {
      return await fn(bound.signal, ks)
    } catch (err) {
      if (bound.signal.aborted && bound.signal.reason instanceof KillSwitchTrippedError) {
        throw bound.signal.reason
      }
      if (ks.isActive(tenantId)) {
        ks.assertAllowed(tenantId)
      }
      throw err
    } finally {
      bound.release()
    }
  }

  closeTransport(): void {
    const transport = this.httpTransport as Transport & { close?: () => void }
    transport.close?.()
  }

  getStorage(): SecondOrderStore | undefined {
    return this.options.storage
  }

  getRegisteredSecrets(runId?: string): NamedSecret[] {
    if (runId !== undefined) {
      const map = this.redactedSecretsByRun.get(normalizeRunKey(runId))
      return map ? [...map.values()] : []
    }
    const merged = new Map<string, NamedSecret>()
    for (const map of this.redactedSecretsByRun.values()) {
      for (const [value, secret] of map.entries()) {
        if (!merged.has(value)) merged.set(value, secret)
      }
    }
    return [...merged.values()]
  }

  /**
   * Detect two personas riding one server-side session: a second persona presenting the same value of
   * a behaviorally classified identity carrier (`IdentityCarrierSet`, never cookie names) on the same
   * origin. At most one of them is served its declared scope: only a `distinct` reading may send.
   */
  protected notePersonaSessionSharing(
    input: PersonaCookiePresentation & {
      /** The clone the presented login was drawn on (`null`: it was drawn on none). */
      readonly drawnOn: CloneLineage | null
      runId?: string | undefined
      storage?: SecondOrderStore | undefined
    },
  ): SessionShareReading {
    const runKey = normalizeRunKey(input.runId)
    let owners = this.personaSessionOwnersByRun.get(runKey)
    if (!owners) this.personaSessionOwnersByRun.set(runKey, (owners = new PersonaSessionOwners()))
    const reading = owners.note(input, input.drawnOn)
    for (const share of reading.kind === 'shared' ? reading.shares : []) {
      this.notePersonaScopeMismatch({
        origin: input.origin,
        expected: input.persona,
        observed: share.observed,
        source: `vault_session:${share.cookie}`,
        runId: runKey,
        ...(input.storage ? { storage: input.storage } : {}),
      })
    }
    return reading
  }

  /**
   * Record a transport-level persona/scope disagreement. Structured event first, then in-memory
   * diagnostics: the caller must treat the exchange as evidence-invalid (never a confirmation).
   */
  private notePersonaScopeMismatch(input: {
    origin: string
    expected: string
    observed: string
    source: string
    runId?: string
    storage?: SecondOrderStore | undefined
  }): void {
    const runKey = normalizeRunKey(input.runId)
    const key = `${input.origin}\0${input.expected}\0${input.observed}\0${input.source}`
    let seenKeys = this.personaScopeMismatchKeysByRun.get(runKey)
    if (!seenKeys) {
      seenKeys = new Set<string>()
      this.personaScopeMismatchKeysByRun.set(runKey, seenKeys)
    }
    if (seenKeys.has(key)) return
    seenKeys.add(key)
    let mismatches = this.personaScopeMismatchesByRun.get(runKey)
    if (!mismatches) {
      mismatches = []
      this.personaScopeMismatchesByRun.set(runKey, mismatches)
    }
    mismatches.push({
      origin: input.origin,
      expected: input.expected,
      observed: input.observed,
      source: input.source,
    })
    try {
      const storage = input.storage ?? this.options.storage
      storage?.event(
        input.runId && input.runId !== 'default' ? input.runId : null,
        'broker.persona_scope_mismatch',
        `Persona "${input.expected}" presented session state belonging to "${input.observed}"; the exchange is evidence-invalid.`,
        {
          origin: input.origin,
          expected: input.expected,
          observed: input.observed,
          source: input.source,
        },
      )
    } catch {
      /* telemetry is best-effort; the exchange is already flagged */
    }
  }

  private maxRedactedSecretsPerRun(): number {
    return this.resolvedMaxRedactedSecretsPerRun
  }

  protected isMutatingMethod(method: string, body?: string): boolean {
    const upper = method.toUpperCase()
    if (upper === 'GET' || upper === 'HEAD') return false
    if (upper === 'OPTIONS' && (body === undefined || body === '')) return false
    return true
  }

  private emitRedactionCapacityWarningIfNeeded(
    runKey: string,
    activeCount: number,
    cap: number,
    label: string,
    storage?: SecondOrderStore,
  ): void {
    if (cap < 5 || this.redactionCapacityWarnedByRun.has(runKey)) return
    const threshold = Math.ceil(cap * 0.8)
    if (activeCount < threshold) return
    this.redactionCapacityWarnedByRun.add(runKey)
    try {
      const store = storage ?? this.options.storage
      store?.event(
        runKey === 'default' ? null : runKey,
        'broker.redaction_capacity_warning',
        `Per-run redaction registry reached ${activeCount}/${cap} active secrets for run "${runKey}".`,
        {
          runId: runKey,
          cap,
          activeCount,
          utilizationPct: Math.round((activeCount / cap) * 100),
          label,
        },
      )
    } catch {
      /* telemetry is best-effort */
    }
  }

  private emitRedactionCapacityExceeded(
    runKey: string,
    activeCount: number,
    cap: number,
    label: string,
    phase: 'pre_send' | 'post_send' | 'post_send_mutating_saturated',
    storage?: SecondOrderStore,
  ): void {
    try {
      const store = storage ?? this.options.storage
      store?.event(
        runKey === 'default' ? null : runKey,
        'broker.redaction_capacity_exceeded',
        `Per-run redaction registry cap (${cap}) reached for run "${runKey}"; failing closed instead of evicting live secrets.`,
        {
          runId: runKey,
          cap,
          activeCount,
          label,
          phase,
          degradation: 'redaction_fail_closed',
        },
      )
    } catch {
      /* telemetry is best-effort; fail-closed error still throws */
    }
  }

  /**
   * R4-H-19: Pre-send fail-closed placement guard.
   * Rejects before any wire bytes are sent when the run's redaction registry is already saturated
   * OR when a mutating jar/auth-bound request has zero remaining redaction headroom (preventing
   * post-send `RedactionCapacityError` throws from discarding evidence of mutations already sent).
   */
  protected assertRedactionCapacityBeforeSend(
    runKey: string,
    req: BrokerHttpRequest,
    grant: Grant,
    usesRedactionRegistry: boolean,
  ): void {
    if (!usesRedactionRegistry) return
    const runSecrets = this.redactedSecretsByRun.get(runKey)
    const activeCount = runSecrets?.size ?? 0
    const cap = this.maxRedactedSecretsPerRun()
    if (activeCount < cap) {
      this.redactionCapacitySaturatedByRun.delete(runKey)
      return
    }
    const saturated = this.redactionCapacitySaturatedByRun.has(runKey)
    const mutating = this.isMutatingMethod(req.method, req.body)
    if (saturated || mutating) {
      this.emitRedactionCapacityExceeded(
        runKey,
        activeCount,
        cap,
        `pre_send:${req.method}`,
        'pre_send',
        this.options.storage ?? grant.storage,
      )
      throw new RedactionCapacityError(runKey, cap, activeCount)
    }
  }

  private ensureRunRedactionMaps(runKey: string): {
    runSecrets: Map<string, NamedSecret>
    runRefs: Map<string, { jarRefs: number; pinned: boolean }>
  } {
    let runSecrets = this.redactedSecretsByRun.get(runKey)
    if (!runSecrets) {
      runSecrets = new Map<string, NamedSecret>()
      this.redactedSecretsByRun.set(runKey, runSecrets)
    }
    let runRefs = this.redactedSecretRefsByRun.get(runKey)
    if (!runRefs) {
      runRefs = new Map<string, { jarRefs: number; pinned: boolean }>()
      this.redactedSecretRefsByRun.set(runKey, runRefs)
    }
    return { runSecrets, runRefs }
  }

  protected registerSecret(
    runId: string,
    label: string,
    value: string | undefined,
    storage?: SecondOrderStore,
  ): void {
    if (!value || value.length < 4) return
    const runKey = normalizeRunKey(runId)
    const { runSecrets, runRefs } = this.ensureRunRedactionMaps(runKey)
    if (runSecrets.has(value)) {
      const existingRef = runRefs.get(value)
      if (existingRef) existingRef.pinned = true
      else runRefs.set(value, { jarRefs: 0, pinned: true })
      return
    }
    const cap = this.maxRedactedSecretsPerRun()
    if (runSecrets.size >= cap) {
      this.emitRedactionCapacityExceeded(runKey, runSecrets.size, cap, label, 'pre_send', storage)
      throw new RedactionCapacityError(runKey, cap, runSecrets.size)
    }
    runSecrets.set(value, { placeholder: `[redacted:${label}]`, value })
    runRefs.set(value, { jarRefs: 0, pinned: true })
    this.emitRedactionCapacityWarningIfNeeded(runKey, runSecrets.size, cap, label, storage)
  }

  private releaseSecretJarRef(runId: string, value: string, retiredSecrets?: NamedSecret[]): void {
    const runKey = normalizeRunKey(runId)
    const runSecrets = this.redactedSecretsByRun.get(runKey)
    const runRefs = this.redactedSecretRefsByRun.get(runKey)
    if (!runSecrets || !runRefs) return
    const existing = runSecrets.get(value)
    if (existing && retiredSecrets) {
      retiredSecrets.push(existing)
    }
    const ref = runRefs.get(value)
    if (!ref) return
    ref.jarRefs = Math.max(0, ref.jarRefs - 1)
    if (ref.jarRefs === 0 && !ref.pinned) {
      runRefs.delete(value)
      runSecrets.delete(value)
      this.retiredCredentials.record(runKey, value, this.options.storage)
      if (runSecrets.size === 0) {
        this.redactedSecretsByRun.delete(runKey)
        this.redactedSecretRefsByRun.delete(runKey)
      }
      if (runSecrets.size < this.maxRedactedSecretsPerRun()) {
        this.redactionCapacitySaturatedByRun.delete(runKey)
      }
    }
  }

  protected releaseJarSecretSlot(
    jar: SessionJar,
    slotId: string,
    retiredSecrets?: NamedSecret[],
  ): void {
    const prev = jar.secretSlots.get(slotId)
    if (prev === undefined) return
    jar.secretSlots.delete(slotId)
    this.releaseSecretJarRef(jar.runId, prev, retiredSecrets)
  }

  protected releaseAllJarSecrets(jar: SessionJar): void {
    if (jar.secretSlots.size === 0) return
    for (const value of jar.secretSlots.values()) {
      this.releaseSecretJarRef(jar.runId, value)
    }
    jar.secretSlots.clear()
  }

  /**
   * Lifecycle-aware binding of a jar cookie / CSRF slot to `redactedSecretsByRun`.
   * Replacing an active slot releases the superseded value (unless still referenced by another
   * jar slot or pinned secret) BEFORE checking capacity, so rotating values reuse the active
   * slot cleanly. Returns `false` only when an already-sent mutating response hits genuine cap
   * saturation (recording the value in `transientSecrets` for this response's redaction and
   * tripping `redactionCapacitySaturatedByRun` so the next pre-send fails closed without
   * discarding evidence of the already-sent mutation).
   */
  protected bindJarSecretSlot(
    jar: SessionJar,
    slotId: string,
    label: string,
    value: string | undefined,
    opts: {
      storage?: SecondOrderStore | undefined
      wasMutating: boolean
      retiredSecrets: NamedSecret[]
      transientSecrets: NamedSecret[]
    },
  ): boolean {
    const prev = jar.secretSlots.get(slotId)
    if (!value || value.length < 4) {
      if (prev !== undefined) this.releaseJarSecretSlot(jar, slotId, opts.retiredSecrets)
      return true
    }
    if (prev === value) return true

    const runKey = normalizeRunKey(jar.runId)
    const cap = this.maxRedactedSecretsPerRun()
    const existingRunSecrets = this.redactedSecretsByRun.get(runKey)
    const existingRunRefs = this.redactedSecretRefsByRun.get(runKey)

    if (existingRunSecrets?.has(value)) {
      if (prev !== undefined) this.releaseJarSecretSlot(jar, slotId, opts.retiredSecrets)
      const ref = existingRunRefs?.get(value)
      if (ref) ref.jarRefs += 1
      else this.ensureRunRedactionMaps(runKey).runRefs.set(value, { jarRefs: 1, pinned: false })
      jar.secretSlots.set(slotId, value)
      return true
    }

    const prevRef = prev !== undefined ? existingRunRefs?.get(prev) : undefined
    const prevWillFree =
      prev !== undefined && Boolean(prevRef && prevRef.jarRefs <= 1 && !prevRef.pinned)
    const currentSize = existingRunSecrets?.size ?? 0
    const projectedSize = currentSize - (prevWillFree ? 1 : 0)

    if (projectedSize >= cap) {
      if (opts.wasMutating) {
        opts.transientSecrets.push({ placeholder: `[redacted:${label}]`, value })
        this.redactionCapacitySaturatedByRun.add(runKey)
        this.emitRedactionCapacityExceeded(
          runKey,
          currentSize,
          cap,
          label,
          'post_send_mutating_saturated',
          opts.storage,
        )
        return false
      }
      this.emitRedactionCapacityExceeded(runKey, currentSize, cap, label, 'post_send', opts.storage)
      throw new RedactionCapacityError(runKey, cap, currentSize)
    }

    if (prev !== undefined) {
      this.releaseJarSecretSlot(jar, slotId, opts.retiredSecrets)
    }
    const { runSecrets, runRefs } = this.ensureRunRedactionMaps(runKey)
    runSecrets.set(value, { placeholder: `[redacted:${label}]`, value })
    runRefs.set(value, { jarRefs: 1, pinned: false })
    jar.secretSlots.set(slotId, value)
    this.emitRedactionCapacityWarningIfNeeded(runKey, runSecrets.size, cap, label, opts.storage)
    return true
  }

  /**
   * Release all per-run broker state (session jars, scope revision floor, persona session
   * ownership/mismatch records, Q4 ephemeral token digests, and per-run redaction secrets).
   */
  disposeRun(runId: string): void {
    const key = normalizeRunKey(runId)
    this.purgeSessionJars({ kind: 'run', runId: runScopeKey(key) }, this.options.storage)
    this.retiredCredentials.disposeRun(key)
    this.latestScopeRevisionByRun.delete(key)
    this.personaSessionOwnersByRun.delete(key)
    this.personaScopeMismatchesByRun.delete(key)
    this.personaScopeMismatchKeysByRun.delete(key)
    this.ephemeralTokenDigestsByRun.delete(key)
    this.redactedSecretsByRun.delete(key)
    this.redactedSecretRefsByRun.delete(key)
    this.redactionCapacityWarnedByRun.delete(key)
    this.redactionCapacitySaturatedByRun.delete(key)
    this.isolatedSessions.disposeRun(key)
    this.forkSessions.disposeRun(key)
    this.forkLogins.disposeRun(key)
    this.s0Vault.disposeRun(key)
    this.authCustody.disposeRun(key)
    this.wireAuthCustody.disposeRun(key)
    this.wireEventLogs.disposeRun(key, this.options.storage)
    this.disposeAggregateBuckets(key, this.now())
  }

  /** Run custody exclusion digests (`broker-retired-credentials.ts`): registered, principal, generations, retired. */
  protected runCustodyDigests(runKey: string): Set<string> {
    const live = [
      ...this.getRegisteredSecrets(runKey),
      ...this.isolatedSessions.generationCustody(runKey),
      ...this.forkSessions.generationCustody(runKey),
    ]
    return runCustodyExclusionDigests(runKey, live, this.retiredCredentials)
  }

  protected now(): number {
    return this.runtime.wallNow()
  }

  protected health(origin: string, capacity = defaultMaxRpsPerOrigin): OriginHealth {
    let state = this.origins.get(origin)
    if (!state) {
      state = {
        errors5xx: [],
        errors429: [],
        tokens: capacity,
        lastRefill: this.now(),
        inFlight: 0,
        consecutiveOpens: 0,
        backoffMs: 0,
        probeInduced5xx: [],
      }
      this.origins.set(origin, state)
    }
    return state
  }

  protected resolveTargetClassOverride(
    grant?: Pick<Grant, 'targetClassOverride'>,
  ): TargetClass | undefined {
    return grant?.targetClassOverride ?? this.options.targetClassOverride
  }

  protected emitLoadEvent(
    event: Omit<BrokerLoadEvent, 'timestamp'>,
    storage?: SecondOrderStore,
  ): void {
    const fullEvent: BrokerLoadEvent = {
      ...event,
      timestamp: this.now(),
    }
    if (fullEvent.runId !== null)
      brokerLoadEventFeed.publish(normalizeRunKey(fullEvent.runId), fullEvent)
    try {
      this.options.onLoadEvent?.(fullEvent)
    } catch {
      /* telemetry callback is best-effort */
    }
    try {
      const store = storage ?? this.options.storage
      const detail: Record<string, unknown> = {
        origin: fullEvent.origin,
        targetClass: fullEvent.targetClass,
        ...(fullEvent.status !== undefined ? { status: fullEvent.status } : {}),
        ...(fullEvent.statusClass !== undefined ? { statusClass: fullEvent.statusClass } : {}),
        ...(fullEvent.retryAfterSec !== undefined
          ? { retryAfterSec: fullEvent.retryAfterSec }
          : {}),
        ...(fullEvent.adaptiveRps !== undefined ? { adaptiveRps: fullEvent.adaptiveRps } : {}),
        ...(fullEvent.configuredRps !== undefined
          ? { configuredRps: fullEvent.configuredRps }
          : {}),
        ...(fullEvent.consecutiveOpens !== undefined
          ? { consecutiveOpens: fullEvent.consecutiveOpens }
          : {}),
        ...(fullEvent.backoffMs !== undefined ? { backoffMs: fullEvent.backoffMs } : {}),
        ...(fullEvent.routeTemplate !== undefined
          ? { routeTemplate: fullEvent.routeTemplate }
          : {}),
        ...(fullEvent.bucketKind !== undefined ? { bucketKind: fullEvent.bucketKind } : {}),
        ...(fullEvent.bucketKey !== undefined ? { bucketKey: fullEvent.bucketKey } : {}),
        ...(fullEvent.waitMs !== undefined ? { waitMs: fullEvent.waitMs } : {}),
      }
      store?.event(fullEvent.runId, fullEvent.kind, fullEvent.reason, detail)
    } catch {
      /* telemetry persistence is best-effort */
    }
  }

  protected auditDenied(
    grant: Grant,
    origin: string,
    meta: BrokerAuditMeta,
    extraSecrets?: readonly NamedSecret[],
    runId?: string,
  ): void {
    const scopeRunKey = this.resolveScopeRunKey(runId ? { runId } : undefined, grant)
    const effectiveSecrets: NamedSecret[] = [
      ...(extraSecrets ?? []),
      ...(grant.personas ? personaSecrets(grant.personas) : []),
      ...(grant.secrets ?? []),
      ...this.getRegisteredSecrets(scopeRunKey),
    ]
    const scrub = (value: string | undefined, maxLen: number): string | undefined => {
      if (typeof value !== 'string') return undefined
      const cleaned = redact(value, effectiveSecrets)
        .replace(/[\r\n\0]+/g, ' ')
        .trim()
      if (!cleaned) return undefined
      return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned
    }
    const reason = scrub(meta.reason, 512)
    const method = scrub(meta.method, 32)
    const path = scrub(meta.path, 512)
    const persona = scrub(meta.persona, 128)
    const cleanMeta: BrokerAuditMeta = {
      reasonCode: meta.reasonCode,
      ...(reason !== undefined ? { reason } : {}),
      ...(method !== undefined ? { method } : {}),
      ...(path !== undefined ? { path } : {}),
      ...(persona !== undefined ? { persona } : {}),
    }
    grant.audit('denied', origin, undefined, cleanMeta)
  }

  private validateScopeHop(url: URL, redirectHop: boolean): AdmissionDecision {
    return this.scopeHopAdmissionEngine.admit({
      kind: 'http',
      origin: url.origin,
      method: 'GET',
      pathAndQuery: `${url.pathname}${url.search}`,
      redirectHop,
      checkCallerHeaders: false,
    })
  }
}
