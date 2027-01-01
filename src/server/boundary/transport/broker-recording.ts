/**
 * Request-broker base layer: all broker state (fields + constructor) and its per-run disposal, kill-switch
 * binding and persona-scope diagnostics. The per-run secret registry that feeds redaction lives in
 * `broker-redaction-registry.ts`, load-event publication and denial-audit scrubbing in `broker-load-audit.ts`.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { CredentialPlaces } from '../auth/credential-place.ts'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { ForkLoginLatches, type CloneLineage } from '../auth/fork-session-contracts.ts'
import { S0SessionVault } from '../auth/s0-session-vault.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import {
  CANONICAL_LOGIN,
  forkSessionKey,
  IsolatedSessionCache,
  mintRoundPersonaLogin,
  resolveIsolatedSessionKey,
  type RoundPersonaLoginOutcome,
} from '../../broker-session-isolation.ts'
import type { NamedSecret } from '../../redact.ts'
import { getPrincipalCustodyStore } from '../custody/principal.ts'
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
import { publishBrokerLoadEvent, scrubbedDenialMeta } from './broker-load-audit.ts'
import {
  isMutatingMethod,
  type JarSecretBindOptions,
  RunRedactionRegistry,
} from './broker-redaction-registry.ts'
import { PersonaAuthCustody, type RunPersonaCustodyBinding } from './persona-auth-custody.ts'
import { noteSiblingCloneCollision } from './broker-fork-session.ts'
import { PersonaSessionOwners } from './persona-session-owners.ts'
import {
  type AggregateRateBucket,
  type BrokerAuditMeta,
  type BrokerHttpRequest,
  type BrokerLoadEvent,
  DEFAULT_MAX_REDACTED_SECRETS_PER_RUN,
  HARD_MAX_REDACTED_SECRETS_PER_RUN,
  normalizeRunKey,
  type OriginHealth,
  type RouteHealth,
} from './broker-types.ts'
import { runScopeKey } from './broker-jar-scope.ts'
import type { WebsocketTransport } from './broker-ws.ts'
import { BrokerWireAuthCustody } from './wire-auth-atoms.ts'
import { AppShippedValues } from './app-shipped-values.ts'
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
  /** Per-run fail-closed redaction registry: secrets, references, jar slots, capacity (cleared on `disposeRun`). */
  private readonly redaction: RunRedactionRegistry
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
  /** Which of a persona's credentials each part of the app takes (`disposeRun`). */
  protected readonly credentialPlaces = new CredentialPlaces()
  /** C92 M1/M4: run-scoped wire-auth HMAC keys + host JWS derivation ledger (released on `disposeRun`). */
  protected readonly wireAuthCustody = new BrokerWireAuthCustody()
  /** `(run, round, origin)` allowlist of captured non-vault token digests an anonymous caller may redeem. */
  protected readonly redeemedTokens = new RedeemedTokenAllowlist()
  /** Declared persona header values the app ships to everyone in its own scripts (`disposeRun`). */
  protected readonly appShippedValues = new AppShippedValues()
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
    this.redaction = new RunRedactionRegistry({
      maxRedactedSecretsPerRun: Math.max(
        1,
        Math.min(
          HARD_MAX_REDACTED_SECRETS_PER_RUN,
          safetyBudgets.maxRedactedSecretsPerRun || DEFAULT_MAX_REDACTED_SECRETS_PER_RUN,
        ),
      ),
      options,
      retiredCredentials: this.retiredCredentials,
    })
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
   * `round` is the session of the proof round whose script asked for it.
   */
  mintRoundPersonaLogin(input: {
    runId: string
    personaHandle: string
    session: string
    assignmentId: string
    origin: string
    forkDial: RuntimeForkDial | null
    round: string
    /** The round's own: it stops waiting for the login with it. */
    signal: AbortSignal
  }): Promise<RoundPersonaLoginOutcome> {
    const { personaHandle, session, assignmentId, origin, forkDial, signal } = input
    const ownKey = resolveIsolatedSessionKey({ session, assignmentId }, { personaHandle })
    if (ownKey === null) return Promise.resolve({ kind: 'unisolatable' })
    const runId = this.resolveScopeRunKey({ runId: input.runId })
    const mint = this.mintIsolatedSessionHandler
    const askedBy = { kind: 'round', runId: input.runId, session: input.round } as const
    const key = { runId, personaHandle, origin, askedBy }
    if (forkDial === null)
      return mintRoundPersonaLogin(
        this.isolatedSessions,
        mint,
        CANONICAL_LOGIN,
        { ...key, sessionKey: ownKey },
        signal,
      )
    return mintRoundPersonaLogin(
      this.forkSessions,
      mint,
      { kind: 'fork', dial: forkDial },
      { ...key, sessionKey: forkSessionKey(forkDial.forkId, ownKey) },
      signal,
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

  /** Per-run lifecycle reference counts (`jarRefs` + `pinned`) for registered redaction secrets. */
  protected get redactedSecretRefsByRun(): RunRedactionRegistry['redactedSecretRefsByRun'] {
    return this.redaction.redactedSecretRefsByRun
  }

  getRegisteredSecrets(runId?: string): NamedSecret[] {
    return this.redaction.getRegisteredSecrets(runId)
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

  protected isMutatingMethod(method: string, body?: string): boolean {
    return isMutatingMethod(method, body)
  }

  /** R4-H-19: pre-send fail-closed placement guard (`RunRedactionRegistry.assertRedactionCapacityBeforeSend`). */
  protected assertRedactionCapacityBeforeSend(
    runKey: string,
    req: BrokerHttpRequest,
    grant: Grant,
    usesRedactionRegistry: boolean,
  ): void {
    this.redaction.assertRedactionCapacityBeforeSend(runKey, req, grant, usesRedactionRegistry)
  }

  protected registerSecret(
    runId: string,
    label: string,
    value: string | undefined,
    storage?: SecondOrderStore,
  ): void {
    this.redaction.registerSecret(runId, label, value, storage)
  }

  protected releaseJarSecretSlot(
    jar: SessionJar,
    slotId: string,
    retiredSecrets?: NamedSecret[],
  ): void {
    this.redaction.releaseJarSecretSlot(jar, slotId, retiredSecrets)
  }

  protected releaseAllJarSecrets(jar: SessionJar): void {
    this.redaction.releaseAllJarSecrets(jar)
  }

  /** Bind a jar cookie / CSRF slot to the run's redaction registry (`RunRedactionRegistry.bindJarSecretSlot`). */
  protected bindJarSecretSlot(
    jar: SessionJar,
    slotId: string,
    label: string,
    value: string | undefined,
    opts: JarSecretBindOptions,
  ): boolean {
    return this.redaction.bindJarSecretSlot(jar, slotId, label, value, opts)
  }

  /**
   * Release all per-run broker state (session jars, scope revision floor, persona session
   * ownership/mismatch records, Q4 ephemeral token digests, and per-run redaction secrets).
   */
  disposeRun(runId: string): void {
    const key = normalizeRunKey(runId)
    this.purgeSessionJars({ kind: 'run', runId: runScopeKey(key) }, this.options.storage)
    this.retiredCredentials.disposeRun(key)
    this.appShippedValues.disposeRun(key)
    this.latestScopeRevisionByRun.delete(key)
    this.personaSessionOwnersByRun.delete(key)
    this.personaScopeMismatchesByRun.delete(key)
    this.personaScopeMismatchKeysByRun.delete(key)
    this.ephemeralTokenDigestsByRun.delete(key)
    this.redaction.disposeRun(key)
    this.isolatedSessions.disposeRun(key)
    this.forkSessions.disposeRun(key)
    this.forkLogins.disposeRun(key)
    this.s0Vault.disposeRun(key)
    this.authCustody.disposeRun(key)
    this.credentialPlaces.disposeRun(key)
    this.wireAuthCustody.disposeRun(key)
    this.wireEventLogs.disposeRun(key, this.options.storage)
    this.disposeAggregateBuckets(key, this.now())
  }

  /** Run custody exclusion digests (`broker-retired-credentials.ts`): registered, principal, generations, retired. */
  /** Every persona secret the run custodies or custodied: principal custody history and isolated login generations. */
  protected personaCustodySecrets(runKey: string): NamedSecret[] {
    return [
      ...(getPrincipalCustodyStore(runKey)?.scrubDescriptors() ?? []),
      ...this.isolatedSessions.generationCustody(runKey),
      ...this.forkSessions.generationCustody(runKey),
    ]
  }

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
        answered: false,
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
    publishBrokerLoadEvent(this.options, { ...event, timestamp: this.now() }, storage)
  }

  protected auditDenied(
    grant: Grant,
    origin: string,
    meta: BrokerAuditMeta,
    extraSecrets?: readonly NamedSecret[],
    runId?: string,
  ): void {
    const scopeRunKey = this.resolveScopeRunKey(runId ? { runId } : undefined, grant)
    const cleanMeta = scrubbedDenialMeta(grant, meta, {
      request: extraSecrets,
      registered: this.getRegisteredSecrets(scopeRunKey),
    })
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
