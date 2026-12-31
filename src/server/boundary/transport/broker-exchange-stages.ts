/**
 * Request-broker exchange-stage layer: the mutable per-exchange hop state and the stage steps the
 * HTTP exchange hooks use (slot lease, response observation, session refresh, session-end tripwire).
 * Jar + CSRF capture and the redacted result projection live in `./broker-exchange-projection.ts`.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { egressUniverseOf, exchangeUniverseIdOf } from '../../core/ids/exchange-universe.ts'
import type { HostExchangeKind } from '../../core/ids/host-exchange-kind.ts'
import { type CanonicalOrigin, requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { personaSessionKeeperKey } from '../../broker-session-isolation.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import { classifyTargetClass } from '../../target-load-policy.ts'
import { classifyBrokerSession } from './broker-session-liveness.ts'
import {
  personaLoginKey,
  SESSION_END_TRIPPED,
  SessionEndTripwire,
  type SessionEndObservation,
  SUPERSEDED_JAR,
} from './broker-session-generations.ts'
import type { CustodyExchange, RunPersonaCustodyBinding } from './persona-auth-custody-types.ts'
import { type CustodyHost, readFirstHop } from './persona-custody-host.ts'
import type { PersonaPoolRotation } from '../auth/persona-auth-types.ts'
import { sessionCookieEffect } from './persona-death-attribution.ts'
import { deriveVaultSessionLifecycleRoutes } from '../auth/vault-auth-custody-facts.ts'
import type { AuthCustodyRoute } from '../../core/http/auth-custody-facts.ts'
import { sessionEndRouteOf, sessionEndWireOf } from '../../core/http/session-end-wire.ts'
import type { SessionExpirySignal } from '../auth/session-liveness.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-auth-custody.ts'
import { withheldPersonaHeaders } from './broker-document-navigation.ts'
import { vaultCarried } from './persona-caller-carrier.ts'
import { forkRideOf } from './broker-token-alone.ts'
import type { EgressPlane } from '../../core/ports/egress-judge.ts'
import { brokerDialOf } from './live-egress-judge.ts'
import { isDeclaredHop } from './persona-session-window.ts'
import { sharedPrincipalAddressedAmong } from './persona-principal-vetoes.ts'
import {
  type PersonaSessionSentinel,
  runPersonaSessionSentinel,
} from './persona-session-sentinel.ts'
import {
  forkPageAnswer,
  type ForkPageAnswer,
  type ForkPageReads,
  runForkSessionSentinel,
  signedInPageOf,
} from './broker-fork-session.ts'
import { assertForkHopIsolated } from './broker-contracts.ts'
import { PersonaSessionKeeper } from '../auth/session-liveness.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { ExchangeCtx, WireRequest } from './spi.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { ExchangeWireDeadline } from './broker-wire-deadline.ts'
import { observed, preferredPinnedAddress } from './broker-helpers.ts'
import { parseCookieHeaderPairs } from './broker-jar.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  normalizeHeaders,
  normalizeRunKey,
  type PublicAddress,
  routeCircuitKey,
  routeScopeForHop,
} from './broker-types.ts'
import {
  capturedBodyText,
  readCompleteBrokerBody,
  type CapturedResponseBody,
} from './broker-response-custody.ts'
import type { Grant, RequestBroker } from './broker.ts'
import { ExchangeJarLineage } from './broker-jar-incarnation.ts'

export { SOFT200_RPC_REAUTH_CHECKED_EVENT } from './persona-session-sentinel.ts'
export { projectRequestBody } from './broker-wire-custody.ts'

import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import { BrokerExchangeProjectionBase } from './broker-exchange-projection.ts'
import {
  type HostExchangeSink,
  type IdentityBaselineInput,
  IdentityBaselines,
} from './broker-identity-baseline.ts'
import {
  type CompanionProofHop,
  type CompanionProofInput,
  hasOpenCompanion,
  identityReadRequest,
  isUnnamedAnswer,
  type PlannedHop,
  type ProofCookie,
  RENEWAL_PROOF_FAILED_EVENT,
  ridesOwnSession,
  type RenewalProofInput,
  settleCompanionRenewal,
  settleUnprovenRenewal,
} from './broker-renewal-proof.ts'
import { mergeHopCookies, type VaultCookieCredential } from './broker-hop-cookie-merge.ts'
import { SHARED_LOGIN } from './broker-credential-place.ts'
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import type { SessionJar } from './broker-jar-types.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import { headerCI } from '../../core/http/header-read.ts'

export type {
  ExchangeHopState,
  HopCookieBinding,
  VaultHeaderNames,
} from './broker-exchange-hop-custody.ts'

/** The expiry a dead jar generation reads as (`SessionEndTripwire`): the persona re-auths and the hop retries once. */
const SESSION_END_EXPIRY: SessionExpirySignal = Object.freeze({
  expired: true,
  reason: 'session_end_wire',
})

/** Exchange-stage layer of `RequestBroker` (shared hop steps + session recovery). */
export abstract class BrokerExchangeStagesBase extends BrokerExchangeProjectionBase {
  /**
   * Route-scope, target-class and run telemetry for the hop, then the admission-bounded slot lease
   * (`ctx.hop.release`). The wire deadline restarts after admission. Returns the pinned address and its dial ticket.
   */
  protected async leaseExchangeSlot(
    s: ExchangeHopState,
    ctx: ExchangeCtx,
    req: BrokerHttpRequest,
    grant: Grant,
    lease: {
      method: BrokerHttpRequest['method']
      /** The hop's own caller body (before host CSRF binding; a 301-303 rewrite to GET drops it). */
      body: string | Buffer | undefined
      signal: AbortSignal
      /** The caller's `executePreparedHttp` concurrency option. */
      slot: Pick<Parameters<RequestBroker['executePreparedHttp']>[4], 'bypassConcurrency'>
      plane: EgressPlane
      /** The hop's broker-injected CSRF header (excluded from the jar-lineage context digest). */
      injectedCsrfHeaderName: string | undefined
    },
  ): Promise<Pick<WireRequest, 'address' | 'admitted'>> {
    s.hopRouteTemplate = routeScopeForHop(lease.method, s.url.pathname, s.outboundHeaders)
    const chosenAddress = preferredPinnedAddress(s.addresses)
    const targetClassOverride = this.resolveTargetClassOverride(grant)
    s.hopTargetClass = classifyTargetClass(s.url.origin, {
      allowLocalLab: s.localLab,
      ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
    })
    const scopeRunKey = this.resolveScopeRunKey(req, grant)
    s.telemetryRunId = scopeRunKey === 'default' ? null : scopeRunKey
    const personaHandle = s.includePersona ? (s.personaHandle ?? null) : null
    const isolatedKey = s.effectivePersona.isolatedKey
    assertForkHopIsolated(req.forkDial ?? null, s.jar?.assignmentKey ?? null)
    // A persona hop on a live run-isolated round login holds its lease (released with its jar); a fork login holds none.
    if (personaHandle !== null && isolatedKey !== null && req.forkDial === undefined)
      s.personaLease ??= this.authCustody.leases.acquire({
        ...{ runKey: scopeRunKey, lane: req.lane ?? 'prove', handle: personaHandle },
        ...{ assignmentId: req.assignmentId?.trim() ?? '', roundKey: req.session?.trim() ?? '' },
        ...{ origin: s.initialOrigin, isolatedKey },
      })
    // Read off the hop's own dial, never off `req.forkDial`: a redirect may leave the fork for a live origin.
    const forkDial = req.forkDial ?? null
    const dial = brokerDialOf({ url: s.url, address: chosenAddress, forkDial })
    const admitted = await this.askBeforeWire(
      {
        ...{ req, grant, runKey: scopeRunKey, plane: lease.plane, dial },
        ...{ handle: personaHandle, isolated: isolatedKey !== null, headers: s.outboundHeaders },
        call: { method: lease.method, url: s.url },
      },
      [],
      lease.signal,
    )
    // Before the quiesce lease: a request waiting for its turn must not hold a lease an earlier one still needs.
    await req.slotTurn?.before
    const quiesce = await this.enterOriginQuiesceHop(req, grant, s, lease.method, lease.signal)
    const waited = (s.quiesceStamp?.lockWaitMs ?? 0) + quiesce.stamp.lockWaitMs
    s.quiesceStamp = { ...quiesce.stamp, lockWaitMs: waited }
    if (!s.quiesceAdmitted) {
      s.quiesceAdmitted = true
      req.onQuiesceAdmitted?.(personaHandle) // before slot admission and the wire write (a conservative, earlier mark)
    }
    const { origin } = s.url
    const admissionLane = this.forkAdmission.laneOf(scopeRunKey, { origin, forkDial })
    s.admissionLane = admissionLane
    const admit = () =>
      this.acquireSlot(
        s.url.origin,
        () => resolveGrantMaxRps(grant, s.maxRps || s.defaultRps),
        s.deadline,
        lease.slot.bypassConcurrency,
        s.hopRouteTemplate,
        s.localLab,
        scopeRunKey,
        {
          resolvedIp: chosenAddress.address,
          targetClassOverride,
          storage: grant.storage,
          admissionBudgetMs: s.timeoutMs,
          rawRateLimitProbe: req.rawRateLimitProbe === true,
          lane: admissionLane,
        },
      )
    const slotRelease = await this.admitWithinBudget(
      origin,
      admissionLane,
      lease.signal,
      s.deadline,
      admit,
    ).catch((err: unknown) => {
      quiesce.release()
      throw err
    })
    req.slotTurn?.taken()
    ctx.hop.release = () => (slotRelease(), quiesce.release())
    this.stampHopJarLineage(s, ctx, req, grant, lease.injectedCsrfHeaderName)
    s.signal ??= lease.signal
    s.deadline = s.wireDeadline.arm(lease.signal, s.timeoutMs) // wire clock starts after admission
    return { address: chosenAddress, admitted }
  }

  /** The identity questions of every live run (`broker-identity-baseline.ts`). */
  private readonly identityBaselines = new IdentityBaselines(this.runtime)
  /** Run -> where its host-made identity reads are stored (`bindRunHostExchanges`). */
  private readonly hostExchangeSinks = new Map<string, HostExchangeSink>()

  /** Store every identity read the host sends for run `runId` through `sink`, until the run is disposed. */
  bindRunHostExchanges(runId: string, sink: HostExchangeSink): void {
    this.hostExchangeSinks.set(normalizeRunKey(runId), sink)
  }

  /** The stored id of one host-made read; `null`: nothing stores this run's exchanges. */
  private recordHostExchange(
    exchangeKind: HostExchangeKind,
    req: BrokerHttpRequest,
    grant: Grant,
    exchange: BrokerExchangeResult,
  ): string | null {
    const sink = this.hostExchangeSinks.get(this.resolveScopeRunKey(req, grant))
    if (sink === undefined) return null
    const attribution = {
      ...{ exchangeKind, forkId: exchangeUniverseIdOf(egressUniverseOf(req.forkDial)) },
      ...(req.assignmentId !== undefined ? { workerId: req.assignmentId } : {}),
    }
    return sink({ exchange, secrets: this.collectRequestSecrets(req, grant), attribution })
  }

  protected runEventOf(runKey: string, grant: Grant): CustodyHost['event'] {
    return (kind, message, detail) =>
      (this.options.storage ?? grant.storage)?.event(
        runKey === 'default' ? null : runKey,
        kind,
        message,
        detail,
      )
  }

  /** One host-made identity read and its whole body before redaction (`null`: the broker did not keep all of it). */
  protected async askAsHost(
    read: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
    options: Omit<Parameters<RequestBroker['executePreparedHttp']>[4], 'bypassConcurrency'>,
  ): Promise<{ readonly res: BrokerExchangeResult; readonly body: string | null }> {
    const got: { body: CapturedResponseBody | null } = { body: null }
    const res = await this.executePreparedHttp(
      null,
      { ...read, onRawResponse: raw => (got.body = readCompleteBrokerBody(raw)) },
      grant,
      signal,
      { bypassConcurrency: true, reauthAttempted: true, ...options },
    )
    return { res, body: got.body?.kind === 'complete' ? got.body.text : null }
  }

  /**
   * Before the first persona hop of a run on an origin gets its jar, ask the app once who each caller is
   * (`IdentityBaselines`). A lab fork, a host probe and a hop that alters its session never start or wait for it.
   */
  protected async ensureIdentityBaseline(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
  ): Promise<void> {
    const { personas } = grant
    if (s.personaHandle === undefined || req.forkDial !== undefined || !ridesOwnSession(req)) return
    if (req.probeClass === PERSONA_LIVENESS_PROBE_CLASS || personas === undefined) return
    const runKey = this.resolveScopeRunKey(req, grant)
    if (runKey === 'default') return
    const x = { origin: s.initialOrigin, personas, from: req }
    const event = this.runEventOf(runKey, grant)
    const inputOf = (signal: AbortSignal): IdentityBaselineInput => ({
      ...x,
      ask: async read => {
        const { res, body } = await this.askAsHost(read, grant, signal, { identityBaseline: true })
        this.recordHostExchange('host_identity_read', read, grant, res)
        return { status: res.status, body, exchange: res }
      },
      releaseVisitorJar: session => void this.releaseRoundSessionJar(runKey, session),
      note: (pathAndQuery, reader, answer) =>
        this.authCustody.identityReads.note(
          { runKey, origin: x.origin, pathAndQuery },
          reader,
          answer,
          { event },
        ),
      settlePersona: async (persona, page) => {
        const personaHeaders = buildPersonaHeader(persona, x.origin)
        const jar = this.getOrCreateSessionJar(page, grant)
        if (!jar || !personaHeaders) return
        const { handle: personaHandle } = persona
        const ride = { jar, personaHandle, personaHeaders, persona, login: SHARED_LOGIN }
        await this.settleRenewals({ ...ride, origin: x.origin, signal }, page, grant, true)
      },
      event,
    })
    await this.identityBaselines.ensure(runKey, x, inputOf, s.signal ?? s.deadline)
  }

  /** Identity reads in flight, by jar: hops of one jar wait for the one read (`proveHopRenewal`). */
  private readonly renewalProofs = new Map<string, Promise<void>>()

  /**
   * Before a persona hop rides a session cookie a refused read minted, ask the app whose it is
   * (`settleUnprovenRenewal`); before one rides a renewed cookie beside vault cookies that never change, ask it which of
   * them sign the persona in (`settleCompanionRenewal`). A lab fork, a host probe, a cross-site hop and a frozen jar,
   * which keeps no cookie the read renews, ask only the first.
   */
  protected async proveHopRenewal(
    s: ExchangeHopState,
    req: BrokerHttpRequest & JarIsolationScope,
    grant: Grant,
  ): Promise<void> {
    const { jar, personaHandle, personaHeaders } = s
    if (!jar || !personaHandle || !personaHeaders || !ridesOwnSession(req)) return
    const asksCompanion =
      req.forkDial === undefined &&
      req.hostCrossSite === undefined &&
      req.probeClass !== PERSONA_LIVENESS_PROBE_CLASS &&
      sessionScopeOf(req.session)?.kind !== 'frozen_jar'
    const persona = grant.personas?.get(personaHandle)
    const ride = { jar, personaHandle, personaHeaders, persona, login: s.effectivePersona }
    const signal = s.signal ?? s.deadline
    await this.settleRenewals(
      { ...ride, origin: s.initialOrigin, signal },
      req,
      grant,
      asksCompanion,
    )
  }

  /** Ask what `ride`'s jar leaves open before `req`. A read that fails is reported and settles nothing. */
  private async settleRenewals(
    ride: Pick<VaultCookieCredential, 'persona' | 'login'> & {
      readonly jar: SessionJar
      readonly personaHandle: string
      readonly personaHeaders: Readonly<Record<string, string>>
      readonly origin: CanonicalOrigin
      readonly signal: AbortSignal
    },
    req: BrokerHttpRequest & JarIsolationScope,
    grant: Grant,
    asksCompanion: boolean,
  ): Promise<void> {
    const { jar, personaHandle, personaHeaders, persona, login, origin } = ride
    const runKey = this.resolveScopeRunKey(req, grant)
    const store = { personaHandle, jarId: jar.jarKey, origin }
    const ledger = this.wireAuthCustody.renewed(runKey)
    const event = this.runEventOf(runKey, grant)
    const hmac = (value: string) => this.wireAuthCustody.bind(runKey, value.trim())
    const plan = (pathAndQuery: string): PlannedHop => {
      const merged = mergeHopCookies({
        ...{ personaCookieRaw: headerCI(personaHeaders, 'cookie'), persona, login },
        ...{ url: new URL(pathAndQuery, origin), isCrossSiteHop: false, activeMethod: 'GET' },
        jarCookies: [...jar.cookies.values()],
        jarVaultRefreshedAtMs: jar.vaultRefreshedAt ?? 0,
      })
      const { mergedCookies, jarCookieNames } = merged.binding
      const hop = {
        ...{ ...store, altered: false, vaultCookieScopes: merged.vaultCookieScopes },
        vaultCookies: new Map([...merged.vaultCookies].map(([k, v]) => [k, hmac(v)])),
        ...{ jarCookieNames: new Set(jarCookieNames), heldCookieNames: new Set<string>() },
      }
      const atoms = [...mergedCookies].map(
        ([name, value]) => ({ carrier: 'cookie', name, valueHmac: hmac(value) }) as const,
      )
      return { hop, atoms }
    }
    const ask = async (
      pathAndQuery: string,
      only: readonly ProofCookie[],
      companionProof?: CompanionProofHop,
    ) => {
      const isSteady = companionProof?.rides === 'steady'
      const read: BrokerHttpRequest = {
        ...identityReadRequest(req, { origin, pathAndQuery }),
        ...(isSteady ? { discardResponseCookies: true } : {}),
      }
      const { res, body } = await this.askAsHost(read, grant, ride.signal, {
        ...{ renewalProof: true, renewalProofOnlyCookies: only, credentialPlace: 'cookie' },
        ...(companionProof ? { companionProof } : {}),
      })
      const kind = isSteady ? 'host_identity_read' : 'host_renewal_proof'
      const exchangeId = this.recordHostExchange(kind, read, grant, res)
      const atoms = res.wireAuth?.wireCredentialAtoms ?? []
      const minted = new Map(
        (res.wireAuth?.setCookieTransitions ?? []).flatMap(t =>
          t.kind === 'minted' ? [[t.name, t.valueHmac] as const] : [],
        ),
      )
      return { status: res.status, body, atoms, exchangeId, minted }
    }
    const reads = this.authCustody.identityReads
    const wouldSend: RenewalProofInput['wouldSend'] = path =>
      new Map(plan(path).atoms.map(a => [a.name, a.valueHmac]))
    const unproven: RenewalProofInput = { runKey, store, ledger, reads, wouldSend, ask, event }
    const companion: CompanionProofInput = {
      ...{ runKey, store, ledger, reads, plan, askCompanion: ask, event },
    }
    // Beside a vault token the renewed cookie may be a mere preference, so such a login is never asked about.
    const cookiesAlone = Object.keys(personaHeaders).every(k => k.toLowerCase() === 'cookie')
    const mayAskCompanion = asksCompanion && cookiesAlone
    const isOpen =
      ledger.unprovenOn(store) !== null ||
      (mayAskCompanion && hasOpenCompanion(companion, req.pathAndQuery))
    if (!isOpen) return
    const inFlight = this.renewalProofs.get(jar.jarKey)
    if (inFlight !== undefined) return inFlight
    const proof = settleUnprovenRenewal(unproven)
      .then(() =>
        mayAskCompanion ? settleCompanionRenewal(companion, req.pathAndQuery) : undefined,
      )
      .catch((err: unknown) => {
        event(
          RENEWAL_PROOF_FAILED_EVENT,
          'The identity read of a renewed session cookie failed; the cookie stays unattested.',
          { persona: personaHandle, errorClass: err instanceof Error ? err.name : typeof err },
        )
      })
      .finally(() => this.renewalProofs.delete(jar.jarKey))
    this.renewalProofs.set(jar.jarKey, proof)
    return proof
  }

  /** Audit the observed status, feed the origin/route breaker, and project the public observation. */
  protected observeExchangeResponse(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
  ): void {
    grant.audit('observed', s.url.origin, s.response.status)
    // Plain 500/501 (incl. Server Action exceptions) are exempt inside `recordStatus` (`isApplicationErrorStatus`).
    this.recordStatus(s.url.origin, s.response.status, grant.audit, {
      routeTemplate: s.hopRouteTemplate,
      headers: s.response.headers,
      configuredRps: resolveGrantMaxRps(grant, s.maxRps || s.defaultRps),
      probeClass: req.probeClass,
      rawRateLimitProbe: req.rawRateLimitProbe === true,
      runId: s.telemetryRunId,
      targetClass: s.hopTargetClass,
      storage: grant.storage,
      lane: s.admissionLane,
    })

    const requestOriginHeader = s.cleanHeaders.origin
    s.obs = observed(
      s.initialOrigin,
      s.url,
      s.response,
      this.options.source ?? 'public response',
      requestOriginHeader,
    )
  }

  /** Run-wide persona session health + single-flight refresh (lazily created per broker). */
  private personaKeeper: PersonaSessionKeeper | undefined

  protected personaSessionKeeper(): PersonaSessionKeeper {
    this.personaKeeper ??= new PersonaSessionKeeper()
    return this.personaKeeper
  }

  /** Run-scoped session-end tripwire: dead jar generations + wire-attested session-end routes. */
  private readonly sessionEnds = new SessionEndTripwire()

  /** Also syncs the run's shared-session state to every pool renewal, whoever asked for it (the timer included). */
  override bindRunPersonaCustody(runId: string, binding: RunPersonaCustodyBinding): () => void {
    const runKey = normalizeRunKey(runId)
    const unbind = super.bindRunPersonaCustody(runId, binding)
    const unobserve = binding.pool.observeRotations(
      runKey === 'default' ? undefined : runKey,
      rotation => {
        if (this.authCustody.bindings.get(runKey) === binding)
          this.syncPoolRotation(runKey, rotation)
      },
    )
    return () => {
      unobserve()
      unbind()
    }
  }

  /** ONE pool renewal: custody heals, the dead jar generation ends, and the jars drop the replaced login's cookies. */
  private syncPoolRotation(runKey: string, rotation: PersonaPoolRotation): void {
    const { handle, generation, session, trigger } = rotation
    const personaKey = personaSessionKeeperKey(runKey, handle, null)
    const event: CustodyHost['event'] = (kind, message, detail) => {
      this.personaAuthTally.noteCustodyEvent(runKey, kind, detail)
      this.options.storage?.event(runKey === 'default' ? null : runKey, kind, message, detail)
    }
    const jars = this.clearRotatedPersonaJars(runKey, handle, session)
    this.sessionEnds.heal(runKey, personaLoginKey(personaKey, null), this.now())
    const now = () => this.now()
    this.authCustody.noteRotated({ runKey, handle, personaKey }, generation, { event, now })
    event(
      'broker.persona_auth.pool_rotation_synced',
      `Persona "${handle}" credential rotated to generation ${generation}; custody and session jars synced.`,
      {
        ...{ persona: handle, generation, jars },
        cause: trigger.kind === 'expiry' ? 'expiry' : trigger.reason,
      },
    )
  }

  /** Per-run cleanup also releases the run's persona-keeper entries (the broker outlives runs). */
  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.identityBaselines.disposeRun(normalizeRunKey(runId))
    this.hostExchangeSinks.delete(normalizeRunKey(runId))
    this.personaKeeper?.disposeRun(normalizeRunKey(runId))
    this.lineageRegistry.disposeRun(normalizeRunKey(runId))
    this.sessionEnds.disposeRun(normalizeRunKey(runId))
  }

  /**
   * A session-ending (temporal-revocation) proof round of `runId` opened: until the returned (idempotent) release, every
   * state-changing hop of the run naming one of `sharedHandles`' attested own principal ids is refused before the wire
   * (`sessionEndingSharedPrincipalDenial`), whatever transport carries it.
   */
  openSessionEndingRound(runId: string, sharedHandles: ReadonlySet<string>): () => void {
    return this.authCustody.leases.openSessionEndingRound(normalizeRunKey(runId), sharedHandles)
  }

  /** Whether `pathname` names one of `sharedHandles`' attested own principal ids in run `runId` (read-only). */
  addressesSharedPrincipal(
    runId: string,
    pathname: string,
    sharedHandles: ReadonlySet<string>,
  ): boolean {
    const runKey = normalizeRunKey(runId)
    return sharedPrincipalAddressedAmong(this.authCustody, runKey, pathname, sharedHandles)
  }

  /** Round end also releases every persona round lease and the egress judge of that round session label. */
  override releaseRoundSessionJar(runId: string, session: string): number {
    this.authCustody.leases.release(normalizeRunKey(runId), session.trim())
    this.authCustody.liveEgress.releaseRound(normalizeRunKey(runId), session.trim())
    return super.releaseRoundSessionJar(runId, session)
  }

  /** Recover an expired persona session, then say what the hop's login stood for (`PersonaSessionWindows`). */
  protected async refreshExchangePersona(
    ctx: ExchangeCtx,
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    reauthAttempted: boolean | undefined,
  ): ReturnType<BrokerExchangeStagesBase['recoverExchangePersona']> {
    const windows = this.authCustody.sessionWindows
    const answeredAt = windows.tick()
    s.custodyExchange = null
    s.sessionVerifiedAlive = false
    s.readsSignedOut = false
    const settled = await this.recoverExchangePersona(
      ...([ctx, s, req, grant, reauthAttempted, answeredAt] as const),
    )
    // The check page still serves the session: nobody retries on that.
    const recovery = settled?.kind === 'session_lives' ? null : settled
    if (!s.includePersona || !s.personaHandle) return recovery
    const runKey = this.resolveScopeRunKey(req, grant)
    const { recoveryKey } = s.effectivePersona
    const personaKey = personaSessionKeeperKey(runKey, s.personaHandle, recoveryKey)
    const session = { personaKey, origin: s.url.origin }
    windows.settle(s, req, session, answeredAt)
    s.sessionVerifiedAlive =
      s.sessionStanding === 'open' &&
      req.forkDial === undefined &&
      windows.wasVerifiedAliveAfter(session, s.sessionSentAt)
    return recovery
  }

  /** Always-on persona session sentinel + session-expiry auto-refresh (`runPersonaSessionSentinel`). */
  protected async recoverExchangePersona(
    ctx: ExchangeCtx,
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    reauthAttempted: boolean | undefined,
    answeredAt: number,
  ): Promise<Awaited<ReturnType<RequestBroker['refreshPersonaHeadersForRetry']>> | null> {
    const { personaHandle } = s,
      wire = ctx.hop.wire
    if (!s.includePersona || !personaHandle || s.deadline.aborted) return null
    if (!wire || wire.protocol === 'ws') return null
    // Asked with some of its cookies left out, the app's refusal says nothing of the persona's session.
    if (isUnnamedAnswer(s.companionProof, s.response)) return null
    const { status } = s.response
    // The app may have refused whoever sends no session: the cookie that stayed out may be the one that signs in.
    if (s.loginRide === 'cookies_in_part' && status >= 400 && status < 500) s.sessionDoubt = true
    const runKey = this.resolveScopeRunKey(req, grant)
    const isolatedKey = s.effectivePersona.recoveryKey
    const persona = grant.personas?.get(personaHandle)
    const method = ctx.hop.method ?? req.method
    const read = classifyBrokerSession(wire, s.response, method, persona)
    const handler = isolatedKey ? this.mintIsolatedSessionHandler : this.reauthHandler
    const exchange = {
      ...{
        runKey,
        handle: personaHandle,
        persona,
        origin: s.url.origin,
        method,
        startedAt: s.started,
        servedGeneration: s.prepared.servedGeneration,
      },
      personaKey: personaSessionKeeperKey(runKey, personaHandle, isolatedKey),
      pathAndQuery: `${s.url.pathname}${s.url.search}`,
      template: routeCircuitKey(requireCanonicalOrigin(s.url.origin), s.hopRouteTemplate),
      mutating: this.isMutatingMethod(method, req.body),
      status,
      wireCookies: {
        sent: parseCookieHeaderPairs(normalizeHeaders(s.outboundHeaders).cookie ?? ''),
        jarAdopts: s.jar !== undefined,
      },
      callerAuthHeaders: s.wireCredentialProvenance.callerAuthHeaderNames,
      withheldAuthHeaders: withheldPersonaHeaders(req, s.effectivePersona.personaHeaders),
      declared: isDeclaredHop(req),
    }
    s.custodyExchange = exchange
    const { sessionWindows, identityReads: reads } = this.authCustody
    const answered = { s, req, x: exchange, isExpired: read.expired, reads }
    if (ctx.hop.index === 0) sessionWindows.noteAnswer(answered, s.sessionSentAt)
    if (!read.expired) sessionWindows.noteServed(answered, answeredAt)
    // Session-end tripwire: a dead / superseded jar is never evidence. A dead one re-auths when a re-login exists; the
    // killing hop itself re-auths + retries only when its answer is an expiry too (never replays a 200 session end).
    // A mutating dead-jar hop whose answer is not an expiry may have been applied: it stays non-evidence and is never
    // forced into a re-auth + replay (a write is sent once); a later non-mutating hop heals the dead generation.
    // The tag precedes every return: a dead jar's 302 / 403 / 404 / 5xx is no refusal, whether or not a re-auth heals it.
    const shared = isolatedKey === null
    // The probe asks the live target with the shared session: it says nothing about a fork or an isolated login, and a
    // probe, a retry or a request that opted out of recovery is never probed for.
    const settlesRedirect =
      shared &&
      !s.signal?.aborted &&
      req.forkDial === undefined &&
      req.probeClass !== PERSONA_LIVENESS_PROBE_CLASS &&
      !reauthAttempted &&
      !req.authMutation &&
      req.disableAutoReauth !== true &&
      req.allowSessionDestructive !== true
    const custodyHost = this.brokerCustodyHost(req, grant, personaHandle, s.signal, s.deadline)
    const classified = settlesRedirect
      ? await this.authCustody.settleRedirect(exchange, read, custodyHost)
      : read
    const loginKey = personaLoginKey(exchange.personaKey, shared ? null : s.initialOrigin)
    const jar = this.observeSessionEnd(s, req, grant, exchange, loginKey, classified.expired)
    if (jar.kind !== 'live') s.evidenceInvalid = 'stale_generation'
    s.readsSignedOut = classified.expired
    sessionWindows.noteWireEnd({ ...answered, isExpired: classified.expired }, jar.kind)
    // The session was dead before this response (a session end this response itself attests is its own old login's).
    const killedBefore =
      jar.kind === 'dead_jar' ? this.sessionEnds.deadSince(runKey, loginKey) : null
    const forced =
      jar.kind === 'dead_jar' && !classified.expired && !exchange.mutating && handler !== undefined
    const forkLogin: PersonaSessionSentinel['forkLogin'] =
      req.forkDial === undefined
        ? null
        : {
            latches: this.forkLogins,
            s0Epoch: req.forkDial.s0Epoch,
            rode: forkRideOf(req, s.effectivePersona.isolatedKey, s.loginRide),
          }
    // An inconclusive answer recovers nothing. On a fork the sentinel still says whether it is evidence: a bare `403`
    // after a redirected write may be the answer to somebody signed out.
    if (classified.inconclusive && !forced && req.forkDial === undefined) return null
    const signal = forced ? SESSION_END_EXPIRY : classified
    if (signal.expired && shared && this.authCustody.supersedingGeneration(exchange) !== null)
      s.evidenceInvalid = 'stale_generation'
    const sentinel: PersonaSessionSentinel = {
      ...{ keeper: this.personaSessionKeeper(), custody: this.authCustody, exchange, signal },
      // The current lease (a later fixed-pair pin is visible); a disposed run's late hop keeps its acquired lease.
      lease:
        shared || !s.personaLease
          ? null
          : (this.authCustody.leases.lease(s.personaLease.id) ?? s.personaLease),
      callerSignal: s.signal,
      sessionEnded: jar.kind === 'dead_jar' || jar.kind === 'tripped',
      callerRevocation: req.allowSessionDestructive === true,
      // A mutated credential's rejection is the probe's evidence: an auth-mutated hop never re-auths or retries.
      // Recovery re-executes the ORIGINAL request: a write the target already answered with a redirect may have been
      // applied, so no later hop of its exchange recovers (a write is sent once; the next exchange heals the session).
      autoReauth:
        !s.signal?.aborted && // nobody waits for the answer (`askedBy`)
        !(ctx.hop.index > 0 && this.isMutatingMethod(req.method, req.body)) &&
        (jar.kind !== 'tripped' || classified.expired) &&
        req.disableAutoReauth !== true &&
        !reauthAttempted &&
        !req.authMutation &&
        s.loginRide !== 'cookies_in_part',
      livenessProbe: req.probeClass === PERSONA_LIVENESS_PROBE_CLASS,
      response: {
        // Session custody reads the captured text knowingly: a broker-cut prefix still names a login wall / 401 body.
        ...{
          headers: normalizeHeaders(s.response.headers),
          body: capturedBodyText(readCompleteBrokerBody(s.response)),
        },
        mediaType: s.obs.mediaType,
      },
      personaHeaders: s.personaHeaders,
      host: custodyHost,
      flightHost: signal =>
        this.brokerCustodyHost(req, grant, personaHandle, signal, signal, 'own_session'),
      refresh: !handler
        ? null
        : async flightSignal => {
            const settled = await this.refreshPersonaHeadersForRetry({
              ...{ req, grant, personaHandle, isolatedKey, jar: s.jar, callerSignal: flightSignal },
              servedIsolated:
                isolatedKey === null
                  ? null
                  : { mintedAt: s.effectivePersona.isolatedMintedAt, deadSince: killedBefore },
              prepared: s.prepared, // request-time `servedGeneration` = the 401's re-auth dedup baseline
              urlOrigin: s.url.origin,
            })
            // A re-login minted the next jar generation: a session end's dead generation is healed from now on.
            if (settled.kind === 'recovered' && settled.credential === 'rotated') {
              this.sessionEnds.heal(runKey, loginKey, this.now())
              // The custody renews a shared login itself; an isolated one is minted for this origin only.
              if (!shared) sessionWindows.renewedOn(exchange.personaKey, s.initialOrigin)
            }
            return settled
          },
      initialOrigin: s.initialOrigin,
      forkLogin,
      clearJar: rebuilt => this.clearRefreshedJarCookies(s.jar, rebuilt),
    }
    const { recovery, evidence } =
      req.forkDial === undefined
        ? { recovery: await runPersonaSessionSentinel(sentinel), evidence: 'valid' }
        : s.signal?.aborted
          ? { recovery: null, evidence: 'session_doubt' }
          : await runForkSessionSentinel(
              sentinel,
              this.forkPageReads(s, req, grant, req.forkDial, signal.expired),
            )
    // A signed-out answer in the persona's name, and no login on the fork replaced it: no access-control evidence.
    if (evidence === 'void') s.evidenceInvalid = 'stale_generation'
    if (evidence === 'session_doubt') s.sessionDoubt = true
    // A custody recovery (escrow adoption, re-mint) whose credential postdates the session end heals the dead jar too.
    const deadSince = this.sessionEnds.deadSince(runKey, loginKey)
    const supersedes = (since: number) =>
      this.authCustody.supersedingGeneration({ personaKey: exchange.personaKey, startedAt: since })
    if (recovery?.kind === 'recovered' && deadSince !== null && supersedes(deadSince) !== null)
      this.sessionEnds.heal(runKey, loginKey, this.now())
    // A recovery that kept the credential in the persona (stale generation, bundle carrier) retries on its current one.
    const current = recovery?.kind === 'recovered' && !recovery.rebuilt && shared && persona
    const rebuilt = current ? buildPersonaHeader(persona, s.initialOrigin) : null
    return current && rebuilt ? { ...recovery, rebuilt: { ...rebuilt } } : recovery
  }

  /** What the sentinel of one fork hop may ask that fork: the host's first-hop `GET`, dialed where the hop went. */
  private forkPageReads(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    forkDial: NonNullable<BrokerHttpRequest['forkDial']>,
    expired: boolean,
  ): ForkPageReads {
    const personaHandle = s.personaHandle ?? ''
    const persona = grant.personas?.get(personaHandle)
    const origin = s.initialOrigin
    const location = normalizeHeaders(s.response.headers).location
    const target = location === undefined ? null : URL.parse(location, s.url)
    const redirected = target !== null && s.response.status >= 300 && s.response.status < 400
    const redirect = redirected ? `${target.origin}${target.pathname}` : null
    const read: ForkPageReads['read'] = async (as, pathAndQuery) => {
      const got: { answer: Omit<Parameters<typeof forkPageAnswer>[0], 'status'> | null } = {
        answer: null,
      }
      const send = async (probe: BrokerHttpRequest) => {
        // The reads belong to this request: they enter the hold it is in, and have as long as the request itself.
        const asked: BrokerHttpRequest = {
          ...{ ...probe, forkDial },
          egress: { plane: 'auth_handshake', roundId: req.egress.roundId },
          ...(req.leaseToken !== undefined ? { leaseToken: req.leaseToken } : {}),
          ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
          onRawResponse: raw => {
            got.answer = raw
            probe.onRawResponse?.(raw)
          },
        }
        const res = await this.executePreparedHttp(null, asked, grant, s.signal ?? s.deadline, {
          ...{ bypassConcurrency: true, reauthAttempted: true },
        })
        // Another hop signed this fork in meanwhile: that answer says nothing of the clone's own copy.
        if (as === 'persona' && res.forkSession?.kind === 'fork_local_login')
          throw new Error('the read rode a login of the fork')
        const { status, respHeaders } = res
        return { status, respHeaders, captured: readCompleteBrokerBody(res) }
      }
      const io = { personaHandle, persona, request: req, send }
      const hop = await readFirstHop(io, { origin, pathAndQuery, template: pathAndQuery }, as)
      if (got.answer === null) throw new Error('the read captured no answer')
      return forkPageAnswer(
        { ...got.answer, status: hop.status },
        hop.redirect,
        hop.expiry !== null,
      )
    }
    const own: ForkPageAnswer = forkPageAnswer(s.response, redirect, expired)
    return { forkId: forkDial.forkId, signedInPage: signedInPageOf(persona, origin), own, read }
  }

  /**
   * Session-end tripwire of one persona exchange (`SessionEndTripwire`): an undeclared response whose wire attests a
   * session end (`sessionEndWireOf`: a carried session cookie cleared, or `Clear-Site-Data` cookies) kills the jar
   * generation it rode and records its route; a declared revocation (`allowSessionDestructive`) is the caller's own.
   * Only a LIVE jar can die (a late answer to a replaced login never re-kills its successor), and only on its own
   * credential: a mutated or caller-set credential's rejection is the probe's evidence. An `expired` or `>= 400` answer
   * clears the cookie of a session that had already ended, so its route is an ordinary one and is never recorded.
   */
  private observeSessionEnd(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    x: CustodyExchange,
    loginKey: string,
    expired: boolean,
  ): SessionEndObservation {
    const jar = this.sessionEnds.classify(x.runKey, loginKey, x.startedAt)
    if (jar.kind !== 'live' || req.allowSessionDestructive === true) return jar
    if (req.authMutation || !vaultCarried(x)) return jar
    const headers = normalizeHeaders(s.response.headers)
    const cleared = sessionCookieEffect(x.persona, s.url, headers, x.wireCookies) === 'cleared'
    if (sessionEndWireOf(headers, cleared) === null) return jar
    // A custody heal the tripwire never saw (no prior trip) replaced this exchange's login: its successor stays live.
    if (this.authCustody.supersedingGeneration(x) !== null) return SUPERSEDED_JAR
    this.sessionEnds.trip(x.runKey, loginKey, this.now())
    if (!expired && x.status < 400) {
      const { loginRoutes } = deriveVaultSessionLifecycleRoutes(grant.personas ?? new Map())
      this.sessionEnds.recordRoute(x.runKey, sessionEndRouteOf(s.url, x.method), loginRoutes)
    }
    return SESSION_END_TRIPPED
  }

  /**
   * The run's wire-attested session-end routes: the vault personas' login-capture custody plus every route the
   * session-end tripwire recorded (the read-only privileged guard refuses them).
   */
  sessionEndRoutes(runId: string | null | undefined, grant: Grant): readonly AuthCustodyRoute[] {
    const captured = deriveVaultSessionLifecycleRoutes(grant.personas ?? new Map()).sessionEndRoutes
    return [...captured, ...this.sessionEnds.routes(normalizeRunKey(runId))]
  }

  /**
   * Per-request timeouts abort `deadline` while the run/caller signal stays active; count them as
   * origin transport failures so unresponsive origins trip the breaker cleanly. Only skip when the
   * run/caller/kill-switch aborted or tripped.
   */
  protected recordExchangeWireError(
    s: ExchangeHopState,
    grant: Grant,
    callerSignal: AbortSignal,
    err: unknown,
  ): void {
    if (!callerSignal.aborted && !(err instanceof KillSwitchTrippedError)) {
      this.recordTransportFailure(s.url.origin, grant.audit, {
        runId: s.telemetryRunId,
        targetClass: s.hopTargetClass,
        storage: grant.storage,
        err,
        lane: s.admissionLane,
      })
    }
  }

  /** Fresh hop state for one exchange (`session-binding` fills the prepared fields). */
  protected newExchangeHopState(grant: Grant): Partial<ExchangeHopState> {
    return {
      wireDeadline: new ExchangeWireDeadline(this.runtime),
      includePersona: false,
      replaceableLogin: null,
      ...{ discardResponseCookies: false, crossSite: null, loginRide: 'whole' },
      identityBaseline: false,
      renewalProofOnlyCookies: null,
      companionProof: null,
      quiesceStamp: null,
      quiesceAdmitted: false,
      evidenceInvalid: null,
      sessionDoubt: false,
      sessionSentAt: this.authCustody.sessionWindows.tick(),
      ...{ sessionStanding: 'open', personaSession: null, sessionVerifiedAlive: false },
      ...{ readsSignedOut: false, custodyExchange: null, isMadeUpTwin: false },
      personaLease: null,
      rawBody: '',
      wireRequestBody: null,
      lineage: new ExchangeJarLineage(),
      hopCookieLineage: null,
      jarSnapshot: null,
      forkCookieGap: null,
      companionHeaders: new Map(),
      extraSecrets: [],
      defaultRps: (grant.tier ?? 1) === 3 ? 3 : defaultMaxRpsPerOrigin,
    }
  }
}
