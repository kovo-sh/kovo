/**
 * Request-broker exchange-stage layer: the mutable per-exchange hop state and the stage steps the
 * HTTP exchange hooks use (persona/jar cookie binding, slot lease, response
 * observation, session refresh, jar + CSRF capture, raw-body capture, redaction projection).
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { randomUUID } from 'node:crypto'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { personaSessionKeeperKey } from '../../broker-session-isolation.ts'
import {
  attestVaultCookieSameSite,
  VaultCookieReissueLedger,
} from './broker-vault-cookie-samesite.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import { type NamedSecret, redact, redactHeaders } from '../../redact.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import { classifyTargetClass } from '../../target-load-policy.ts'
import { classifyBrokerSession } from './broker-session-liveness.ts'
import {
  personaLoginKey,
  SESSION_END_TRIPPED,
  SessionEndTripwire,
  type SessionEndObservation,
  SUPERSEDED_JAR,
} from './broker-session-generations.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { sessionCookieEffect } from './persona-death-attribution.ts'
import { deriveVaultSessionLifecycleRoutes } from '../auth/vault-auth-custody-facts.ts'
import type { AuthCustodyRoute } from '../../core/http/auth-custody-facts.ts'
import { sessionEndRouteOf, sessionEndWireOf } from '../../core/http/session-end-wire.ts'
import type { SessionExpirySignal } from '../auth/session-liveness.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-auth-custody.ts'
import { vaultCarried } from './persona-caller-carrier.ts'
import type { EgressPlane } from '../../core/ports/egress-judge.ts'
import { PERSONA_DEGRADED_REASON } from './persona-degraded-fence.ts'
import { sharedPrincipalAddressedAmong } from './persona-principal-vetoes.ts'
import { runPersonaSessionSentinel } from './persona-session-sentinel.ts'
import { runForkSessionSentinel } from './broker-fork-session.ts'
import { PersonaSessionKeeper } from '../auth/session-liveness.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { ExchangeCtx, WireRequest } from './spi.ts'
import { bodyPreviewLimit } from './wire-helpers.ts'
import {
  brokerTrailerProjection,
  emitBinaryCustodyEvents,
  headersExceedCeiling,
  projectResponseBodyCustody,
  responseBodyCaptureProjection,
} from './broker-response-custody.ts'
import { attestWireCustody, projectRequestBody } from './broker-wire-custody.ts'
import { type HopWireAuthInput, projectHopWireAuth } from './broker-arm-identity.ts'
import { scrubOutboundRequestPlane } from './broker-outbound-request-plane.ts'
import { rawRequestCookieCustodyOf } from './broker-exact-wire-view.ts'
import { projectBrokerSseCapture } from './broker-sse-projection.ts'
import { redactWithCrossPersonaWitness } from './broker-cross-persona-witness.ts'
import { computeCredentialFingerprint } from './origin-budget-breaker.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { ExchangeWireDeadline } from './broker-wire-deadline.ts'
import { observed, parseSetCookies, preferredPinnedAddress } from './broker-helpers.ts'
import { parseCookieHeaderPairs, parseSetCookieHeaderEntries } from './broker-jar.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  collectExchangeSecretMatches,
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
  normalizeHeaders,
  normalizeRunKey,
  type PublicAddress,
  routeCircuitKey,
  routeScopeForHop,
} from './broker-types.ts'
import { captureJarCookiesAndCsrf, type JarCaptureOpts } from './broker-exchange-cookie-stage.ts'
import { capturedBodyText, readCompleteBrokerBody } from './broker-captured-body.ts'
import type { Grant, RequestBroker } from './broker.ts'
import type { CsrfWireCarriers } from './broker-csrf-wire-binding.ts'
import type { JarLineage, WireCsrfBinding } from '../../core/ports/kernel-host-ports.ts'
import {
  type BrokerJarLineageGap,
  ExchangeJarLineage,
  mintJarLineage,
} from './broker-jar-incarnation.ts'

export { SOFT200_RPC_REAUTH_CHECKED_EVENT } from './persona-session-sentinel.ts'
export { projectRequestBody }

import {
  BrokerExchangeHopCustodyBase,
  type ExchangeHopState,
} from './broker-exchange-hop-custody.ts'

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

/** Storage event: a persona exchange's session-jar lineage is unattested (its broker-stated `JarLineageGap`). */
const JAR_LINEAGE_UNATTESTED_EVENT = 'broker.jar_lineage.unattested'

/** Exchange-stage layer of `RequestBroker` (shared hop steps + jar/CSRF capture). */
export abstract class BrokerExchangeStagesBase extends BrokerExchangeHopCustodyBase {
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
    // A persona hop on a live run-isolated round login holds its lease (released with its jar); a fork login holds none.
    if (personaHandle !== null && isolatedKey !== null && req.forkDial === undefined)
      s.personaLease ??= this.authCustody.leases.acquire({
        ...{ runKey: scopeRunKey, lane: req.lane ?? 'prove', handle: personaHandle },
        ...{ assignmentId: req.assignmentId?.trim() ?? '', roundKey: req.session?.trim() ?? '' },
        ...{ origin: s.initialOrigin, isolatedKey },
      })
    // One lazy self read-back may scope an unscoped integer own id before the own-principal veto judges this write.
    if (personaHandle !== null && req.allowSessionDestructive !== true && !req.authMutation)
      await this.selfPrincipalReadBack(
        req,
        grant,
        scopeRunKey,
        personaHandle,
        lease.method,
        s.url,
        lease.signal,
      )
    // Self-brick quarantine (shared session), own-principal mutation (any session of the account), admin-lane
    // isolation, degraded fence.
    const custodyDenial = this.authCustody.preWireDenial(
      {
        ...{ runKey: scopeRunKey, handle: personaHandle, lane: req.lane ?? null },
        ...{ isolated: isolatedKey !== null, method: lease.method, origin: s.url.origin },
        ...{
          template: routeCircuitKey(s.url.origin, s.hopRouteTemplate),
          pathname: s.url.pathname,
        },
      },
      req,
      this.now(),
    )
    if (custodyDenial) {
      const { message, reasonCode } = custodyDenial
      const code = reasonCode === PERSONA_DEGRADED_REASON ? reasonCode : 'persona_custody_shield'
      this.denyExchangeHop(s, req, grant, lease.method, message, code)
    }
    const admitted = await this.judgeExchangeHop(s, req, grant, {
      ...lease,
      runKey: scopeRunKey,
      address: chosenAddress,
    })
    const quiesce = await this.enterOriginQuiesceHop(req, grant, s, lease.method, lease.signal)
    const waited = (s.quiesceStamp?.lockWaitMs ?? 0) + quiesce.stamp.lockWaitMs
    s.quiesceStamp = { ...quiesce.stamp, lockWaitMs: waited }
    if (!s.quiesceAdmitted) {
      s.quiesceAdmitted = true
      req.onQuiesceAdmitted?.() // before slot admission and the wire write (a conservative, earlier mark)
    }
    const slotRelease = await this.admitWithinBudget(s.url.origin, lease.signal, s.deadline, () =>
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
        },
      ),
    ).catch((err: unknown) => {
      quiesce.release()
      throw err
    })
    ctx.hop.release = () => (slotRelease(), quiesce.release())
    this.stampHopJarLineage(s, ctx, req, grant, lease.injectedCsrfHeaderName)
    s.signal ??= lease.signal
    s.deadline = s.wireDeadline.arm(lease.signal, s.timeoutMs) // wire clock starts after admission
    return { address: chosenAddress, admitted }
  }

  /**
   * The ONE lazy `GET <selfReadParent>/<id>` (`PersonaSelfPrincipalLedger.selfReadBackPath`) as the persona's shared
   * session before its own-principal veto judges `method url`: it rides the full broker pipeline, so a read-back
   * attesting the identity record scopes the id (the custody observes every persona `GET`). A failed read is reported
   * and the veto stands (fail closed).
   */
  private async selfPrincipalReadBack(
    req: BrokerHttpRequest,
    grant: Grant,
    runKey: string,
    handle: string,
    method: string,
    url: URL,
    signal: AbortSignal,
  ): Promise<void> {
    const pathAndQuery = this.authCustody.selfPrincipals.selfReadBackPath(
      runKey,
      handle,
      method,
      url.pathname,
    )
    if (pathAndQuery === null) return
    const readBack: BrokerHttpRequest = {
      ...{ origin: url.origin, method: 'GET', pathAndQuery, personaHandle: handle },
      ...{ followRedirects: false, hopCustody: req.hopCustody },
      egress: { plane: 'auth_handshake', roundId: req.egress.roundId },
      ...(req.runId !== undefined ? { runId: req.runId } : {}),
      ...(req.assignmentId !== undefined ? { assignmentId: req.assignmentId } : {}),
      ...(req.scopeRevision !== undefined ? { scopeRevision: req.scopeRevision } : {}),
      ...(req.forkDial !== undefined ? { forkDial: req.forkDial } : {}), // read back where the write goes
    }
    try {
      await this.executePreparedHttp(null, readBack, grant, signal, { bypassConcurrency: true })
    } catch (err) {
      this.brokerCustodyHost(req, grant, handle, signal, signal).event(
        'broker.persona_self_read_back_failed',
        'Own-principal read-back failed; the own-principal veto stands.',
        { persona: handle, errorClass: err instanceof Error ? err.name : typeof err },
      )
    }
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

  /** EXP-B3A: run-wide persona cookie re-issues (read by the vault `SameSite` attestation). */
  private readonly vaultCookieReissues = new VaultCookieReissueLedger()

  /** Per-run cleanup also releases the run's persona-keeper entries (the broker outlives runs). */
  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.personaKeeper?.disposeRun(normalizeRunKey(runId))
    this.vaultCookieReissues.disposeRun(normalizeRunKey(runId))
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

  /** Always-on persona session sentinel + session-expiry auto-refresh (`runPersonaSessionSentinel`). */
  protected async refreshExchangePersona(
    ctx: ExchangeCtx,
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    reauthAttempted: boolean | undefined,
  ): Promise<Awaited<ReturnType<RequestBroker['refreshPersonaHeadersForRetry']>> | null> {
    const { personaHandle } = s,
      wire = ctx.hop.wire
    if (!s.includePersona || !personaHandle || s.deadline.aborted) return null
    if (!wire || wire.protocol === 'ws') return null
    const runKey = this.resolveScopeRunKey(req, grant)
    const isolatedKey = s.effectivePersona.recoveryKey
    const persona = grant.personas?.get(personaHandle)
    const method = ctx.hop.method ?? req.method
    const classified = classifyBrokerSession(wire, s.response, method, persona)
    const handler = isolatedKey ? this.mintIsolatedSessionHandler : this.reauthHandler
    const exchange = {
      ...{
        runKey,
        handle: personaHandle,
        persona,
        origin: s.url.origin,
        method,
        startedAt: s.started,
      },
      personaKey: personaSessionKeeperKey(runKey, personaHandle, isolatedKey),
      pathAndQuery: `${s.url.pathname}${s.url.search}`,
      template: routeCircuitKey(s.url.origin, s.hopRouteTemplate),
      mutating: this.isMutatingMethod(method, req.body),
      status: s.response.status,
      wireCookies: {
        sent: parseCookieHeaderPairs(normalizeHeaders(s.outboundHeaders).cookie ?? ''),
        jarAdopts: s.jar !== undefined,
      },
      callerAuthHeaders: s.wireCredentialProvenance.callerAuthHeaderNames,
    }
    // Session-end tripwire: a dead / superseded jar is never evidence. A dead one re-auths when a re-login exists; the
    // killing hop itself re-auths + retries only when its answer is an expiry too (never replays a 200 session end).
    // A mutating dead-jar hop whose answer is not an expiry may have been applied: it stays non-evidence and is never
    // forced into a re-auth + replay (a write is sent once); a later non-mutating hop heals the dead generation.
    // The tag precedes every return: a dead jar's 302 / 403 / 404 / 5xx is no refusal, whether or not a re-auth heals it.
    const shared = isolatedKey === null
    const loginKey = personaLoginKey(exchange.personaKey, shared ? null : s.initialOrigin)
    const jar = this.observeSessionEnd(s, req, grant, exchange, loginKey, classified.expired)
    if (jar.kind !== 'live') s.evidenceInvalid = 'stale_generation'
    // The session was dead before this response (a session end this response itself attests is its own old login's).
    const killedBefore =
      jar.kind === 'dead_jar' ? this.sessionEnds.deadSince(runKey, loginKey) : null
    if (classified.blocked) return null
    const forced =
      jar.kind === 'dead_jar' && !classified.expired && !exchange.mutating && handler !== undefined
    if (classified.inconclusive && !forced) return null
    const signal = forced ? SESSION_END_EXPIRY : classified
    if (signal.expired && shared && this.authCustody.supersedingGeneration(exchange) !== null)
      s.evidenceInvalid = 'stale_generation'
    const sentinel = req.forkDial === undefined ? runPersonaSessionSentinel : runForkSessionSentinel
    const recovery = await sentinel({
      ...{ keeper: this.personaSessionKeeper(), custody: this.authCustody, exchange, signal },
      // The current lease (a later fixed-pair pin is visible); a disposed run's late hop keeps its acquired lease.
      lease:
        shared || !s.personaLease
          ? null
          : (this.authCustody.leases.lease(s.personaLease.id) ?? s.personaLease),
      callerSignal: s.signal,
      callerRevocation: req.allowSessionDestructive === true,
      // A mutated credential's rejection is the probe's evidence: an auth-mutated hop never re-auths or retries.
      autoReauth:
        (jar.kind !== 'tripped' || classified.expired) &&
        req.disableAutoReauth !== true &&
        !reauthAttempted &&
        !req.authMutation,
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
      host: this.brokerCustodyHost(req, grant, personaHandle, s.signal, s.deadline),
      refresh: !handler
        ? null
        : async flightSignal => {
            const settled = await this.refreshPersonaHeadersForRetry({
              ...{ req, grant, personaHandle, isolatedKey, jar: s.jar, callerSignal: flightSignal },
              servedIsolated:
                isolatedKey === null
                  ? null
                  : { mintedAt: s.effectivePersona.isolatedMintedAt, deadSince: killedBefore },
              prepared: s.prepared, // request-time `personaServedGeneration` = the 401's re-auth dedup baseline
              urlOrigin: s.url.origin,
            })
            // A re-login minted the next jar generation: a session end's dead generation is healed from now on.
            if (settled.kind === 'recovered') this.sessionEnds.heal(runKey, loginKey, this.now())
            return settled
          },
      initialOrigin: s.initialOrigin,
      clearJoinedJar: rebuilt => this.clearRefreshedJarCookies(s.jar, rebuilt),
    })
    // A dead fork login nobody could replace: its signed-out answer is no access-control evidence.
    if (req.forkDial && recovery?.kind === 'failed' && recovery.errorClass !== null)
      s.evidenceInvalid = 'stale_generation'
    // A custody recovery (escrow adoption, re-mint) whose credential postdates the session end heals the dead jar too.
    const deadSince = this.sessionEnds.deadSince(runKey, loginKey)
    const supersedes = (since: number) =>
      this.authCustody.supersedingGeneration({ personaKey: exchange.personaKey, startedAt: since })
    if (recovery?.kind === 'recovered' && deadSince !== null && supersedes(deadSince) !== null)
      this.sessionEnds.heal(runKey, loginKey, this.now())
    // A recovery that kept the credential in the persona (stale generation, bundle carrier) retries on its current one.
    const current = recovery?.kind === 'recovered' && !recovery.rebuilt && shared && persona
    const rebuilt = current ? buildPersonaHeader(persona, s.initialOrigin) : null
    return rebuilt ? { kind: 'recovered' as const, rebuilt: { ...rebuilt } } : recovery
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

  /** Capture response Set-Cookie / CSRF sources into the session jar (retired/transient values are redacted). */
  protected captureExchangeJar(
    s: ExchangeHopState,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    body: string | Buffer | undefined,
  ): void {
    // DJ-RCP S2 (CE-22): the persona's `principalEpoch` already moved at this hop's wire settle on ANY `Set-Cookie`
    // (`stampHopJarLineage`), jar-less and `frozen_jar` hops included; a cut raw line leaves the jar state unattested.
    if (s.response.setCookieLineTruncated === true) s.lineage.gap('header_truncated')
    if (s.includePersona && s.personaHandle) {
      const issued = parseSetCookieHeaderEntries(s.response.headers, s.url).map(i => ({
        ...i.entry,
        value: i.action === 'delete' ? '' : i.entry.value,
      }))
      const records = grant.personas?.get(s.personaHandle)?.session?.bundle?.cookies
      this.vaultCookieReissues.note(s.telemetryRunId ?? 'default', s.personaHandle, records, issued)
    }
    if (s.jar) {
      const opts: JarCaptureOpts = {
        storage: this.options.storage ?? grant.storage,
        wasMutating: this.isMutatingMethod(method, typeof body === 'string' ? body : undefined),
        ...{ retiredSecrets: [], transientSecrets: [] },
      }
      const captured = {
        mediaType: s.obs.mediaType,
        text: capturedBodyText(readCompleteBrokerBody(s.response)),
      }
      const host = this.jarCaptureHost()
      captureJarCookiesAndCsrf(host, s.jar, s.url, s.response, captured, s.vaultCookies, opts)
      s.extraSecrets.push(...opts.retiredSecrets, ...opts.transientSecrets)
    }
  }

  /** Capture the pre-redaction response body (the dead `gn2o_` marker scan was deleted). */
  protected scanExchangeSecondOrder(s: ExchangeHopState, _req: BrokerHttpRequest, _g: Grant): void {
    s.rawBody = capturedBodyText(readCompleteBrokerBody(s.response))
  }

  /** COUNCIL-ARM-IDENTITY W1 (E1): the current hop's wire-auth / arm identity input (its own sent bytes). */
  protected hopWireAuthInput(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    secrets: readonly NamedSecret[],
  ): HopWireAuthInput {
    const personaHandle = s.personaHandle
    return {
      ...{ s, req, secrets, rawResponseHeaders: s.response.headers },
      nowMs: this.now(),
      tenant: personaHandle ? (grant.personas?.get(personaHandle)?.tenantRef ?? null) : null,
      headerProfile: this.transportConfig.headerProfile,
    }
  }

  /**
   * Project the redacted `BrokerExchangeResult`. Structural evidence must be captured from the
   * pre-redaction bytes: redaction is correct for logs/LLMs but erases what a disclosure verifier
   * needs. Only bounded fingerprints leave this scope; raw values stay in memory for the scan.
   */
  protected projectExchangeResult(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hops: {
      redirectOrigins: string[]
      redirectPaths: readonly string[]
      injectedCsrfHeaderName?: string | undefined
      /** Broker-observed CSRF carriers of the exchange (`broker-csrf-wire-binding.ts`). */
      csrfCarriers: CsrfWireCarriers
      /** ABN R6: the final hop's CSRF wire binding, stamped before `scrubOutboundRequestPlane` redacts it. */
      csrfWireBinding: WireCsrfBinding | null
      /** COUNCIL-ARM-IDENTITY W1: each earlier followed hop's own arm identity (`mintRedirectHopArmIdentity`). */
      redirectHopArmIdentities: readonly Readonly<HostArmIdentity>[]
    },
  ): BrokerExchangeResult {
    const { response, rawBody, url, personaHandle, outboundHeaders, obs } = s
    const vaultCookieSameSite = attestVaultCookieSameSite({
      vaultCookieNames: s.wireCredentialProvenance.vaultCookieNames,
      vaultCookies: s.vaultCookies,
      records: personaHandle
        ? grant.personas?.get(personaHandle)?.session?.bundle?.cookies
        : undefined,
      jarCookies: s.jar?.cookies.values(),
      reissued: personaHandle
        ? this.vaultCookieReissues.reissued(s.telemetryRunId ?? 'default', personaHandle)
        : new Set(),
    })
    if (vaultCookieSameSite)
      s.wireCredentialProvenance = { ...s.wireCredentialProvenance, vaultCookieSameSite }
    const runKey = this.resolveScopeRunKey(req, grant)
    const effectiveSecrets: NamedSecret[] = [
      ...s.secrets,
      ...this.getRegisteredSecrets(runKey),
      ...s.extraSecrets,
    ]
    const rawResponseHeaders = normalizeHeaders(response.headers)
    this.observeEphemeralResponseTokens({
      req,
      grant,
      url,
      status: response.status,
      rawResponseHeaders,
      rawBody,
      mediaType: obs.mediaType,
      includePersona: s.includePersona,
      personaHandle,
      effectiveSecrets,
    })
    if (req.onRawResponse) {
      try {
        req.onRawResponse({
          body: rawBody,
          bodyTruncated: response.bodyTruncated === true,
          ...(response.wholeBytes !== undefined ? { wholeBytes: response.wholeBytes } : {}),
          headers: { ...rawResponseHeaders },
          redactionSecrets: [...effectiveSecrets],
          ...rawCookieField(s, req),
        })
      } catch {
        /* host hook must never abort exchange */
      }
    }
    const secretMatches = collectExchangeSecretMatches(
      rawBody,
      rawResponseHeaders,
      effectiveSecrets,
    )
    const safeBody = redactWithCrossPersonaWitness(
      rawBody,
      effectiveSecrets,
      {
        handles: grant.personas?.keys() ?? [],
        ownHandle: s.includePersona ? (personaHandle ?? null) : null,
      },
      response.bodyTruncated === true,
    )
    const bodyBytes = response.bodyBytes ?? Buffer.byteLength(rawBody)
    const custody = projectResponseBodyCustody(response.rawBytes, {
      rawBody,
      safeBody,
      effectiveSecrets,
    })
    const store = this.options.storage ?? grant.storage
    emitBinaryCustodyEvents(store, runKey, custody, bodyBytes)
    const wire = attestWireCustody(store, runKey, {
      outboundHeaders,
      attestedHeaderNames: s.wireCredentialProvenance.vaultHeaderNames,
      rawResponseHeaders: response.headers,
      rawBody,
    })
    // COUNCIL-ARM-IDENTITY W1 (E1): the pre-redaction wire-auth atoms + the arm identity minted from them.
    const { wireAuth, armIdentity } = projectHopWireAuth(
      this.wireAuthCustody,
      store,
      runKey,
      this.hopWireAuthInput(s, req, grant, effectiveSecrets),
      hops.redirectHopArmIdentities,
    )
    // C100 M2 (E1): every projected exchange lands on the run's ONE HMAC-sealed wire-event axis (secret-free payload).
    const principalCredentialFingerprint = computeCredentialFingerprint(
      outboundHeaders,
      s.wireCredentialProvenance.vaultHeaderNames,
    )
    const sseOpen = {
      log: this.wireEventLogs.logFor(runKey),
      exchangeId: randomUUID(),
      url: redact(`${url.origin}${url.pathname}`, effectiveSecrets),
      status: response.status,
    }
    sseOpen.log.recordHttpExchangeEvent({
      exchangeId: sseOpen.exchangeId,
      method: req.method,
      url: sseOpen.url,
      status: response.status,
      personaHandle: personaHandle ?? null,
      credentialFingerprint: principalCredentialFingerprint,
    })
    const reqPlane = scrubOutboundRequestPlane({
      outboundHeaders,
      effectiveSecrets,
      injectedCsrfHeaderName: hops.injectedCsrfHeaderName,
      personaHandle: personaHandle ?? null,
      provenance: s.wireCredentialProvenance,
    })
    const result: BrokerExchangeResult = {
      origin: s.initialOrigin,
      finalOrigin: url.origin,
      redirectOrigins: hops.redirectOrigins,
      finalPathAndQuery: redact(`${url.pathname}${url.search}`, effectiveSecrets),
      redirectPaths: hops.redirectPaths.map(p => redact(p, effectiveSecrets)),
      method: req.method,
      pathAndQuery: redact(req.pathAndQuery, effectiveSecrets),
      personaHandle: personaHandle ?? null,
      status: response.status,
      mediaType: obs.mediaType,
      reqHeaders: { ...reqPlane.headers },
      respHeaders: redactHeaders(rawResponseHeaders, effectiveSecrets),
      ...brokerTrailerProjection(response.trailers, effectiveSecrets),
      setCookies: parseSetCookies(response.headers),
      bodyPreview: safeBody.slice(0, bodyPreviewLimit),
      body: safeBody,
      bodySha256: custody.bodySha256,
      bodyBytes,
      ...responseBodyCaptureProjection(custody, response.bodyTruncated === true),
      ...(custody.outcome === 'preserved'
        ? { rawResponseBodyBase64: custody.rawResponseBodyBase64 }
        : {}),
      ...(response.locationCount !== undefined ? { locationCount: response.locationCount } : {}),
      headerTruncated: response.headerTruncated === true || headersExceedCeiling(response.headers),
      reqBody: projectRequestBody(
        s.wireRequestBody,
        effectiveSecrets,
        Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes),
      ),
      durationMs: this.now() - s.started,
      wireCredentialProvenance: s.wireCredentialProvenance,
      csrfWireCarriers: hops.csrfCarriers,
      csrfWireBinding: hops.csrfWireBinding,
      ...(reqPlane.credentialFingerprint !== null
        ? { credentialFingerprint: reqPlane.credentialFingerprint }
        : {}),
      principalCredentialFingerprint,
      ...(response.egressIp ? { egressIp: response.egressIp } : {}),
      secretMatches,
      ...(response.tls ? { tls: response.tls } : {}),
      observation: obs,
      ...(s.quiesceStamp ? { originQuiesce: s.quiesceStamp } : {}),
      ...(s.evidenceInvalid ? { evidenceInvalid: s.evidenceInvalid } : {}),
      jarLineage: this.mintExchangeJarLineage(s, runKey),
      ...(s.jarSnapshot ? { jarSnapshot: s.jarSnapshot } : {}),
      ...(response.setCookieLineTruncated === true
        ? { responseSetCookieHeaderTruncated: true }
        : {}),
      ...projectBrokerSseCapture(store, runKey, response.sseCapture, effectiveSecrets, sseOpen),
      ...wire,
      wireAuth,
      armIdentity,
    }
    // DJ-RCP S2: a persona exchange the broker could not attest names its gap on the run log (truncation telemetry).
    const lineage = result.jarLineage
    if (lineage?.kind === 'unattested' && lineage.reason !== 'no_persona')
      store?.event(
        runKey === 'default' ? null : runKey,
        JAR_LINEAGE_UNATTESTED_EVENT,
        'Jar lineage unattested.',
        {
          reason: lineage.reason,
        },
      )
    return result
  }

  /** DJ-RCP S2: the exchange's sealed jar lineage (a typed gap whenever the broker cannot attest it). */
  private mintExchangeJarLineage(s: ExchangeHopState, runKey: string): JarLineage {
    const prov = s.wireCredentialProvenance
    const gap = (reason: BrokerJarLineageGap): JarLineage => mintJarLineage({ kind: 'gap', reason })
    if (!s.includePersona || !s.personaHandle) return gap('no_persona')
    if (!s.jar) return gap('no_jar')
    if (prov.authMutated) return gap('auth_mutated')
    if (prov.callerAuthHeaderNames.length > 0) return gap('caller_credential')
    return s.lineage.mint(this.lineageRegistry, runKey, s.personaHandle, s.jar)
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
      })
    }
  }

  /** Fresh hop state for one exchange (`session-binding` fills the prepared fields). */
  protected newExchangeHopState(grant: Grant): Partial<ExchangeHopState> {
    return {
      wireDeadline: new ExchangeWireDeadline(this.runtime),
      includePersona: false,
      quiesceStamp: null,
      quiesceAdmitted: false,
      evidenceInvalid: null,
      personaLease: null,
      rawBody: '',
      wireRequestBody: null,
      lineage: new ExchangeJarLineage(),
      hopCookieLineage: null,
      jarSnapshot: null,
      companionHeaders: new Map(),
      extraSecrets: [],
      defaultRps: (grant.tier ?? 1) === 3 ? 3 : defaultMaxRpsPerOrigin,
    }
  }
}

/** DJ-AFL S3b: the `onRawResponse` raw `Cookie` field, captured before `scrubOutboundRequestPlane` (`{}`: none). */
function rawCookieField(
  s: ExchangeHopState,
  req: BrokerHttpRequest,
): { readonly requestCookie?: string | null } {
  const requestCookie = rawRequestCookieCustodyOf({
    req,
    includePersona: s.includePersona,
    vaultCookieNames: s.wireCredentialProvenance.vaultCookieNames,
    outboundHeaders: s.outboundHeaders,
  })
  return requestCookie === undefined ? {} : { requestCookie }
}
