/**
 * Request-broker exchange-stage layer: the mutable per-exchange hop state and the stage steps the
 * HTTP/1.1 and HTTP/2 exchange hooks share (persona/jar cookie binding, slot lease, response
 * observation, session refresh, jar + CSRF capture, raw-body capture, redaction projection).
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { randomUUID } from 'node:crypto'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import {
  attestVaultCookieSameSite,
  type injectPersonaHeadersOntoOutbound,
  mergeJarAndVaultCookieMaps,
  personaSessionKeeperKey,
  selectEligibleJarCookies,
  VaultCookieReissueLedger,
} from '../../broker-session-isolation.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import { type NamedSecret, redact, redactHeaders } from '../../redact.ts'
import { classifyTargetClass, type TargetClass } from '../../target-load-policy.ts'
import { classifyBrokerSession } from './broker-session-liveness.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-auth-custody.ts'
import { PERSONA_DEGRADED_REASON } from './persona-degraded-fence.ts'
import type { BrokerLocalDenialCode } from './broker-http.ts'
import { runPersonaSessionSentinel } from './persona-session-sentinel.ts'
import { PersonaSessionKeeper } from '../auth/session-liveness.ts'
import { type GlobalKillSwitch, KillSwitchTrippedError } from '../../kill-switch.ts'
import type { ExchangeCtx } from './spi.ts'
import { bodyPreviewLimit } from './wire-helpers.ts'
import {
  brokerTrailerProjection,
  emitBinaryCustodyEvents,
  headersExceedCeiling,
  projectResponseBodyCustody,
  responseBodyCaptureTruncated,
} from './broker-response-custody.ts'
import { attestWireCustody, projectRequestBody } from './broker-wire-custody.ts'
import { DERIVED_JWT_HANDLE_ADMITTED_EVENT, projectWireAuthCustody } from './wire-auth-atoms.ts'
import {
  asScrubbedOutboundHeaders,
  type ScrubbedOutboundHeaders,
  singleHeaderValue,
  toLosslessHeaderList,
} from '../../core/http/header-planes.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { projectBrokerSseCapture } from './broker-sse-projection.ts'
import { redactWithCrossPersonaWitness } from './broker-cross-persona-witness.ts'
import { computeCredentialFingerprint } from './origin-budget-breaker.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { observed, parseSetCookies, preferredPinnedAddress } from './broker-helpers.ts'
import {
  jarCookieSupersedesVault,
  parseCookieHeaderPairs,
  parseSetCookieHeaderEntries,
  personaVaultUpdatedAtMs,
  resolveJarKey,
  type SessionJar,
  type StoredCsrfToken,
} from './broker-jar.ts'
import {
  BrokerDenied,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  collectExchangeSecretMatches,
  computeWireCredentialFingerprint,
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
  normalizeHeaders,
  normalizeRunKey,
  type OriginQuiesceStamp,
  type PublicAddress,
  type PublicObservation,
  type RawHttpResponse,
  routeCircuitKey,
  type RouteScope,
  routeScopeForHop,
  type WireCredentialProvenance,
} from './broker-types.ts'
import { addVaultSecretDigests } from './broker-ephemeral-tokens.ts'
import {
  captureJarCookiesAndCsrf,
  type JarCaptureHost,
  type JarCaptureOpts,
  syncObservedJarCsrf,
} from './broker-exchange-cookie-stage.ts'
import { BrokerWsBase } from './broker-ws.ts'
import { recordSessionGuardAdmission, sessionGuardDecision } from './session-destructive-path.ts'
import {
  type IsolatedRevocationCustody,
  mintedSessionEndCustody,
  SHARED_SESSION_END_CUSTODY,
  type SessionEndCustody,
  type SessionEndRequest,
  sessionEndBodyOf,
  unboundRequestAccountCustody,
  UNHELD_ISOLATED_REVOCATION,
} from './session-end-carriers.ts'
import { type AccountCustody, SHARED_IMMUTABLE_ACCOUNT } from './broker-session-generations.ts'
import { getPrincipalCustodyStore } from '../custody/principal.ts'
import type { Grant, JarKeyScope, RequestBroker } from './broker.ts'
import type { CsrfWireCarriers } from './broker-csrf-wire-binding.ts'

export { SOFT200_RPC_REAUTH_CHECKED_EVENT } from './persona-session-sentinel.ts'
export { projectRequestBody }

type PreparedHttp = ReturnType<RequestBroker['prepareHttpRequest']>

/**
 * The scrubbed outbound request plane of one exchange. The principal fingerprint is hashed from the PRE-redaction wire
 * headers (redaction would collapse every rotated token to one `[redacted]`); only its SHA-256 digest leaves. A header
 * name the caller bag carries twice (case variants) is folded by every map reader, so no fingerprint is attested.
 * The broker attests no routing (`never`): the engine adds the actor's vault routing attestation at fact time.
 */
export function scrubOutboundRequestPlane(input: {
  readonly outboundHeaders: HeaderBag
  readonly effectiveSecrets: readonly NamedSecret[]
  readonly injectedCsrfHeaderName: string | undefined
  readonly personaHandle: string | null
  readonly provenance: WireCredentialProvenance
}): ScrubbedOutboundHeaders<never> {
  const lines = toLosslessHeaderList(input.outboundHeaders ?? {})
  const folded = lines.some(([name]) => singleHeaderValue(lines, name).kind === 'duplicate')
  const { outboundHeaders: wire, injectedCsrfHeaderName: csrf } = input
  const credentialFingerprint = folded
    ? null
    : computeWireCredentialFingerprint(wire, input.personaHandle, input.provenance)
  const headers = redactHeaders(normalizeHeaders(wire), input.effectiveSecrets)
  if (csrf && csrf in headers) headers[csrf] = '[redacted]'
  return asScrubbedOutboundHeaders({ headers, routingHeaders: {}, credentialFingerprint })
}

/**
 * Mutable state of one brokered H1/H2 exchange, written stage by stage (`session-binding` binds
 * the prepared request, later stages fill the hop fields). One object per exchange.
 */
export interface ExchangeHopState {
  prepared: PreparedHttp
  initialOrigin: string
  localLab: boolean
  personaHandle: PreparedHttp['personaHandle']
  cleanHeaders: PreparedHttp['cleanHeaders']
  secrets: PreparedHttp['secrets']
  maxRps: number
  timeoutMs: number
  ks: GlobalKillSwitch
  started: number
  deadline: AbortSignal
  signal?: AbortSignal // caller-bound exchange signal (captured at slot lease); bounds persona re-auth
  effectivePersona: Awaited<ReturnType<RequestBroker['resolveEffectivePersonaHeaders']>>
  personaHeaders: PreparedHttp['resolvedPersonaHeaders']
  url: URL
  jar: SessionJar | undefined
  includePersona: boolean
  addresses: PublicAddress[]
  outboundHeaders: Record<string, string>
  vaultCookies: Map<string, string>
  wireCredentialProvenance: WireCredentialProvenance
  hopRouteTemplate: RouteScope
  telemetryRunId: string | null
  hopTargetClass: TargetClass
  response: RawHttpResponse
  obs: PublicObservation
  rawBody: string
  /** Originating request's wire body (set at the first hop's dispatch; `null` = bodyless request). */
  wireRequestBody: string | Buffer | null
  /** C47 barrier stamp of the hops so far (`null` until the first hop enters the origin quiesce barrier). */
  quiesceStamp: OriginQuiesceStamp | null
  /** `req.onQuiesceAdmitted` already fired for this exchange (redirect hops re-enter the barrier, never re-fire). */
  quiesceAdmitted: boolean
  /** The hop is an expiry sent under a superseded persona credential generation (custody generation check). */
  evidenceInvalid: 'stale_generation' | null
  /** Secrets minted during this exchange (isolated re-mint, rotated/retired jar values) to redact too. */
  readonly extraSecrets: NamedSecret[]
  readonly defaultRps: number
}

/** Jar + vault cookie merge result for one hop (`Cookie` header already written). */
export interface HopCookieBinding {
  mergedCookies: Map<string, string>
  jarCookieNames: string[]
  vaultCookieNames: string[]
}

export type VaultHeaderNames = ReturnType<
  typeof injectPersonaHeadersOntoOutbound
>['vaultHeaderNames']

/** Exchange-stage layer of `RequestBroker` (shared H1/H2 hop steps + jar/CSRF capture). */
export abstract class BrokerExchangeStagesBase extends BrokerWsBase {
  protected abstract decodeCsrfToken(
    ...args: Parameters<RequestBroker['decodeCsrfToken']>
  ): ReturnType<RequestBroker['decodeCsrfToken']>
  protected abstract setOutboundHeader(
    ...args: Parameters<RequestBroker['setOutboundHeader']>
  ): ReturnType<RequestBroker['setOutboundHeader']>
  protected abstract executePreparedHttp(
    ...args: Parameters<RequestBroker['executePreparedHttp']>
  ): ReturnType<RequestBroker['executePreparedHttp']>
  protected abstract observeEphemeralResponseTokens(
    ...args: Parameters<RequestBroker['observeEphemeralResponseTokens']>
  ): ReturnType<RequestBroker['observeEphemeralResponseTokens']>
  protected abstract brokerCustodyHost(
    ...args: Parameters<RequestBroker['brokerCustodyHost']>
  ): ReturnType<RequestBroker['brokerCustodyHost']>

  /** The jar layer's slot writers the cookie / CSRF capture stage drives (`broker-exchange-cookie-stage.ts`). */
  protected jarCaptureHost(): JarCaptureHost {
    return {
      maxCookiesPerJar: this.options.maxCookiesPerJar ?? 32,
      decodeToken: raw => this.decodeCsrfToken(raw),
      releaseSlot: (jar, slot, retired) => this.releaseJarSecretSlot(jar, slot, retired),
      bindSlot: (jar, slot, label, value, opts) =>
        this.bindJarSecretSlot(jar, slot, label, value, opts),
      writeCsrf: (jar, mapKey, token, opts, raw) =>
        this.writeJarCsrfToken(jar, mapKey, token, opts, raw),
    }
  }

  /**
   * C14: sync a CSRF token observed off the broker wire (browser DOM / XHR header) into the persona's EXISTING jar for
   * `origin` (a page URL scopes it to that path prefix). Returns the stamped generation, or `null` when no jar exists.
   */
  syncObservedCsrfToken(
    origin: string,
    persona: JarKeyScope,
    token: string,
    source: StoredCsrfToken['sourceKind'],
  ): number | null {
    const jar = this.sessionJars.get(resolveJarKey(persona).jarKey)
    const url = URL.canParse(origin) ? new URL(origin) : null
    return jar && url ? syncObservedJarCsrf(this.jarCaptureHost(), jar, url, token, source) : null
  }

  protected collectVaultSecretDigests(req: BrokerHttpRequest, grant: Grant): Set<string> {
    const digests = this.runCustodyDigests(this.resolveScopeRunKey(req, grant))
    for (const s of this.collectRequestSecrets(req, grant)) addVaultSecretDigests(digests, s.value)
    return digests
  }

  protected isEphemeralTokenAuthorized(
    runKey: string,
    tokenDigestSha256: string,
    req: BrokerHttpRequest,
    grant: Grant,
  ): boolean {
    const runTokens = this.ephemeralTokenDigestsByRun.get(runKey)
    if (!runTokens || !runTokens.has(tokenDigestSha256)) return false
    // H-8 defense-in-depth: refuse even if a Vault secret was added/rotated after observation.
    const vaultDigests = this.collectVaultSecretDigests(req, grant)
    if (vaultDigests.has(tokenDigestSha256)) return false
    return true
  }

  /**
   * C92 M4 (E7): a caller-presented SIGNED compact JWS is admitted only when the host derived it inside broker custody
   * this run (`BrokerWireAuthCustody` ledger) and it is not byte-identical to a persona custody credential of this
   * request; emits `broker.admission.derived_jwt_handle_admitted`.
   */
  protected isLedgerDerivedJwsAdmitted(
    runKey: string,
    jwsSha256: string,
    req: BrokerHttpRequest,
    grant: Grant,
  ): boolean {
    if (!this.wireAuthCustody.isDerivedJws(runKey, jwsSha256)) return false
    const custody = new Set<string>()
    for (const s of this.collectRequestSecrets(req, grant)) addVaultSecretDigests(custody, s.value)
    if (custody.has(jwsSha256)) return false
    const store = this.options.storage ?? grant.storage
    store?.event(
      runKey === 'default' ? null : runKey,
      DERIVED_JWT_HANDLE_ADMITTED_EVENT,
      'Host-derived JWS admitted on the caller plane.',
      { runId: runKey },
    )
    return true
  }

  /** Audit + throw `BrokerDenied` for the exchange's current hop (`method` is the hop's active method). */
  protected denyExchangeHop(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    message: string,
    // Every hop refusal carries a typed code; the generic h1/h2 redirect/hop refusals use `exchange_hop_refused`.
    reasonCode: BrokerLocalDenialCode = 'exchange_hop_refused',
  ): never {
    this.auditDenied(
      grant,
      s.url.origin,
      {
        reasonCode: 'broker_denied',
        reason: message,
        method,
        path: `${s.url.pathname}${s.url.search}`,
        ...(s.includePersona && s.personaHandle ? { persona: s.personaHandle } : {}),
      },
      req.secrets,
    )
    throw new BrokerDenied(message, reasonCode)
  }

  /**
   * Merge session jar cookies with Persona Vault cookies onto the hop's outbound `Cookie` header.
   * Invariant: the Vault credential wins over a colliding jar cookie UNLESS the jar observed a
   * genuine rotation (2+ Set-Cookie writes for that name), in which case the fresh rotated value
   * supersedes the stale vault cookie.
   */
  protected bindHopCookies(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hop: {
      personaCookieRaw: string | undefined
      isCrossOriginHop: boolean
      activeMethod: BrokerHttpRequest['method']
      deny: (message: string) => never
    },
  ): HopCookieBinding {
    const { url, jar, personaHandle } = s
    const jarCookieByName = selectEligibleJarCookies({
      cookies: jar?.cookies.values(),
      url,
      isCrossOriginHop: hop.isCrossOriginHop,
      activeMethod: hop.activeMethod,
    })
    s.vaultCookies = hop.personaCookieRaw
      ? parseCookieHeaderPairs(hop.personaCookieRaw)
      : new Map<string, string>()
    // A session cookie is the server's handle on one identity. Two different personas presenting
    // the *same* login-minted session cookie are the same server session, so at most one of them
    // can be served its declared scope. Record it, withhold nothing (the credential is the
    // declared persona's own), and mark the exchange evidence-invalid.
    if (
      personaHandle &&
      s.vaultCookies.size > 0 &&
      this.notePersonaSessionSharing({
        origin: url.origin,
        persona: personaHandle,
        cookies: s.vaultCookies,
        runId: this.resolveScopeRunKey(req, grant),
        ...((this.options.storage ?? grant.storage)
          ? { storage: (this.options.storage ?? grant.storage)! }
          : {}),
      })
    ) {
      // Fail closed: the request would be answered from another persona's session, so both the
      // bytes on the wire and any claim drawn from them belong to the wrong actor. Send nothing.
      hop.deny(
        `Persona scope mismatch: the credential for "${personaHandle}" is the session of another persona; no request was sent. Re-mint this persona's login before scanning.`,
      )
    }
    const personaUpdatedAtMs = Math.max(
      personaVaultUpdatedAtMs(personaHandle ? grant.personas?.get(personaHandle) : undefined),
      s.effectivePersona.isolatedMintedAt,
    )
    const jarVaultRefreshedAtMs = jar?.vaultRefreshedAt ?? 0
    const binding = mergeJarAndVaultCookieMaps({
      jarCookieByName,
      vaultCookies: s.vaultCookies,
      supersedes: (entry, vaultVal) =>
        jarCookieSupersedesVault(entry, vaultVal, personaUpdatedAtMs, jarVaultRefreshedAtMs),
    })
    if (binding.mergedCookies.size > 0) {
      this.setOutboundHeader(
        s.outboundHeaders,
        'Cookie',
        [...binding.mergedCookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '),
      )
    }
    return binding
  }

  /**
   * The session the hop EFFECTIVELY rides for the session-end shield: shared (incl. a failed isolated mint that fell
   * back to the shared headers), else the minted isolated session against every other host-custody value of the run.
   */
  protected sessionEndCustody(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
  ): SessionEndCustody {
    const sessionHeaders = s.effectivePersona.personaHeaders
    if (s.effectivePersona.isolatedKey === null || !s.personaHandle || !sessionHeaders)
      return SHARED_SESSION_END_CUSTODY
    const hostCustody = this.hopHostCustody(s, req, grant)
    return mintedSessionEndCustody({ personaHandle: s.personaHandle, sessionHeaders, hostCustody })
  }

  /** Every host-custody credential value of the hop's run (vault personas, run secrets, principal, isolated login
   * generations and minted custody). */
  private hopHostCustody(s: ExchangeHopState, req: BrokerHttpRequest, grant: Grant): NamedSecret[] {
    const runKey = this.resolveScopeRunKey(req, grant)
    const principals = getPrincipalCustodyStore(runKey)?.scrubDescriptors() ?? []
    const generations = this.isolatedSessions.generationCustody(runKey)
    return [
      ...s.secrets,
      ...this.getRegisteredSecrets(runKey),
      ...principals,
      ...generations,
      ...s.extraSecrets,
    ]
  }

  /**
   * Per-hop ON-WIRE account custody (`broker-session-generations.ts`): a hop carrying persona credentials rides a
   * `shared_immutable` scan persona account; an unbound hop is `round_owned_rotatable` unless a carrier holds custody,
   * carrying whether its target names a shared persona's attested own principal id (refused by the shield).
   */
  protected hopAccountCustody(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    request: SessionEndRequest,
    carriesPersona: boolean,
  ): AccountCustody {
    if (carriesPersona) return SHARED_IMMUTABLE_ACCOUNT
    const shared = this.authCustody.selfPrincipals.sharedPrincipalAddressedBy(
      this.resolveScopeRunKey(req, grant),
      s.url.pathname,
    )
    return unboundRequestAccountCustody(request, this.hopHostCustody(s, req, grant), shared)
  }

  /**
   * C104a E4 Step 4b pre-send custody: `held` only for a hop riding NO persona that re-enters its caller's live
   * exclusive hold (`leaseToken` on the lease's own origin, `holding` on the run barrier) under a non-blank assignment,
   * with that assignment's own isolated login generations; anything else (or an unknown lease) is `unheld`.
   */
  protected isolatedRevocationCustody(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    carriesPersona: boolean,
  ): IsolatedRevocationCustody {
    const assignment = req.assignmentId?.trim() ?? ''
    const token = req.leaseToken
    if (carriesPersona || !token || !assignment || s.url.origin !== s.initialOrigin)
      return UNHELD_ISOLATED_REVOCATION
    const runKey = this.resolveScopeRunKey(req, grant)
    let holding: boolean
    try {
      holding = this.originQuiesce.holdDeadlineMs(runKey, token).kind === 'holding'
    } catch {
      return UNHELD_ISOLATED_REVOCATION // unknown / disposed lease: fail closed (enterHop surfaces the barrier error)
    }
    if (!holding) return UNHELD_ISOLATED_REVOCATION
    const roundOwnedGenerations = this.isolatedSessions.roundOwnedGenerations(runKey, assignment)
    return { kind: 'held', roundOwnedGenerations, hostCustody: this.hopHostCustody(s, req, grant) }
  }

  /**
   * Route-scope, target-class and run telemetry for the hop, then the admission-bounded slot lease
   * (`ctx.hop.release`). The wire deadline restarts after admission. Returns the pinned address.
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
      /** The caller's `executePreparedHttp` concurrency option (H2 never bypasses). */
      slot: Pick<Parameters<RequestBroker['executePreparedHttp']>[4], 'bypassConcurrency'>
    },
  ): Promise<PublicAddress> {
    s.hopRouteTemplate = routeScopeForHop(lease.method, s.url.pathname, s.outboundHeaders)
    const chosenAddress = preferredPinnedAddress(s.addresses)
    const targetClassOverride = this.resolveTargetClassOverride(grant)
    s.hopTargetClass = classifyTargetClass(s.url.origin, {
      allowLocalLab: s.localLab,
      ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
    })
    const scopeRunKey = this.resolveScopeRunKey(req, grant)
    s.telemetryRunId = scopeRunKey === 'default' ? null : scopeRunKey
    // Self-brick quarantine (shared session), own-principal mutation (any session of the account), degraded fence.
    const custodyDenial = this.authCustody.preWireDenial(
      {
        ...{ runKey: scopeRunKey, handle: s.includePersona ? (s.personaHandle ?? null) : null },
        ...{ isolated: s.effectivePersona.isolatedKey !== null, method: lease.method },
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
    // Effective-isolation re-check: admission saw only the DECLARED isolated session; an unisolatable persona rides the
    // shared persona headers, so its session end is denied here; a minted one proves every carrier against custody.
    const guardPath = `${s.url.pathname}${s.url.search}`
    const hasMultipart = (req.multipartParts?.length ?? 0) > 0
    const guardBody = sessionEndBodyOf(lease.body, s.cleanHeaders, hasMultipart)
    const guardCarriers = {
      pathAndQuery: guardPath,
      body: guardBody,
      callerHeaders: s.cleanHeaders,
    }
    const personaHandle = s.includePersona ? s.personaHandle : null
    const guard = sessionGuardDecision(
      {
        ...{ method: lease.method, personaHandle, authMutation: req.authMutation },
        ...{ allowSessionDestructive: req.allowSessionDestructive, headers: s.cleanHeaders },
        ...{ body: lease.body, multipartParts: req.multipartParts },
      },
      guardPath,
      this.sessionEndCustody(s, req, grant),
      this.hopAccountCustody(s, req, grant, guardCarriers, Boolean(personaHandle)),
      this.isolatedRevocationCustody(s, req, grant, Boolean(personaHandle)),
    )
    if (guard.kind === 'denied')
      this.denyExchangeHop(s, req, grant, lease.method, guard.reason, 'session_destructive_logout')
    const storage = this.options.storage ?? grant.storage
    recordSessionGuardAdmission(
      (kind, message, detail) => storage?.event?.(s.telemetryRunId, kind, message, detail),
      guard,
      { method: lease.method, url: s.url },
    )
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
    s.signal ??= lease.signal
    s.deadline = AbortSignal.any([lease.signal, AbortSignal.timeout(s.timeoutMs)]) // wire clock starts after admission
    return chosenAddress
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

  /** EXP-B3A: run-wide persona cookie re-issues (read by the vault `SameSite` attestation). */
  private readonly vaultCookieReissues = new VaultCookieReissueLedger()

  /** Per-run cleanup also releases the run's persona-keeper entries (the broker outlives runs). */
  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.personaKeeper?.disposeRun(normalizeRunKey(runId))
    this.vaultCookieReissues.disposeRun(normalizeRunKey(runId))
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
    const isolatedKey = s.effectivePersona.isolatedKey
    const persona = grant.personas?.get(personaHandle)
    const method = ctx.hop.method ?? req.method
    const signal = classifyBrokerSession(wire, s.response, method, persona)
    if (signal.blocked || signal.inconclusive) return null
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
    const shared = isolatedKey === null
    if (signal.expired && shared && this.authCustody.supersedingGeneration(exchange) !== null)
      s.evidenceInvalid = 'stale_generation'
    const recovery = await runPersonaSessionSentinel({
      ...{ keeper: this.personaSessionKeeper(), custody: this.authCustody, exchange, signal },
      ...{ isolated: !shared, callerSignal: s.signal },
      callerRevocation: req.allowSessionDestructive === true,
      // A mutated credential's rejection is the probe's evidence: an auth-mutated hop never re-auths or retries.
      autoReauth: req.disableAutoReauth !== true && !reauthAttempted && !req.authMutation,
      livenessProbe: req.probeClass === PERSONA_LIVENESS_PROBE_CLASS,
      response: {
        ...{ headers: normalizeHeaders(s.response.headers), body: s.response.body ?? '' },
        mediaType: s.obs.mediaType,
      },
      personaHeaders: s.personaHeaders,
      host: this.brokerCustodyHost(req, grant, personaHandle, s.signal, s.deadline),
      refresh: !handler
        ? null
        : flightSignal =>
            this.refreshPersonaHeadersForRetry({
              ...{ req, grant, personaHandle, isolatedKey, jar: s.jar, callerSignal: flightSignal },
              prepared: s.prepared, // request-time `personaServedGeneration` = the 401's re-auth dedup baseline
              urlOrigin: s.url.origin,
            }),
      clearJoinedJar: rebuilt => this.clearRefreshedJarCookies(s.jar, rebuilt),
    })
    // A recovery that kept the credential in the persona (stale generation, bundle carrier) retries on its current one.
    const current = recovery?.kind === 'recovered' && !recovery.rebuilt && shared && persona
    const rebuilt = current ? buildPersonaHeader(persona, s.initialOrigin) : null
    return rebuilt ? { kind: 'recovered' as const, rebuilt: { ...rebuilt } } : recovery
  }

  /** Capture response Set-Cookie / CSRF sources into the session jar (retired/transient values are redacted). */
  protected captureExchangeJar(
    s: ExchangeHopState,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    body: string | Buffer | undefined,
  ): void {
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
      const captured = { mediaType: s.obs.mediaType, text: s.response.body ?? '' }
      const host = this.jarCaptureHost()
      captureJarCookiesAndCsrf(host, s.jar, s.url, s.response, captured, s.vaultCookies, opts)
      s.extraSecrets.push(...opts.retiredSecrets, ...opts.transientSecrets)
    }
  }

  /** Capture the pre-redaction response body (the dead `gn2o_` marker scan was deleted). */
  protected scanExchangeSecondOrder(s: ExchangeHopState, _req: BrokerHttpRequest, _g: Grant): void {
    s.rawBody = s.response.body ?? ''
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
          headers: { ...rawResponseHeaders },
          redactionSecrets: [...effectiveSecrets],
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
    const wireAuth = projectWireAuthCustody(this.wireAuthCustody, store, runKey, {
      outboundHeaders,
      attestedHeaderNames: s.wireCredentialProvenance.vaultHeaderNames,
      url,
      secrets: effectiveSecrets,
      rawResponseHeaders: response.headers,
      nowMs: this.now(),
    })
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
    return {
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
      bodyTruncated: responseBodyCaptureTruncated(custody, response.bodyTruncated === true),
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
      durationMs: Date.now() - s.started,
      wireCredentialProvenance: s.wireCredentialProvenance,
      csrfWireCarriers: hops.csrfCarriers,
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
      ...projectBrokerSseCapture(store, runKey, response.sseCapture, effectiveSecrets, sseOpen),
      ...wire,
      wireAuth,
    }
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
      includePersona: false,
      quiesceStamp: null,
      quiesceAdmitted: false,
      evidenceInvalid: null,
      rawBody: '',
      wireRequestBody: null,
      extraSecrets: [],
      defaultRps: (grant.tier ?? 1) === 3 ? 3 : defaultMaxRpsPerOrigin,
    }
  }
}
