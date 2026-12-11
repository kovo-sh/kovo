/**
 * Request-broker exchange-stage layer: the mutable per-exchange hop state and the stage steps the
 * HTTP/1.1 and HTTP/2 exchange hooks share (persona/jar cookie binding, slot lease, response
 * observation, session refresh, jar + CSRF capture, raw-body capture, redaction projection).
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import {
  type injectPersonaHeadersOntoOutbound,
  mergeJarAndVaultCookieMaps,
  personaSessionKeeperKey,
  selectEligibleJarCookies,
} from '../../broker-session-isolation.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import { type NamedSecret, redact, redactHeaders } from '../../redact.ts'
import { classifyTargetClass, type TargetClass } from '../../target-load-policy.ts'
import { classifyBrokerSession } from './broker-session-liveness.ts'
import { PERSONA_LIVENESS_PROBE_CLASS, runPersonaSessionSentinel } from './persona-auth-custody.ts'
import { PersonaSessionKeeper } from '../auth/session-liveness.ts'
import { type GlobalKillSwitch, KillSwitchTrippedError } from '../../kill-switch.ts'
import type { ExchangeCtx } from './spi.ts'
import { bodyPreviewLimit } from './wire-helpers.ts'
import {
  emitBinaryCustodyEvents,
  headersExceedCeiling,
  projectResponseBodyCustody,
} from './broker-response-custody.ts'
import { computeCredentialFingerprint } from './origin-budget-breaker.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { observed, parseSetCookies, preferredPinnedAddress } from './broker-helpers.ts'
import {
  cookieDomainMatches,
  cookiePathMatches,
  jarCookieSupersedesVault,
  normalizeCookiePath,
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
  type BrokerRequestBodyProjection,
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
import { sha256Hex } from './broker-ephemeral-tokens.ts'
import {
  CSRF_RESPONSE_HEADER_NAMES,
  csrfCookieNameRegex,
  extractCsrfFromBody,
} from '../../core/http/csrf-extract.ts'
import { BrokerWsBase } from './broker-ws.ts'
import { sessionDestructiveLogoutDenial } from './session-destructive-path.ts'
import {
  mintedSessionEndCustody,
  SHARED_SESSION_END_CUSTODY,
  type SessionEndCustody,
} from './session-end-carriers.ts'
import { getPrincipalCustodyStore } from '../custody/principal.ts'
import type { Grant, JarKeyScope, RequestBroker } from './broker.ts'

export { SOFT200_RPC_REAUTH_CHECKED_EVENT } from './persona-auth-custody.ts'

type PreparedHttp = ReturnType<RequestBroker['prepareHttpRequest']>

/**
 * Redacted request-body projection: scrub registered/persona secrets (and secret-shaped values) from the whole body
 * first, then clip to the exchange's existing body ceiling so a secret straddling the cut can never leak a prefix.
 * An absent or empty body projects to `null`.
 */
export function projectRequestBody(
  body: string | Buffer | null,
  secrets: readonly NamedSecret[],
  maxBytes: number,
): BrokerRequestBodyProjection | null {
  if (body === null || body.length === 0) return null
  const wireBytes = typeof body === 'string' ? Buffer.byteLength(body) : body.byteLength
  const scrubbed = Buffer.from(
    redact(typeof body === 'string' ? body : body.toString('utf8'), secrets),
  )
  const truncated = scrubbed.byteLength > maxBytes
  return {
    text: (truncated ? scrubbed.subarray(0, maxBytes) : scrubbed).toString('utf8'),
    wireBytes,
    truncated,
  }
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
  protected abstract readHtmlAttr(
    ...args: Parameters<RequestBroker['readHtmlAttr']>
  ): ReturnType<RequestBroker['readHtmlAttr']>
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

  protected storeJarCookiesAndCsrf(
    jar: SessionJar,
    url: URL,
    response: RawHttpResponse,
    mediaType: string,
    vaultCookiesAtRequest?: ReadonlyMap<string, string>,
    storage?: SecondOrderStore,
    wasMutating = false,
  ): { retiredSecrets: NamedSecret[]; transientSecrets: NamedSecret[] } {
    const retiredSecrets: NamedSecret[] = []
    const transientSecrets: NamedSecret[] = []
    const bindOpts = { storage, wasMutating, retiredSecrets, transientSecrets }
    const maxCookies = Math.max(1, Math.min(this.options.maxCookiesPerJar ?? 32, 64))
    const parsedEntries = parseSetCookieHeaderEntries(response.headers, url)
    const csrfPathPrefix = normalizeCookiePath(undefined, url.pathname)
    const csrfMapKey = `${url.origin}\0${csrfPathPrefix}`

    for (const item of parsedEntries) {
      const cookieSlot = `cookie:${item.entry.key}`
      if (item.action === 'delete') {
        this.releaseJarSecretSlot(jar, cookieSlot, retiredSecrets)
        jar.cookies.delete(item.entry.key)
        continue
      }
      const existing = jar.cookies.get(item.entry.key)
      if (!existing && jar.cookies.size >= maxCookies) {
        while (jar.cookies.size >= maxCookies) {
          const oldest = jar.cookies.keys().next().value
          if (oldest === undefined) break
          this.releaseJarSecretSlot(jar, `cookie:${oldest}`, retiredSecrets)
          jar.cookies.delete(oldest)
        }
      }
      // Register/replace secret BEFORE persisting cookie so a redaction-cap overflow fails closed.
      const bound = this.bindJarSecretSlot(
        jar,
        cookieSlot,
        `jar:${jar.session}:${item.entry.name}`,
        item.entry.value,
        bindOpts,
      )
      if (!bound) continue
      item.entry.writeCount = (existing?.writeCount ?? 0) + 1
      item.entry.rotatedFromResponse = true
      item.entry.vaultValueAtWrite = vaultCookiesAtRequest?.get(item.entry.name)
      if (existing) {
        jar.cookies.delete(item.entry.key)
      }
      jar.cookies.set(item.entry.key, item.entry)

      if (csrfCookieNameRegex.test(item.entry.name) && item.entry.value) {
        this.writeJarCsrfToken(
          jar,
          csrfMapKey,
          {
            value: this.decodeCsrfToken(item.entry.value),
            sourceKind: 'cookie',
            detectedName: item.entry.name,
          },
          bindOpts,
        )
      }
    }

    // Response-header CSRF sources (double-submit / Next.js / XSRF variants).
    for (const headerName of CSRF_RESPONSE_HEADER_NAMES) {
      const raw = response.headers[headerName]
      const value = Array.isArray(raw) ? raw[0] : raw
      if (!value || !value.trim()) continue
      this.writeJarCsrfToken(
        jar,
        csrfMapKey,
        {
          value: this.decodeCsrfToken(value.trim()),
          sourceKind: 'header',
          detectedName: headerName,
        },
        bindOpts,
      )
      break
    }

    const bodyCsrf = extractCsrfFromBody(mediaType, response.body ?? '', (tag, attrName) =>
      this.readHtmlAttr(tag, attrName),
    )
    if (bodyCsrf)
      this.writeJarCsrfToken(
        jar,
        csrfMapKey,
        { ...bodyCsrf, value: this.decodeCsrfToken(bodyCsrf.value) },
        bindOpts,
        bodyCsrf.value,
      )

    return { retiredSecrets, transientSecrets }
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
    const jar = this.sessionJars.get(resolveJarKey(persona).jarKey),
      value = this.decodeCsrfToken(token.trim())
    const url = URL.canParse(origin) ? new URL(origin) : null
    if (!jar || !url || !value) return null
    const bindOpts = { wasMutating: false, retiredSecrets: [], transientSecrets: [] }
    return (
      this.writeJarCsrfToken(
        jar,
        `${url.origin}\0${normalizeCookiePath(undefined, url.pathname)}`,
        { value, sourceKind: source, detectedName: `observed_${source}` },
        bindOpts,
      )?.generation ?? null
    )
  }

  private collectVaultSecretDigests(req: BrokerHttpRequest, grant: Grant): Set<string> {
    const digests = new Set<string>()
    const addSecret = (raw: string | undefined) => {
      if (!raw || raw.length < 8) return
      digests.add(sha256Hex(raw))
      const stripped = raw.replace(/^Bearer\s+/i, '').trim()
      if (stripped && stripped !== raw && stripped.length >= 8) {
        digests.add(sha256Hex(stripped))
      }
    }
    for (const s of this.collectRequestSecrets(req, grant)) addSecret(s.value)
    for (const s of this.getRegisteredSecrets(this.resolveScopeRunKey(req, grant)))
      addSecret(s.value)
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

  /** Audit + throw `BrokerDenied` for the exchange's current hop (`method` is the hop's active method). */
  protected denyExchangeHop(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    message: string,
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
    throw new BrokerDenied(message)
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
      domainMatches: cookieDomainMatches,
      pathMatches: cookiePathMatches,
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
    const runKey = this.resolveScopeRunKey(req, grant)
    return mintedSessionEndCustody({
      personaHandle: s.personaHandle,
      sessionHeaders,
      hostCustody: [
        ...s.secrets,
        ...this.getRegisteredSecrets(runKey),
        ...(getPrincipalCustodyStore(runKey)?.scrubDescriptors() ?? []),
        ...s.extraSecrets,
      ],
    })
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
    // A mutation that preceded a confirmed death of this shared persona session stays quarantined for the run.
    const shared =
      s.includePersona && !s.effectivePersona.isolatedKey && !req.allowSessionDestructive
    const brickKey =
      shared && s.personaHandle ? personaSessionKeeperKey(scopeRunKey, s.personaHandle, null) : null
    const template = routeCircuitKey(s.url.origin, s.hopRouteTemplate)
    const brick = this.authCustody.selfBrickDenial(brickKey, lease.method, template)
    if (brick) this.denyExchangeHop(s, req, grant, lease.method, brick)
    // Own-principal mutation on the shared session (another principal / isolated session stays admitted).
    const selfIds = this.authCustody.selfPrincipals
    const ownCred =
      brickKey && s.personaHandle && !req.authMutation
        ? selfIds.ownPrincipalMutationDenial(
            scopeRunKey,
            s.personaHandle,
            lease.method,
            s.url.pathname,
          )
        : null
    if (ownCred) this.denyExchangeHop(s, req, grant, lease.method, ownCred)
    // Effective-isolation re-check: admission saw only the DECLARED isolated session; a failed isolated mint rides the
    // shared persona headers, so its session end is denied here; a minted one proves every carrier against custody.
    const ended = sessionDestructiveLogoutDenial(
      {
        method: lease.method,
        personaHandle: s.includePersona ? s.personaHandle : null,
        authMutation: req.authMutation,
        allowSessionDestructive: req.allowSessionDestructive,
        headers: s.cleanHeaders,
        body: lease.body,
        multipartParts: req.multipartParts,
      },
      `${s.url.pathname}${s.url.search}`,
      this.sessionEndCustody(s, req, grant),
    )
    if (ended) this.denyExchangeHop(s, req, grant, lease.method, ended.reason)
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

  /** Per-run cleanup also releases the run's persona-keeper entries (the broker outlives runs). */
  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.personaKeeper?.disposeRun(normalizeRunKey(runId))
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
    }
    const shared = isolatedKey === null
    if (signal.expired && shared && this.authCustody.supersedingGeneration(exchange) !== null)
      s.evidenceInvalid = 'stale_generation'
    const recovery = await runPersonaSessionSentinel({
      ...{ keeper: this.personaSessionKeeper(), custody: this.authCustody, exchange, signal },
      isolated: !shared,
      pathname: s.url.pathname,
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
        : () =>
            this.refreshPersonaHeadersForRetry({
              ...{ req, grant, personaHandle, isolatedKey, jar: s.jar, callerSignal: s.signal },
              prepared: s.prepared, // request-time `personaServedGeneration` = the 401's re-auth dedup baseline
              urlOrigin: s.url.origin,
            }),
      clearJoinedJar: rebuilt => this.clearRefreshedJarCookies(s.jar, rebuilt),
    })
    // A recovery that kept the credential in the persona (stale generation, bundle carrier) retries on its current one.
    const current = recovery?.ok && !recovery.rebuilt && shared && persona
    const rebuilt = current ? buildPersonaHeader(persona, s.initialOrigin) : null
    return rebuilt ? { ok: true, rebuilt: { ...rebuilt } } : recovery
  }

  /** Capture response Set-Cookie / CSRF sources into the session jar (retired/transient values are redacted). */
  protected captureExchangeJar(
    s: ExchangeHopState,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    body: string | Buffer | undefined,
  ): void {
    if (s.jar) {
      const jarDelta = this.storeJarCookiesAndCsrf(
        s.jar,
        s.url,
        s.response,
        s.obs.mediaType,
        s.vaultCookies,
        this.options.storage ?? grant.storage,
        this.isMutatingMethod(method, typeof body === 'string' ? body : undefined),
      )
      s.extraSecrets.push(...jarDelta.retiredSecrets, ...jarDelta.transientSecrets)
    }
  }

  /** Capture the pre-redaction response body (the dead `gn2o_` marker scan was deleted). */
  protected scanExchangeSecondOrder(
    s: ExchangeHopState,
    _req: BrokerHttpRequest,
    _grant: Grant,
  ): void {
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
    },
  ): BrokerExchangeResult {
    const { response, rawBody, url, personaHandle, outboundHeaders, obs } = s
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
        req.onRawResponse({ body: rawBody, headers: { ...rawResponseHeaders } })
      } catch {
        /* host hook must never abort exchange */
      }
    }
    const secretMatches = collectExchangeSecretMatches(
      rawBody,
      rawResponseHeaders,
      effectiveSecrets,
    )
    const safeBody = redact(rawBody, effectiveSecrets)
    const bodyBytes = response.bodyBytes ?? Buffer.byteLength(rawBody)
    const custody = projectResponseBodyCustody(response.rawBytes, {
      rawBody,
      safeBody,
      effectiveSecrets,
    })
    emitBinaryCustodyEvents(this.options.storage ?? grant.storage, runKey, custody, bodyBytes)
    const scrubbedReqHeaders = redactHeaders(normalizeHeaders(outboundHeaders), effectiveSecrets)
    if (hops.injectedCsrfHeaderName && hops.injectedCsrfHeaderName in scrubbedReqHeaders) {
      scrubbedReqHeaders[hops.injectedCsrfHeaderName] = '[redacted]'
    }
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
      reqHeaders: scrubbedReqHeaders,
      respHeaders: redactHeaders(rawResponseHeaders, effectiveSecrets),
      setCookies: parseSetCookies(response.headers),
      bodyPreview: safeBody.slice(0, bodyPreviewLimit),
      body: safeBody,
      bodySha256: custody.bodySha256,
      bodyBytes,
      bodyTruncated: Boolean(response.bodyTruncated),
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
      credentialFingerprint: computeWireCredentialFingerprint(
        outboundHeaders,
        personaHandle ?? null,
        s.wireCredentialProvenance,
      ),
      principalCredentialFingerprint: computeCredentialFingerprint(
        outboundHeaders,
        s.wireCredentialProvenance.vaultHeaderNames,
      ),
      ...(response.egressIp ? { egressIp: response.egressIp } : {}),
      secretMatches,
      ...(response.tls ? { tls: response.tls } : {}),
      observation: obs,
      ...(s.quiesceStamp ? { originQuiesce: s.quiesceStamp } : {}),
      ...(s.evidenceInvalid ? { evidenceInvalid: s.evidenceInvalid } : {}),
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
