/**
 * Request-broker HTTP preparation layer: request preparation, cache-buster validation, persona header
 * resolution and refresh, synthetic auth mutations, and the exchange-pipeline runner.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { requireCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { createHash, createHmac, createPublicKey } from 'node:crypto'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { bearerToken68 } from '../../core/http/auth-credentials.ts'
import { cacheBusterValueRegex } from '../../../replay-spec.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import {
  CANONICAL_LOGIN,
  resolveEffectiveBrokerPersonaHeaders,
  type ServedIsolatedLogin,
} from '../../broker-session-isolation.ts'
import { reauthSurface, refreshBrokerPersonaHeadersForRetry } from './broker-reauth-recovery.ts'
import {
  type CredentialGeneration,
  credentialGeneration,
  UNATTRIBUTED_GENERATION,
} from '../auth/persona-auth-types.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  type AdmissionDecision,
  hasDestructiveContent,
  isSyntheticAuthMutation,
  resolveSyntheticApiKeyHeaderName,
  SYNTHETIC_INVALID_API_KEY_PREFIX,
  SYNTHETIC_INVALID_BEARER_PREFIX,
} from './request-admission.ts'
import { createExchangeCtx, runExchangePipeline } from './pipeline.ts'
import type { ExchangeCtx, ExchangeHooks, ExchangeRequest } from './spi.ts'
import { unwrapOrThrow } from '../../core/fx/index.ts'
import { BrokerAdmissionBase } from './broker-admission.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { parseCookieHeaderPairs, type SessionJar } from './broker-jar.ts'
import { canonicalizeCallerHeaders } from './broker-helpers.ts'
import {
  admissionViewOf,
  decodeBrokerBodyBase64,
  sealWireRequestBody,
  wirePayloadOf,
} from './broker-wire-body.ts'
import {
  assertJkuCanaryUrlAllowed,
  decodeJwtSegmentJson,
  encodeJwtJson,
} from './broker-jwt-mutation.ts'
import type { WireRequestBody } from '../../core/http/wire-contracts.ts'
import { isBrokerDenied } from './broker-denial.ts'
import {
  type BrokerAuditMeta,
  BrokerDenied,
  type BrokerHttpRequest,
  stageOutboundHeaders,
  toBrokerDenied,
} from './broker-types.ts'
import { PersonaAuthTally, type QuiesceHopGrant, quiesceWorkerId } from './broker-origin-quiesce.ts'
import { PERSONA_DEGRADED_REASON } from './persona-degraded-fence.ts'
import type { CustodyDenialCode } from './persona-principal-vetoes.ts'
import type { Grant, RequestBroker } from './broker.ts'
import type { AdmittedRequestTarget } from './admitted-request-target.ts'
import { recordAdmittedExecUpload } from './admitted-upload-body.ts'

/**
 * Closed `reasonCode` on every broker-local `BrokerDenied` (the seam refusal / prove telemetry surface it, never null):
 * the admission class where the refusal is one, else the broker-local check that fired.
 */
export type BrokerLocalDenialCode =
  | CustodyDenialCode
  | 'request_body_refused'
  | 'cache_buster_missing'
  | 'cache_buster_reused'
  | 'persona_not_approved'
  | 'persona_origin_not_allowed'
  | 'persona_session_inactive'
  | 'persona_unresolved'
  | 'isolated_session_mint_failed'
  | 'auth_mutation_refused'
  | 'exchange_hop_refused'
  | 'redirect_limit'
  | 'malformed_location'
  | 'fork_scope_unsupported'
  | 'fork_unavailable'

const defaultRequestTimeoutMs = 30_000

/** HTTP preparation and auth-mutation layer of `RequestBroker`. */
export abstract class BrokerHttpBase extends BrokerAdmissionBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  abstract executeHttp(
    ...args: Parameters<RequestBroker['executeHttp']>
  ): ReturnType<RequestBroker['executeHttp']>
  protected abstract collectRequestSecrets(
    ...args: Parameters<RequestBroker['collectRequestSecrets']>
  ): ReturnType<RequestBroker['collectRequestSecrets']>
  protected abstract probeIsolatedSiblingMint(
    ...args: Parameters<RequestBroker['probeIsolatedSiblingMint']>
  ): ReturnType<RequestBroker['probeIsolatedSiblingMint']>

  /** C47: per-run persona auth custody v2 outcome counters (`broker.persona_auth.*`). */
  protected readonly personaAuthTally = new PersonaAuthTally()

  protected prepareHttpRequest(
    req: BrokerHttpRequest,
    grant: Grant,
    options: {
      raceBurst?: boolean
      preAdmitted?: AdmissionDecision | undefined
    } = {},
  ): {
    initialOrigin: CanonicalOrigin
    url: URL
    target: AdmittedRequestTarget | undefined
    localLab: boolean
    personaHandle: string | undefined
    resolvedPersonaHeaders: Record<string, string> | undefined
    /** Pool generation `resolvedPersonaHeaders` was built from (stamped in the same tick). */
    servedGeneration: CredentialGeneration
    syntheticAuthHeader?: { name: string; value: string }
    cleanHeaders: Record<string, string>
    ephemeralObservedAuth: boolean
    preparedBody: string | Buffer | undefined
    secrets: NamedSecret[]
    followRedirects: boolean
    hasCompressedBody: boolean
    maxRps: number
    timeoutMs: number
  } {
    const tier = grant.tier ?? 1
    const { scopeRunId, advanceToRevision } = unwrapOrThrow(
      this.tryCheckGrantScope(req, grant),
      toBrokerDenied,
    )
    if (advanceToRevision !== undefined) this.revokeScope(scopeRunId, advanceToRevision)

    const personaHandle = req.persona ?? req.personaHandle
    const usesRedactionRegistry =
      req.session !== undefined ||
      (personaHandle !== undefined && req.csrfBind !== undefined) ||
      Boolean(req.authMutation)
    this.assertRedactionCapacityBeforeSend(scopeRunId, req, grant, usesRedactionRegistry)
    const syntheticAuth = isSyntheticAuthMutation(req.authMutation)
    const binaryBody = this.auditedBodyStage(req, grant, req.origin, personaHandle, () =>
      decodeBrokerBodyBase64(req, options.preAdmitted !== undefined),
    )
    const admissionReq = this.toAdmissionRequest(admissionViewOf(req, binaryBody), options, grant)
    const auditCtx = {
      pathAndQuery: req.pathAndQuery,
      persona: personaHandle,
      secrets: req.secrets,
      runId: req.runId,
    }

    // Pre-flight static admission: persona / cache-buster checks fail before consuming Tier-3 grants.
    let decision = options.preAdmitted
    if (
      !decision &&
      ((personaHandle && !syntheticAuth) ||
        req.probeClass === 'cache_poison_deception' ||
        req.probeClass === 'cache_differential')
    ) {
      const pre = this.admissionEngine.admit(admissionReq, grant, { evaluateConsumingHooks: false })
      this.enforceAdmission(pre, auditCtx, grant)
      const preOrigin = requireCanonicalOrigin(pre.normalizedOrigin)
      const preUrl = pre.parsedUrl
      if (req.probeClass === 'cache_poison_deception' || req.probeClass === 'cache_differential') {
        this.validateCacheBuster(req, preUrl, preOrigin, personaHandle, grant)
      }
      if (personaHandle && !syntheticAuth) {
        this.resolvePersonaHeadersForRequest(req, grant, preOrigin, personaHandle)
      }
    }

    if (!decision) {
      decision = this.admissionEngine.admit(admissionReq, grant)
    }
    this.enforceAdmission(decision, auditCtx, grant)

    const initialOrigin = requireCanonicalOrigin(decision.normalizedOrigin)
    const url = decision.parsedUrl
    const target = decision.target
    recordAdmittedExecUpload(
      grant.storage ?? this.options.storage,
      this.resolveScopeRunKey(req, grant),
      decision.uploadBody,
    )
    const localLab = Boolean(decision.localLab)
    const hasCompressedBody = Boolean(decision.classification?.hasCompressedBody)

    if (
      options.preAdmitted &&
      (req.probeClass === 'cache_poison_deception' || req.probeClass === 'cache_differential')
    ) {
      this.validateCacheBuster(req, url, initialOrigin, personaHandle, grant)
    }
    const resolvedPersonaHeaders =
      personaHandle && !syntheticAuth
        ? this.resolvePersonaHeadersForRequest(req, grant, initialOrigin, personaHandle)
        : undefined
    const servedGeneration = this.servedGenerationOf(grant, personaHandle)

    const cleanHeaders = stageOutboundHeaders(
      decision.normalizedHeaders ??
        canonicalizeCallerHeaders(req.headers, {
          allowSelfMintedBearer: true,
          allowSyntheticInvalidProbe: !personaHandle,
          ...(admissionReq.isAuthorizedEphemeralBearer
            ? { isAuthorizedEphemeralBearer: admissionReq.isAuthorizedEphemeralBearer }
            : {}),
          ...(admissionReq.isLedgerDerivedJws
            ? { isLedgerDerivedJws: admissionReq.isLedgerDerivedJws }
            : {}),
          ...(admissionReq.isRedeemedToken
            ? { isRedeemedToken: admissionReq.isRedeemedToken }
            : {}),
        }),
    )
    const ephemeralObservedAuth = Boolean(decision.ephemeralObservedAuth)
    const sealed = this.auditedBodyStage(req, grant, initialOrigin, personaHandle, () =>
      sealWireRequestBody(req, binaryBody, cleanHeaders),
    )
    const preparedBody = wirePayloadOf(sealed)
    this.emitBinaryBodyEvent(req, grant, sealed)

    const timeoutMs = Math.max(1_000, Math.min(req.timeoutMs ?? defaultRequestTimeoutMs, 60_000))
    const secrets = this.collectRequestSecrets(req, grant)
    // A raw binary body is never replayed onto a redirect hop (hop admission cannot read it); an ambiguous target is one hop.
    const followRedirects =
      target?.kind === 'ambiguous' || binaryBody ? false : (req.followRedirects ?? true)
    const defaultRps = tier === 3 ? 3 : defaultMaxRpsPerOrigin
    const maxRps = resolveGrantMaxRps(grant, defaultRps)

    return {
      initialOrigin,
      url,
      target,
      localLab,
      personaHandle,
      resolvedPersonaHeaders,
      servedGeneration,
      cleanHeaders,
      ephemeralObservedAuth,
      preparedBody,
      secrets,
      followRedirects,
      hasCompressedBody,
      maxRps,
      timeoutMs,
    }
  }

  /** Pool generation of the credential `personaHandle`'s headers were last built from. */
  protected servedGenerationOf(
    grant: Grant,
    personaHandle: string | undefined,
  ): CredentialGeneration {
    const served = personaHandle && grant.personas?.get(personaHandle)?.session?.generation
    return served ? credentialGeneration(served) : UNATTRIBUTED_GENERATION
  }

  /** Run one body-staging step; a refusal is audited (secret-free) before it propagates. */
  private auditedBodyStage<T>(
    req: BrokerHttpRequest,
    grant: Grant,
    origin: string,
    personaHandle: string | undefined,
    stage: () => T,
  ): T {
    try {
      return stage()
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err)
      const audit: BrokerAuditMeta = {
        reasonCode: 'broker_denied',
        reason,
        method: req.method,
        path: req.pathAndQuery,
      }
      const detail = personaHandle ? { ...audit, persona: personaHandle } : audit
      this.auditDenied(grant, origin, detail, req.secrets)
      const untyped = isBrokerDenied(err) && err.reasonCode === undefined
      throw untyped
        ? new BrokerDenied(reason, 'request_body_refused' satisfies BrokerLocalDenialCode)
        : err
    }
  }

  /** Best-effort structured event for one binary body (multipart or raw) sealed for the wire (never throws). */
  private emitBinaryBodyEvent(req: BrokerHttpRequest, grant: Grant, body: WireRequestBody): void {
    if (body.kind !== 'bytes') return
    const { wireBytes, contentType, partCount, binaryPartCount } = body
    try {
      const runKey = this.resolveScopeRunKey(req, grant)
      const store = grant.storage ?? this.options.storage
      store?.event(
        runKey === 'default' ? null : runKey,
        'verify.transport.binary_multipart_sent',
        'Binary multipart body staged for the brokered wire (raw bytes preserved).',
        {
          ...{ runId: runKey, method: req.method, contentType, partCount, binaryPartCount },
          bodyKind: partCount > 0 ? 'multipart' : 'raw',
          binaryBytes: wireBytes.byteLength,
        },
      )
    } catch {
      /* telemetry is best-effort and must never alter the exchange */
    }
  }

  private validateCacheBuster(
    req: BrokerHttpRequest,
    url: URL,
    initialOrigin: string,
    personaHandle: string | undefined,
    grant: Grant,
  ): void {
    const deny: (code: BrokerLocalDenialCode, reason: string) => never = (code, reason) => {
      this.auditDenied(
        grant,
        initialOrigin,
        {
          reasonCode: 'broker_denied',
          reason,
          method: req.method,
          path: req.pathAndQuery,
          ...(personaHandle ? { persona: personaHandle } : {}),
        },
        req.secrets,
      )
      throw new BrokerDenied(reason, code)
    }
    const gcb = url.searchParams.get('_gcb')
    if (!gcb || !cacheBusterValueRegex.test(gcb)) {
      deny(
        'cache_buster_missing',
        'Cache probes require a unique ?_gcb=<16-36 hex/uuid> cache-buster query parameter.',
      )
    }
    const seen = this.seenGcbTokens.get(gcb.toLowerCase())
    if (seen) {
      if (req.probeClass === 'cache_differential' && req.cacheVerify === true && !seen.verifyUsed) {
        seen.verifyUsed = true
      } else {
        deny('cache_buster_reused', 'Reusing an already-used _gcb cache-buster token is forbidden.')
      }
    } else {
      if (this.seenGcbTokens.size >= 10_000) {
        const oldest = this.seenGcbTokens.keys().next().value
        if (oldest !== undefined) this.seenGcbTokens.delete(oldest)
      }
      this.seenGcbTokens.set(gcb.toLowerCase(), { probeClass: req.probeClass!, verifyUsed: false })
    }
  }

  protected resolvePersonaHeadersForRequest(
    req: Pick<BrokerHttpRequest, 'method' | 'pathAndQuery' | 'personaHeaders' | 'secrets'>,
    grant: Grant,
    initialOrigin: CanonicalOrigin,
    personaHandle: string,
  ): Record<string, string> {
    const deny: (code: BrokerLocalDenialCode, reason: string) => never = (code, reason) => {
      this.auditDenied(
        grant,
        initialOrigin,
        {
          reasonCode: 'broker_denied',
          reason,
          method: req.method,
          path: req.pathAndQuery,
          persona: personaHandle,
        },
        req.secrets,
      )
      throw new BrokerDenied(reason, code)
    }
    if (grant.personas) {
      const persona = grant.personas.get(personaHandle)
      if (!persona)
        deny('persona_not_approved', `Persona "${personaHandle}" is not approved for this run.`)
      const injected = buildPersonaHeader(persona, initialOrigin)
      if (!injected) {
        if (!persona.originAllowlist.includes(initialOrigin)) {
          const why = `Origin ${initialOrigin} is not in persona "${personaHandle}" originAllowlist.`
          deny('persona_origin_not_allowed', why)
        }
        deny(
          'persona_session_inactive',
          `Persona "${personaHandle}" does not have an active authenticated session yet.`,
        )
      }
      return { ...injected }
    }
    if (req.personaHeaders && Object.keys(req.personaHeaders).length > 0) {
      // Persona headers are an approved credential source, not caller headers. They are still
      // canonicalized/validated before transport, but may intentionally carry Authorization/Cookie.
      return stageOutboundHeaders(req.personaHeaders)
    }
    deny('persona_unresolved', `Persona "${personaHandle}" could not be resolved from run grant.`)
  }

  /** Freeze the run's persona credentials at its first hop, an anonymous one included (`S0SessionVault`). */
  protected captureS0Vault(req: Pick<BrokerHttpRequest, 'runId'>, grant: Grant): void {
    const runKey = this.resolveScopeRunKey(req, grant)
    if (runKey !== 'default') this.s0Vault.capture(runKey, grant.personas)
  }

  /**
   * Shared or isolated persona headers of one exchange. A login freshly minted for an isolated session runs the
   * custody's one-GET `SessionConcurrencyMode` probe of the shared session (single-session eviction + cookie escrow).
   */
  protected async resolveEffectivePersonaHeaders(
    req: BrokerHttpRequest,
    grant: Grant,
    initialOrigin: string,
    personaHandle: string | undefined,
    fallbackHeaders: Record<string, string> | undefined,
    refreshedHeaders: Record<string, string> | undefined,
    extraSecrets: NamedSecret[],
    raceBurst?: boolean,
  ) {
    this.captureS0Vault(req, grant)
    const resolved = await resolveEffectiveBrokerPersonaHeaders({
      req,
      runId: this.resolveScopeRunKey(req, grant),
      initialOrigin,
      personaHandle,
      fallbackHeaders,
      refreshedHeaders,
      extraSecrets,
      isolatedSessions: req.forkDial === undefined ? this.isolatedSessions : this.forkSessions,
      forkLogins: this.forkLogins,
      s0Vault: this.s0Vault,
      ...(this.mintIsolatedSessionHandler !== undefined
        ? { mintIsolatedSession: this.mintIsolatedSessionHandler }
        : {}),
      ...(raceBurst !== undefined ? { raceBurst } : {}),
    })
    if (resolved.kind === 'isolated_mint_failed') {
      // No clean isolated credential: refuse (a degraded account re-arms + keeps its typed fence), never ride shared.
      const { isolatedKey, personaHandle: handle, error } = resolved
      const runKey = this.resolveScopeRunKey(req, grant)
      // A fork login that failed says nothing about the live account: its fence is never re-armed from here.
      const fenced =
        req.forkDial === undefined
          ? this.authCustody.isolatedMintFailedDenial(runKey, handle, req, this.now())
          : null
      const reason =
        fenced ??
        `Isolated session "${isolatedKey}" of persona "${handle}" could not be minted (${error}).`
      const meta = {
        reasonCode: 'broker_denied',
        reason,
        method: req.method,
        path: req.pathAndQuery,
        persona: handle,
      } as const
      this.auditDenied(grant, initialOrigin, meta, req.secrets)
      const code: BrokerLocalDenialCode = fenced
        ? PERSONA_DEGRADED_REASON
        : 'isolated_session_mint_failed'
      throw new BrokerDenied(reason, code)
    }
    const mint = resolved.isolatedFreshMint
    if (mint && personaHandle) await this.probeIsolatedSiblingMint(req, grant, personaHandle, mint)
    return resolved
  }

  /** C47: enter the run's origin quiesce barrier for one hop (explicit `leaseToken` on its own origin only). */
  protected enterOriginQuiesceHop(
    req: BrokerHttpRequest,
    grant: Grant,
    hop: { readonly url: URL; readonly initialOrigin: string },
    method: string,
    signal: AbortSignal,
  ): Promise<QuiesceHopGrant> {
    const origin = hop.url.origin
    return this.originQuiesce.enterHop({
      ...{ runKey: this.resolveScopeRunKey(req, grant), origin, workerId: quiesceWorkerId(req) },
      leaseToken:
        req.leaseToken !== undefined && origin === hop.initialOrigin ? req.leaseToken : null,
      mutating: this.isMutatingMethod(method, req.body),
      ...{ signal, forkDial: req.forkDial ?? null },
    })
  }

  protected refreshPersonaHeadersForRetry(params: {
    req: BrokerHttpRequest
    grant: Grant
    prepared: { initialOrigin: CanonicalOrigin; servedGeneration: CredentialGeneration }
    urlOrigin: string
    personaHandle: string
    isolatedKey: string | null
    servedIsolated: ServedIsolatedLogin | null
    jar: SessionJar | undefined
    callerSignal: AbortSignal | undefined
  }) {
    const { req, grant, prepared, urlOrigin, personaHandle, isolatedKey, jar } = params
    const reauthRunId = req.runId ?? grant.scopePolicy?.runId ?? undefined
    const runId = this.resolveScopeRunKey(req, grant)
    return refreshBrokerPersonaHeadersForRetry({
      ...{ runId, surface: reauthSurface(grant.storage ?? this.options.storage, runId) },
      ...(reauthRunId !== undefined ? { reauthRunId } : {}),
      initialOrigin: prepared.initialOrigin,
      urlOrigin,
      personaHandle,
      isolatedKey,
      servedIsolated: params.servedIsolated,
      isolatedSessions: req.forkDial === undefined ? this.isolatedSessions : this.forkSessions,
      universe: req.forkDial === undefined ? CANONICAL_LOGIN : { kind: 'fork', dial: req.forkDial },
      ...(this.mintIsolatedSessionHandler !== undefined
        ? { mintIsolatedSession: this.mintIsolatedSessionHandler }
        : {}),
      ...(this.reauthHandler !== undefined ? { reauthHandler: this.reauthHandler } : {}),
      servedGeneration: prepared.servedGeneration,
      callerSignal: params.callerSignal,
      rebuildSharedHeaders: () => {
        const p = grant.personas?.get(personaHandle)
        return p ? buildPersonaHeader(p, prepared.initialOrigin) : null
      },
      clearJarCookies: (rebuilt, reusedMintedAt) => {
        // A jar already refreshed for the reused login holds that login's own rotations and tokens: they stay.
        if (reusedMintedAt !== null && (jar?.vaultRefreshedAt ?? 0) >= reusedMintedAt) return
        this.clearRefreshedJarCookies(jar, rebuilt)
      },
    })
  }

  protected async applyAuthMutationIfNeeded(
    prepared: ReturnType<RequestBroker['prepareHttpRequest']>,
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<void> {
    if (!req.authMutation) return
    const mutation = req.authMutation
    const deny: (reason: string) => never = (reason: string): never => {
      this.auditDenied(
        grant,
        prepared.initialOrigin,
        {
          reasonCode: 'broker_denied',
          reason,
          method: req.method,
          path: req.pathAndQuery,
          ...(prepared.personaHandle ? { persona: prepared.personaHandle } : {}),
        },
        req.secrets,
      )
      throw new BrokerDenied(reason, 'auth_mutation_refused' satisfies BrokerLocalDenialCode)
    }

    if (isSyntheticAuthMutation(mutation)) {
      const authRunKey = this.resolveScopeRunKey(req, grant)
      const runNonce = createHash('sha256')
        .update(`kovo-synthetic-invalid-auth-probe:v1:${authRunKey}`)
        .digest('hex')
        .slice(0, 16)
      if (mutation.kind === 'synthetic_invalid_bearer') {
        prepared.syntheticAuthHeader = {
          name: 'Authorization',
          value: `Bearer ${SYNTHETIC_INVALID_BEARER_PREFIX}${runNonce}`,
        }
      } else {
        const headerName = resolveSyntheticApiKeyHeaderName(mutation.headerName)
        if (!headerName) {
          deny(
            'synthetic_invalid_api_key headerName must be a settable non-shaping RFC 9110 token header (never a credential carrier, framing, routing or content-negotiation header).',
          )
        }
        prepared.syntheticAuthHeader = {
          name: headerName,
          value: `${SYNTHETIC_INVALID_API_KEY_PREFIX}${runNonce}`,
        }
      }
      // Guarantee zero persona credential leakage and accurate `caller_self_minted` wire provenance.
      prepared.resolvedPersonaHeaders = undefined
      prepared.personaHandle = undefined
      prepared.ephemeralObservedAuth = false
      return
    }

    if (!prepared.resolvedPersonaHeaders) return
    const hdrs = prepared.resolvedPersonaHeaders

    // Locate JWT in Authorization: Bearer <jwt> or Cookie header value
    let jwtSource:
      | { kind: 'header'; key: string }
      | { kind: 'cookie'; key: string; cookieName: string }
      | null = null
    let originalJwt = ''
    for (const [k, v] of Object.entries(hdrs)) {
      if (k.toLowerCase() === 'authorization') {
        const bearer = bearerToken68(v)
        if (bearer !== null && bearer.split('.').length === 3) {
          jwtSource = { kind: 'header', key: k }
          originalJwt = bearer
          break
        }
      }
    }
    if (!jwtSource) {
      for (const [k, v] of Object.entries(hdrs)) {
        if (k.toLowerCase() === 'cookie') {
          for (const [cName, cVal] of parseCookieHeaderPairs(v).entries()) {
            if (cVal.split('.').length === 3 && cVal.startsWith('eyJ')) {
              jwtSource = { kind: 'cookie', key: k, cookieName: cName }
              originalJwt = cVal
              break
            }
          }
        }
        if (jwtSource) break
      }
    }
    if (!jwtSource || !originalJwt) {
      deny('authMutation requires a persona with a 3-segment JWT credential.')
    }

    const parts = originalJwt.split('.')
    const [headerB64, payloadB64, sigB64] = parts
    if (
      parts.length !== 3 ||
      headerB64 === undefined ||
      payloadB64 === undefined ||
      sigB64 === undefined
    ) {
      deny('Persona credential is not a valid 3-part JWT.')
    }
    const header = decodeJwtSegmentJson(headerB64)
    const payload = decodeJwtSegmentJson(payloadB64)
    if (!header || !payload) {
      deny('Persona JWT header or payload could not be decoded.')
    }

    const authRunKey = this.resolveScopeRunKey(req, grant)
    const authStorage = this.options.storage ?? grant.storage
    this.registerSecret(
      authRunKey,
      `jwt:original:${prepared.personaHandle ?? 'persona'}`,
      originalJwt,
      authStorage,
    )
    this.registerSecret(
      authRunKey,
      `jwt:original_hp:${prepared.personaHandle ?? 'persona'}`,
      `${headerB64}.${payloadB64}`,
      authStorage,
    )
    this.registerSecret(
      authRunKey,
      `jwt:original_payload:${prepared.personaHandle ?? 'persona'}`,
      payloadB64,
      authStorage,
    )

    let mutatedJwt = originalJwt
    if (mutation.kind === 'alg_none') {
      const nextHeader = { ...header, alg: 'none' }
      mutatedJwt = `${encodeJwtJson(nextHeader)}.${payloadB64}.`
    } else if (mutation.kind === 'strip_signature') {
      mutatedJwt = `${headerB64}.${payloadB64}.`
    } else if (mutation.kind === 'expired_replay') {
      const nowSec = Math.floor(Date.now() / 1000)
      const skew = Math.max(1, Math.min(mutation.skewSeconds ?? 3600, 31_536_000))
      const curExp =
        typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : nowSec
      const nextPayload = { ...payload, exp: Math.min(curExp, nowSec) - skew }
      mutatedJwt = `${headerB64}.${encodeJwtJson(nextPayload)}.${sigB64}`
    } else if (mutation.kind === 'kid_inject') {
      if (/[\r\n\0]/.test(mutation.value) || hasDestructiveContent(mutation.value)) {
        deny('kid_inject value rejected.')
      }
      const nextHeader = { ...header, kid: mutation.value }
      mutatedJwt = `${encodeJwtJson(nextHeader)}.${payloadB64}.${sigB64}`
    } else if (mutation.kind === 'jku_x5u_canary') {
      const hdrField = mutation.header ?? 'jku'
      let canaryUrl = mutation.url ?? mutation.value
      const cb = this.options.canaryBroker ?? grant.canaryBroker
      if (canaryUrl) {
        assertJkuCanaryUrlAllowed(canaryUrl, prepared, cb, deny)
      } else {
        if (cb) {
          if (!cb.listenerInfo().running) await cb.startListener()
          const minted = cb.mintCanary(
            req.runId ?? 'auth-mutation',
            `jwt-${hdrField}-canary`,
            prepared.initialOrigin,
          )
          canaryUrl = minted.httpUrl
        } else if (grant.mintCanary) {
          const minted = grant.mintCanary(`jwt-${hdrField}-canary`, prepared.initialOrigin)
          canaryUrl = minted?.httpUrl ?? minted?.url
        }
        if (!canaryUrl) {
          deny('jku_x5u_canary requires an explicit CanaryBroker URL or active CanaryBroker.')
        }
      }
      const nextHeader = { ...header, [hdrField]: canaryUrl }
      mutatedJwt = `${encodeJwtJson(nextHeader)}.${payloadB64}.${sigB64}`
    } else if (mutation.kind === 'rs256_to_hs256_jwks') {
      const jwksTarget = mutation.jwksUrl ?? `${prepared.initialOrigin}/.well-known/jwks.json`
      let parsedJwks: URL
      try {
        parsedJwks = new URL(jwksTarget)
      } catch {
        deny('rs256_to_hs256_jwks jwksUrl is malformed.')
      }
      const jwksEx = await this.executeHttp(
        {
          origin: parsedJwks.origin,
          method: 'GET',
          pathAndQuery: parsedJwks.pathname + parsedJwks.search,
          headers: { accept: 'application/json' },
          followRedirects: false,
          hopCustody: req.hopCustody,
          egress: { plane: 'auth_handshake', roundId: req.egress.roundId },
          ...(req.runId !== undefined ? { runId: req.runId } : {}),
          ...(req.assignmentId !== undefined ? { assignmentId: req.assignmentId } : {}),
          ...(req.traceId !== undefined ? { traceId: req.traceId } : {}),
        },
        grant,
        signal,
      )
      if (jwksEx.status < 200 || jwksEx.status >= 300) {
        deny(`Failed to fetch JWKS (${jwksEx.status}) for rs256_to_hs256_jwks.`)
      }
      let keys: Array<Record<string, unknown>> = []
      try {
        const parsed = JSON.parse(jwksEx.body) as { keys?: Array<Record<string, unknown>> }
        if (Array.isArray(parsed.keys)) keys = parsed.keys
      } catch {
        keys = []
      }
      const targetKid = typeof header.kid === 'string' ? header.kid : undefined
      const selectedJwk =
        (targetKid ? keys.find(k => k.kid === targetKid) : undefined) ??
        keys.find(k => k.kty === 'RSA') ??
        keys[0]
      if (!selectedJwk) {
        deny('No usable RSA key found in JWKS for rs256_to_hs256_jwks.')
      }
      let pem: string
      try {
        pem = createPublicKey({ key: selectedJwk as never, format: 'jwk' })
          .export({ type: 'spki', format: 'pem' })
          .toString()
      } catch {
        deny('JWKS key could not be exported as SPKI PEM.')
      }
      const nextHeader = { ...header, alg: 'HS256' }
      const signingInput = `${encodeJwtJson(nextHeader)}.${payloadB64}`
      const hmacSig = createHmac('sha256', pem).update(signingInput).digest('base64url')
      mutatedJwt = `${signingInput}.${hmacSig}`
    } else if (mutation.kind === 'claim_swap') {
      const isUnsigned = String(header.alg ?? '').toLowerCase() === 'none' || sigB64 === ''
      if (!prepared.localLab && !isUnsigned) {
        deny('claim_swap on signed tokens is restricted to local-lab or unsigned tokens.')
      }
      const nextPayload = { ...payload, ...mutation.claims }
      mutatedJwt = `${headerB64}.${encodeJwtJson(nextPayload)}.${sigB64}`
    }

    this.registerSecret(authRunKey, `jwt:mutated:${mutation.kind}`, mutatedJwt, authStorage)
    this.wireAuthCustody.registerDerivedJws(authRunKey, mutatedJwt, originalJwt)
    const mutatedParts = mutatedJwt.split('.')
    if (mutatedParts.length >= 2 && mutatedParts[0] && mutatedParts[1]) {
      this.registerSecret(
        authRunKey,
        `jwt:mutated_hp:${mutation.kind}`,
        `${mutatedParts[0]}.${mutatedParts[1]}`,
        authStorage,
      )
      if (mutatedParts[1] !== payloadB64) {
        this.registerSecret(
          authRunKey,
          `jwt:mutated_payload:${mutation.kind}`,
          mutatedParts[1],
          authStorage,
        )
      }
    }
    if (jwtSource.kind === 'header') {
      hdrs[jwtSource.key] = `Bearer ${mutatedJwt}`
    } else {
      const pairs = parseCookieHeaderPairs(hdrs[jwtSource.key] ?? '')
      pairs.set(jwtSource.cookieName, mutatedJwt)
      hdrs[jwtSource.key] = [...pairs.entries()].map(([k, v]) => `${k}=${v}`).join('; ')
    }
  }

  protected async runPipeline(
    request: ExchangeRequest,
    hooks: ExchangeHooks,
    hopLimit: number,
  ): Promise<ExchangeCtx> {
    const deps = { killSwitch: this.getKillSwitch(), transports: this.transports }
    const ctx = createExchangeCtx({ request, deps, hooks, hopLimit })
    try {
      return await runExchangePipeline(ctx)
    } finally {
      try {
        this.options.onExchangeTrace?.(ctx.protocol, ctx.meta)
      } catch {
        /* diagnostics observer must never alter an exchange */
      }
    }
  }

  /** R2-08: degradation event when a mutating floor-recipe state restore fails or is denied (never throws). */
  emitRestoreDegradationEvent(input: {
    runId?: string
    grant?: Pick<Grant, 'scopePolicy' | 'storage'>
    detail: Record<string, unknown>
    message: string
  }): void {
    try {
      const runKey = this.resolveScopeRunKey(
        input.runId !== undefined ? { runId: input.runId } : {},
        input.grant as Grant | undefined,
      )
      const store = input.grant?.storage ?? this.options.storage
      store?.event(
        runKey === 'default' ? null : runKey,
        'floor_recipe.restore_degraded',
        input.message,
        {
          runId: runKey,
          degradation: 'floor_recipe_restore_failed',
          ...input.detail,
        },
      )
    } catch {
      // Telemetry is best-effort and must never mask primary execution results.
    }
  }
}
