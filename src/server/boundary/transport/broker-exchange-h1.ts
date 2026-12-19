/**
 * Request-broker HTTP/1.1 layer: the brokered HTTP/1.1 exchange stage hooks with per-hop scope
 * re-admission, CSRF binding, session re-auth retry and redirect following.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { isLocalLabRedirectTargetOrigin } from './approval-judge-stages.ts'
import { bindRawWirePath } from '../egress/gateway-http1.ts'
import { injectPersonaHeadersOntoOutbound } from '../../broker-session-isolation.ts'
import { boundSignal, httpResponse } from './pipeline.ts'
import type { ExchangeCtx, ExchangeHooks } from './spi.ts'
import { crossOriginSensitiveHeaders, stripRedirectHeaders } from './broker-helpers.ts'
import {
  type BrokerHttpRequest,
  buildWireCredentialProvenance,
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
  maxRedirects,
} from './broker-types.ts'
import { runScopeKey } from './broker-jar-scope.ts'
import {
  type ExchangeHopState,
  type HopCookieBinding,
  type VaultHeaderNames,
} from './broker-exchange-stages.ts'
import {
  type FormTokenConsumedFact,
  rejectedFormSubmit,
  harvestFormCompanions,
} from './broker-jar-csrf.ts'
import { BrokerH2ExchangeBase } from './broker-exchange-h2.ts'
import type { Grant, RequestBroker } from './broker.ts'
import { shouldBlockSessionDestructiveLogout } from './session-destructive-path.ts'
import { NO_SESSION_END_BODY, sessionEndBodyOf } from './session-end-carriers.ts'
import { type CsrfWireCarriers, mergeCsrfWireCarriers } from './broker-csrf-wire-binding.ts'
import type { WireCsrfBinding } from '../../core/ports/kernel-host-ports.ts'

type PreparedHttp = ReturnType<RequestBroker['prepareHttpRequest']>
type H1Options = Parameters<RequestBroker['executePreparedHttp']>[4]

/** H1 hop state: the shared exchange state plus the redirect-following hop fields. */
interface H1HopState extends ExchangeHopState {
  signal: AbortSignal
  followRedirects: boolean
  redirectOrigins: Set<string>
  activeMethod: BrokerHttpRequest['method']
  activeBody: PreparedHttp['preparedBody']
  activeHeaders: Record<string, string>
  isCrossOriginHop: boolean
  vaultHeaderNames: VaultHeaderNames
  cookies: HopCookieBinding
  hopBody: string | Buffer | undefined
  injectedCsrfHeaderName: string | undefined
  /** CSRF carriers the binder bound on ANY hop so far (a redirect never erases an earlier hop's token). */
  csrfCarriers: CsrfWireCarriers
  /** ABN R6: the latest hop's CSRF wire binding (`bindCsrfCarrier`). */
  csrfWireBinding: WireCsrfBinding | null
  /** Form companions this hop attached; surfaced only when the app rejects the submit. */
  formConsumed: FormTokenConsumedFact | null
  readonly redirectPaths: string[]
  stripSensitiveHeaders: boolean
  stripEntityHeaders: boolean
  redirect: number
}

/** HTTP/1.1 layer of `RequestBroker`. */
export abstract class BrokerH1ExchangeBase extends BrokerH2ExchangeBase {
  /**
   * H1 stage hooks (Section 3.2 `appliesTo` includes 'h1'): the brokered HTTP/1.1 exchange with
   * per-hop scope re-admission, CSRF binding, session re-auth retry and redirect following. A
   * `prepared` request (batch / race burst / re-auth retry) skips re-preparation.
   */
  protected h1ExchangeHooks(
    preparedInput: PreparedHttp | null,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): ExchangeHooks {
    const fresh: Partial<H1HopState> = {
      ...this.newExchangeHopState(grant),
      isCrossOriginHop: false,
      redirectPaths: [],
      csrfCarriers: [],
      csrfWireBinding: null,
      formConsumed: null,
      stripSensitiveHeaders: false,
      stripEntityHeaders: false,
      redirect: 0,
    }
    const s = fresh as H1HopState
    const stages: ExchangeHooks['stages'] = {
      ...this.h1RequestStages(s, preparedInput, req, grant, options),
      ...this.h1ResponseStages(s, req, grant, options),
    }
    return {
      stages,
      onWireError: (_ctx, err) => this.recordExchangeWireError(s, grant, s.signal, err),
      onHopLimit: () => this.denyH1Hop(s, req, grant, 'The response exceeded the redirect limit.'),
    }
  }

  /**
   * Jar capture for every transport (the H2 stage dispatches through this override too): once a response's Set-Cookie
   * and CSRF sources have all landed, settle the session+CSRF pairs it wrote and gap-fill the persona baseline jar
   * from a round jar that learned a token (`settleCapturedCsrfPairs`).
   */
  protected override captureExchangeJar(
    s: ExchangeHopState,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    body: string | Buffer | undefined,
  ): void {
    const sinceGeneration = this.csrfGeneration
    super.captureExchangeJar(s, grant, method, body)
    if (!s.jar) return
    // Same-`<form>` hidden-input custody rides the form-field token this capture wrote (multi-token / nonce forms).
    harvestFormCompanions(...[s.jar, sinceGeneration, s.url, s.response.body ?? ''], raw =>
      this.decodeCsrfToken(raw),
    )
    const storage = this.options.storage ?? grant.storage
    this.settleCapturedCsrfPairs(s.jar, s.url, sinceGeneration, storage, s.extraSecrets)
  }

  private denyH1Hop(s: H1HopState, req: BrokerHttpRequest, grant: Grant, message: string): never {
    return this.denyExchangeHop(s, req, grant, s.activeMethod, message)
  }

  /** Kill-switch + deadline + per-hop scope re-admission (a denied hop purges the run's jars for that origin). */
  private checkH1Hop(s: H1HopState, req: BrokerHttpRequest, grant: Grant): void {
    s.ks.assertAllowed(grant.tenantId ?? null)
    s.deadline.throwIfAborted()
    const hop = this.admissionEngine.admitScopeHop(s.url, grant, {
      allowQuery: true,
      redirectHop: s.redirect > 0,
      ...(s.redirect === 0 && s.prepared.rawPath !== undefined ? { rawWirePath: true } : {}),
    })
    if (!hop.allowed) {
      const runId = runScopeKey(this.resolveScopeRunKey(req, grant))
      const scope = { kind: 'run_origin', runId, origin: s.url.origin } as const
      this.purgeSessionJars(scope, this.options.storage ?? grant.storage)
      this.denyH1Hop(s, req, grant, hop.reason)
    }
  }

  /**
   * 307/308 preserve the method and body. A state-changing redirect therefore needs a fresh
   * exact-fingerprint authorization for the *target* (origin + method + path/query + body):
   * the approval that covered the first path must never be re-sent to a different one. GET/HEAD
   * redirects stay read-only and are followed without another approval.
   */
  private authorizeH1RedirectTarget(
    s: H1HopState,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
    target: URL,
    bodyForHop: string | Buffer | undefined,
  ): void {
    const { activeMethod, activeBody, includePersona, personaHandle } = s
    if (
      activeMethod === 'GET' ||
      activeMethod === 'HEAD' ||
      (activeMethod === 'OPTIONS' && (activeBody === undefined || activeBody === ''))
    )
      return
    const targetPathAndQuery = `${target.pathname}${target.search}`
    const multipart = Array.isArray(req.multipartParts) && req.multipartParts.length > 0
    const hopDecision = this.admissionEngine.admit(
      {
        kind: 'http',
        origin: target.origin,
        method: activeMethod,
        pathAndQuery: targetPathAndQuery,
        headers: s.activeHeaders,
        normalizedHeaders: s.activeHeaders,
        checkCallerHeaders: false,
        body: multipart || typeof bodyForHop !== 'string' ? undefined : bodyForHop,
        multipartParts: multipart ? req.multipartParts : undefined,
        personaHandle: includePersona ? (personaHandle ?? null) : null,
        ...(req.allowSessionDestructive === true ? { allowSessionDestructive: true } : {}),
        ...(s.effectivePersona.isolatedKey !== null ? { isolatedPersonaSession: true } : {}),
        scopeHook: req.scopeHook ?? null,
        redirectHop: true,
        isRaceBurst: options.raceBurst === true,
        runId: req.runId,
        assignmentId: req.assignmentId,
      },
      grant,
    )
    this.enforceAdmission(
      hopDecision,
      {
        pathAndQuery: targetPathAndQuery,
        ...(includePersona && personaHandle ? { persona: personaHandle } : {}),
        secrets: req.secrets,
        runId: req.runId,
      },
      grant,
    )
  }

  /** Stages up to the wire: admission, auth mutation, session binding, hop preflight, DNS pin, credentials, CSRF. */
  private h1RequestStages(
    s: H1HopState,
    preparedInput: PreparedHttp | null,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): ExchangeHooks['stages'] {
    const deny = (message: string): never => this.denyH1Hop(s, req, grant, message)
    return {
      'request-admission': () => {
        s.prepared = preparedInput ?? this.prepareHttpRequest(req, grant)
      },
      'auth-mutation': async ctx => {
        await this.applyAuthMutationIfNeeded(s.prepared, req, grant, boundSignal(ctx))
      },
      'session-binding': async ctx => {
        const { prepared } = s
        s.signal = boundSignal(ctx)
        s.ks = ctx.deps.killSwitch
        ;({
          initialOrigin: s.initialOrigin,
          localLab: s.localLab,
          personaHandle: s.personaHandle,
          cleanHeaders: s.cleanHeaders,
          secrets: s.secrets,
          followRedirects: s.followRedirects,
          maxRps: s.maxRps,
          timeoutMs: s.timeoutMs,
        } = prepared)
        s.effectivePersona = await this.resolveEffectivePersonaHeaders(
          req,
          grant,
          s.initialOrigin,
          s.personaHandle,
          prepared.resolvedPersonaHeaders,
          options.refreshedPersonaHeaders,
          s.extraSecrets,
          options.raceBurst,
        )
        s.personaHeaders = s.effectivePersona.personaHeaders
        s.url = new URL(prepared.url.href)
        s.jar = this.getOrCreateSessionJar(req, grant)

        s.started = Date.now()
        s.deadline = AbortSignal.any([s.signal, AbortSignal.timeout(s.timeoutMs)])
        s.redirectOrigins = new Set<string>([s.url.origin])
        s.activeMethod = req.method
        s.activeBody = prepared.preparedBody
        s.activeHeaders = { ...s.cleanHeaders }
        s.includePersona = Boolean(s.personaHeaders && Object.keys(s.personaHeaders).length > 0)
      },
      'hop-preflight': ctx => {
        s.redirect = ctx.hop.index
        this.checkH1Hop(s, req, grant)
        s.redirectOrigins.add(s.url.origin)
        s.isCrossOriginHop = s.url.origin !== s.initialOrigin
        // Hard invariant: NEVER forward persona credentials across cross-origin redirects.
        if (s.isCrossOriginHop) {
          s.includePersona = false
          s.stripSensitiveHeaders = true
        }
      },
      'dns-pin': async () => {
        s.addresses =
          s.redirect === 0 && options.preResolvedAddresses
            ? options.preResolvedAddresses
            : await this.pinExchangeAddresses(s, grant, {
                method: s.activeMethod,
                path: `${s.url.pathname}${s.url.search}`,
                ...(s.includePersona && s.personaHandle ? { persona: s.personaHandle } : {}),
                ...(req.secrets ? { secrets: req.secrets } : {}),
              })
        this.checkH1Hop(s, req, grant)
      },
      'credential-injection': () => {
        const outboundHeaders = (s.outboundHeaders = stripRedirectHeaders(
          s.activeHeaders,
          s.stripSensitiveHeaders,
          s.stripEntityHeaders,
        ))
        const injected = injectPersonaHeadersOntoOutbound({
          includePersona: s.includePersona,
          personaHeaders: s.personaHeaders,
          outboundHeaders,
          stripSensitiveHeaders: s.stripSensitiveHeaders,
          crossOriginSensitiveHeaders,
          setHeader: (headers, key, value) => this.setOutboundHeader(headers, key, value),
        })
        const personaCookieRaw = injected.personaCookieRaw
        s.vaultHeaderNames = injected.vaultHeaderNames
        if (s.prepared.syntheticAuthHeader && !s.stripSensitiveHeaders) {
          this.setOutboundHeader(
            outboundHeaders,
            s.prepared.syntheticAuthHeader.name,
            s.prepared.syntheticAuthHeader.value,
          )
        }

        this.applyLabTraceIdHeader(outboundHeaders, req, s.localLab)

        s.cookies = this.bindHopCookies(s, req, grant, {
          personaCookieRaw,
          isCrossOriginHop: s.isCrossOriginHop,
          activeMethod: s.activeMethod,
          deny,
        })
      },
      'csrf-binding': () => {
        this.bindH1HopCsrf(s, req, grant)
      },
    }
  }

  /** Automatic CSRF carrier binding (the shared H1/H2 `bindCsrfCarrier`) + the hop's wire credential provenance. */
  private bindH1HopCsrf(s: H1HopState, req: BrokerHttpRequest, grant: Grant): void {
    const { jar, outboundHeaders } = s
    const bound = this.bindExchangeCsrf(s, req, grant, {
      ...{ method: s.activeMethod, crossOrigin: s.isCrossOriginHop, body: s.activeBody },
      ...{ callerHeaders: s.activeHeaders, outgoingCookies: s.cookies.mergedCookies },
      vaultHeaderNames: s.vaultHeaderNames,
    })
    s.hopBody = bound.body
    s.injectedCsrfHeaderName = bound.injectedHeaderName
    s.csrfCarriers = mergeCsrfWireCarriers(s.csrfCarriers, bound.carriers)
    s.csrfWireBinding = bound.wireBinding
    s.vaultHeaderNames = bound.vaultHeaderNames
    s.formConsumed = bound.formConsumed

    s.wireCredentialProvenance = buildWireCredentialProvenance({
      outboundHeaders,
      vaultHeaderNames: s.vaultHeaderNames,
      vaultCookieNames: s.cookies.vaultCookieNames,
      jarCookieNames: s.cookies.jarCookieNames,
      mergedCookieNames: [...s.cookies.mergedCookies.keys()],
      injectedCsrfHeaderName: s.injectedCsrfHeaderName,
      personaHandle: s.includePersona ? (s.personaHandle ?? null) : null,
      session: jar ? jar.session : null,
      authMutated: Boolean(req.authMutation),
      ephemeralObservedAuth: s.prepared.ephemeralObservedAuth,
    })
  }

  /**
   * Follow a `Location` redirect (3xx without `Location`, e.g. a Next.js Server Action 303 +
   * `x-action-redirect`, is not followable: it is the final recorded exchange, never a tool error).
   */
  private followH1Redirect(
    s: H1HopState,
    ctx: ExchangeCtx,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): void {
    const { response } = s
    if (
      s.followRedirects &&
      [301, 302, 303, 307, 308].includes(response.status) &&
      response.headers.location
    ) {
      const location = response.headers.location
      if (s.redirect === maxRedirects) {
        return this.denyH1Hop(
          s,
          req,
          grant,
          'The response could not be followed within the redirect limit.',
        )
      }
      let nextUrl: URL
      try {
        nextUrl = new URL(location, s.url)
      } catch {
        return this.denyH1Hop(s, req, grant, 'The redirect destination is invalid.')
      }
      // A `#fragment` is client-side only and never reaches the wire: drop it before hop admission so a fragment
      // redirect is not mistaken for an out-of-scope hop (which would purge the run's session jars).
      nextUrl.hash = ''
      // Never follow a persona-carrying same-origin hop into logout / signout: the 3xx stays the final
      // recorded exchange so the live persona session is not revoked by a redirect (shared admission predicate).
      // 301-303 rewrite to a bodyless GET; 307/308 re-send the caller body (judged by the isolated-session exemption).
      const hopKeepsBody = response.status === 307 || response.status === 308
      const hopCarriesPersona = s.includePersona && nextUrl.origin === s.initialOrigin
      const hopRequest = {
        pathAndQuery: `${nextUrl.pathname}${nextUrl.search}`,
        body: hopKeepsBody
          ? sessionEndBodyOf(s.activeBody, s.cleanHeaders, (req.multipartParts?.length ?? 0) > 0)
          : NO_SESSION_END_BODY,
        callerHeaders: s.cleanHeaders,
      }
      const blockLogoutHop = shouldBlockSessionDestructiveLogout({
        account: this.hopAccountCustody(s, req, grant, hopRequest, hopCarriesPersona),
        request: hopRequest,
        ...(hopKeepsBody ? { method: s.activeMethod } : {}),
        allowSessionDestructive: req.allowSessionDestructive === true,
        hasAuthMutation: Boolean(req.authMutation),
        session: this.sessionEndCustody(s, req, grant),
      })
      if (blockLogoutHop) return
      s.url = nextUrl
      // Local-lab containment: Tier-3 auto-approval is bound to the isolated lab origin, so a
      // redirect must never carry it to an external host — even if that host was (mis)scoped.
      if (s.localLab && !isLocalLabRedirectTargetOrigin(s.url.origin)) {
        return this.denyH1Hop(
          s,
          req,
          grant,
          'Local-lab requests may not follow redirects outside the isolated lab network.',
        )
      }
      const targetOrigin = s.url.origin
      const nextIsCrossOrigin = targetOrigin !== s.initialOrigin
      const rewritesToGet =
        response.status === 301 || response.status === 302 || response.status === 303
      // Every body-carrying method rewritten to a bodyless GET drops its stale entity headers (type/encoding/length).
      const nextIsPostToGet = rewritesToGet && s.activeMethod !== 'GET' && s.activeMethod !== 'HEAD'
      if (rewritesToGet) {
        s.activeMethod = 'GET'
        s.activeBody = undefined
      } else {
        // 307/308 re-send the same method and body. Re-authorize the exact redirect target before
        // a single byte is sent there; fail closed with the target in BrokerApprovalRequired.
        this.authorizeH1RedirectTarget(s, req, grant, options, s.url, s.hopBody ?? s.activeBody)
      }
      s.activeHeaders = stripRedirectHeaders(s.activeHeaders, nextIsCrossOrigin, nextIsPostToGet)
      s.stripSensitiveHeaders ||= nextIsCrossOrigin
      s.stripEntityHeaders ||= nextIsPostToGet
      s.redirectPaths.push(`${s.url.pathname}${s.url.search}`)
      ctx.hop.next = 'redirect'
    }
  }

  /** Stages from the wire lease on: slot lease, response capture, session refresh, jar, redirect, scan, projection. */
  private h1ResponseStages(
    s: H1HopState,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): ExchangeHooks['stages'] {
    return {
      'rate-limit-lease': async ctx => {
        const chosenAddress = await this.leaseExchangeSlot(s, ctx, req, grant, {
          method: s.activeMethod,
          body: s.activeBody,
          signal: s.signal,
          slot: options,
        })
        const hopRawPath = s.redirect === 0 ? s.prepared.rawPath : undefined
        const wireUrl = hopRawPath ? bindRawWirePath(new URL(s.url.href), hopRawPath) : s.url
        ctx.hop.method = s.activeMethod
        if (s.redirect === 0) s.wireRequestBody = s.hopBody ?? null
        ctx.hop.wire = {
          protocol: 'h1',
          url: wireUrl,
          address: chosenAddress,
          deadline: s.deadline,
          auditOrigin: s.url.origin,
          options: {
            method: s.activeMethod,
            headers: s.outboundHeaders,
            // Binary multipart bodies are staged as a Buffer; the raw dialer writes a Buffer verbatim, while every
            // non-broker transport consumer keeps the shared string-typed wire contract (one documented bridge).
            ...(s.hopBody !== undefined ? { body: s.hopBody as string } : {}),
            maxBodyBytes: Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes),
            readBody: true,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: s.ks,
            ...(hopRawPath ? { rawPath: hopRawPath } : {}),
          },
        }
      },
      'response-capture': ctx => {
        s.response = httpResponse(ctx)
        this.checkH1Hop(s, req, grant)
        this.observeExchangeResponse(s, req, grant)
        const rejected = rejectedFormSubmit(s.formConsumed, s.response.status)
        if (rejected) this.noteFormTokenConsumed(s, grant, rejected)
      },
      'session-refresh': async ctx => {
        // Session-expiry auto-refresh (401, pre-redirect 3xx login redirect, 403 session-expired, Clerk signed-out):
        // invoke the rate-limited persona re-auth callback once, then retry with fresh Vault credentials.
        const refreshed = await this.refreshExchangePersona(
          ctx,
          s,
          req,
          grant,
          options.reauthAttempted,
        )
        if (refreshed?.kind === 'recovered') {
          const refreshedPrepared = {
            ...s.prepared,
            secrets: this.collectRequestSecrets(req, grant),
          }
          ctx.result = await this.executePreparedHttp(refreshedPrepared, req, grant, s.signal, {
            ...options,
            reauthAttempted: true,
            ...(refreshed.rebuilt ? { refreshedPersonaHeaders: refreshed.rebuilt } : {}),
          })
          ctx.meta.shortCircuit = {
            by: 'session-refresh',
            reason: 'persona re-authenticated; exchange retried once',
          }
        }
      },
      'cookie-jar-capture': () => {
        this.captureExchangeJar(s, grant, s.activeMethod, s.hopBody ?? s.activeBody)
      },
      'redirect-follow': ctx => {
        this.followH1Redirect(s, ctx, req, grant, options)
      },
      'second-order-canary-scan': () => {
        this.scanExchangeSecondOrder(s, req, grant)
      },
      'redaction-projection': ctx => {
        ctx.result = this.projectExchangeResult(s, req, grant, {
          redirectOrigins: [...s.redirectOrigins],
          redirectPaths: s.redirectPaths,
          injectedCsrfHeaderName: s.injectedCsrfHeaderName,
          csrfCarriers: s.csrfCarriers,
          csrfWireBinding: s.csrfWireBinding,
        })
      },
    }
  }
}
