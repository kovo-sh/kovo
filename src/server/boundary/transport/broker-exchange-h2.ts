/**
 * Request-broker HTTP/2 layer: the C-1 brokered single-hop HTTP/2 exchange and its stage hooks.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { injectPersonaHeadersOntoOutbound } from '../../broker-session-isolation.ts'
import { boundSignal, httpResponse, requireExchangeResult } from './pipeline.ts'
import type { ExchangeHooks } from './spi.ts'
import { isGrantedLoopbackOrigin, isOriginInGrantScope } from './request-admission-scope.ts'
import { egressDenied } from './broker-lifecycle-custody.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  buildWireCredentialProvenance,
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
  type PublicAddress,
} from './broker-types.ts'
import { connectionNominated, h2RequestFieldAllowed } from '../../core/http/hop-by-hop.ts'
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import type { NamedSecret } from '../../redact.ts'
import { BrokerExchangeStagesBase, type ExchangeHopState } from './broker-exchange-stages.ts'
import { learnBrowserEchoedCsrf } from './broker-exchange-cookie-stage.ts'
import {
  bindCsrfCarrier,
  type CsrfCarrierBinding,
  type CsrfCarrierHop,
  type FormTokenConsumedFact,
  rejectedFormSubmit,
} from './broker-jar-csrf.ts'
import type { Grant, RequestBroker } from './broker.ts'

type H2InternalOptions = {
  reauthAttempted?: boolean
  refreshedPersonaHeaders?: Record<string, string>
}

/** HTTP/2 layer of `RequestBroker`. */
/**
 * The broker defaults `Content-Type: application/json` only for a caller body that IS a JSON object/array document;
 * a raw non-JSON body sent without a caller content type goes out without one (never an invented media type).
 */
export function isJsonDocumentBody(body: string | Buffer | undefined): body is string {
  if (typeof body !== 'string') return false
  const trimmed = body.trim()
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return false
  try {
    JSON.parse(trimmed)
    return true
  } catch {
    return false
  }
}

export abstract class BrokerH2ExchangeBase extends BrokerExchangeStagesBase {
  /**
   * The H1/H2 dns-pin stage. Local-lab keeps its loopback/private admission; otherwise only the hop's exact granted
   * loopback origin (scheme + host + port on a loopback LITERAL) widens the pin, and then EVERY pinned address must be
   * loopback: a resolver answering a private/public address for a loopback literal fails closed.
   */
  protected async pinExchangeAddresses(
    s: Pick<ExchangeHopState, 'localLab' | 'url' | 'deadline'>,
    grant: Grant,
    auditContext: {
      method: string
      path: string
      persona?: string
      secrets?: readonly NamedSecret[]
    },
  ): Promise<PublicAddress[]> {
    const grantedLoopback =
      !s.localLab && isGrantedLoopbackOrigin(s.url.origin, o => isOriginInGrantScope(grant, o))
    const addresses = await this.resolveAndCheckAddresses(
      s.url.hostname,
      grant,
      s.deadline,
      s.url.origin,
      auditContext,
      s.localLab || grantedLoopback,
    )
    if (grantedLoopback && !addresses.every(a => isLoopbackLiteral(a.address))) {
      const reason = 'The target hostname did not resolve exclusively to public addresses.'
      this.auditDenied(
        grant,
        s.url.origin,
        { reasonCode: 'host_denied', reason, method: auditContext.method, path: auditContext.path },
        auditContext.secrets,
      )
      throw egressDenied('host_denied', reason)
    }
    return addresses
  }

  /**
   * The ONE CSRF carrier binding every HTTP transport runs (H1 per hop, H2 on its single hop): the shared
   * `bindCsrfCarrier` writes the header / form-field / multipart / JSON carriers onto `s.outboundHeaders` and attests
   * every presented token in the run secret registry before the hop reaches the wire.
   */
  protected bindExchangeCsrf(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hop: Pick<
      CsrfCarrierHop,
      'method' | 'crossOrigin' | 'body' | 'callerHeaders' | 'outgoingCookies' | 'vaultHeaderNames'
    >,
  ): CsrfCarrierBinding {
    const { jar } = s
    const storage = this.options.storage ?? grant.storage
    // C99 M5: only the page's own fetch/XHR teaches the jar which cookie the app echoes as its CSRF header.
    if (jar && req.browserInitiator) {
      const opts = { storage, wasMutating: false, retiredSecrets: [], transientSecrets: [] }
      const echo = { jar, url: s.url, method: hop.method, initiator: req.browserInitiator }
      const learnHop = { ...echo, crossOrigin: hop.crossOrigin, callerHeaders: hop.callerHeaders }
      learnBrowserEchoedCsrf(this.jarCaptureHost(), learnHop, opts)
    }
    return bindCsrfCarrier(
      {
        ...hop,
        ...{ jar, url: s.url, bind: req.csrfBind, outboundHeaders: s.outboundHeaders },
        ...{ vaultCookies: s.vaultCookies, multipartParts: req.multipartParts },
      },
      {
        decodeToken: raw => this.decodeCsrfToken(raw),
        registerSecret: (label, value) => {
          if (jar) this.registerSecret(jar.runId, label, value, storage)
        },
        emit: (kind, message, detail) => storage?.event(s.telemetryRunId, kind, message, detail),
      },
    )
  }

  /** Surface a REJECTED submit's spent form render (`broker.form_token_consumed`): re-GET the form first. */
  protected noteFormTokenConsumed(
    s: ExchangeHopState,
    grant: Grant,
    fact: FormTokenConsumedFact & { readonly status: number },
  ): void {
    const storage = this.options.storage ?? grant.storage
    const message = fact.replayedSpentRender
      ? `Re-submitted already-spent form tokens to ${fact.action} (rejected ${fact.status}); re-GET the form first.`
      : `Submit to ${fact.action} was rejected (${fact.status}) after spending its form tokens; re-GET the form.`
    storage?.event(s.telemetryRunId, 'broker.form_token_consumed', message, {
      ...fact,
      fieldNames: [...fact.fieldNames],
      session: s.jar?.session ?? null,
    })
  }

  protected abstract applyLabTraceIdHeader(
    ...args: Parameters<RequestBroker['applyLabTraceIdHeader']>
  ): ReturnType<RequestBroker['applyLabTraceIdHeader']>

  /**
   * C-1: Canonical brokered HTTP/2 exchange enforcing kill-switch, RequestAdmissionEngine,
   * pinned DNS + SSRF checks, per-origin slot acquisition & concurrency/RPS caps, circuit breaker,
   * audit logging (`allowed` / `observed`), persona/jar credential binding + `wireCredentialProvenance`
   * (`H-14`), transport proxy/mTLS/UA header policy, and hop-by-hop header stripping.
   */
  async executeHttp2Exchange(
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
    internalOptions: H2InternalOptions = {},
  ): Promise<BrokerExchangeResult> {
    // W2-A: EXCHANGE_PIPELINE -> HOP_PIPELINE (single hop) -> h2 Transport -> PROJECTORS.
    const hooks = this.h2ExchangeHooks(req, grant, internalOptions)
    return requireExchangeResult(
      await this.runPipeline({ protocol: 'h2', http: req, grant, signal }, hooks, 0),
    )
  }

  /**
   * Outbound HTTP/2 request headers: caller headers minus pseudo/host/hop-by-hop (and any
   * `Connection`-listed) names, then the transport UA/header profile and protocol defaults.
   */
  private buildH2OutboundHeaders(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
  ): Record<string, string> {
    const { cleanHeaders, prepared } = s
    const outboundHeaders: Record<string, string> = {}
    const nominated = connectionNominated(cleanHeaders)
    for (const [k, v] of Object.entries(cleanHeaders)) {
      if (k.trimStart().startsWith(':')) continue
      const lower = k.toLowerCase()
      if (!h2RequestFieldAllowed(lower, v) || nominated.has(lower)) continue
      outboundHeaders[lower] = v
    }
    if (this.transportConfig.headerProfile?.userAgent && !('user-agent' in outboundHeaders)) {
      outboundHeaders['user-agent'] = this.transportConfig.headerProfile.userAgent
    }
    for (const [k, v] of Object.entries(this.transportConfig.headerProfile?.headers ?? {})) {
      const lower = k.toLowerCase()
      if (!(lower in outboundHeaders) && h2RequestFieldAllowed(lower, v)) {
        outboundHeaders[lower] = v
      }
    }
    if (!('user-agent' in outboundHeaders)) {
      outboundHeaders['user-agent'] = 'Kovo/2 defensive evidence review'
    }
    if (!('accept' in outboundHeaders)) {
      outboundHeaders.accept = 'text/html, application/json;q=0.9, */*;q=0.1'
    }
    if (!('accept-encoding' in outboundHeaders)) {
      outboundHeaders['accept-encoding'] = 'gzip, deflate, br'
    }
    if (!('content-type' in outboundHeaders) && isJsonDocumentBody(prepared.preparedBody)) {
      outboundHeaders['content-type'] = 'application/json'
    }
    this.applyLabTraceIdHeader(outboundHeaders, req, s.localLab)
    return outboundHeaders
  }

  /** H2 stage hooks (Section 3.2 `appliesTo` includes 'h2'): the single-hop C-1 HTTP/2 exchange. */
  protected h2ExchangeHooks(
    req: BrokerHttpRequest,
    grant: Grant,
    internalOptions: H2InternalOptions,
  ): ExchangeHooks {
    const s = this.newExchangeHopState(grant) as ExchangeHopState
    const deny = (message: string): never =>
      this.denyExchangeHop(s, req, grant, req.method, message)
    // Set once credential injection ran the shared CSRF carrier binder (the bound body is what the wire carries).
    let csrf: CsrfCarrierBinding | undefined
    const hopBody = (): string | Buffer | undefined => (csrf ? csrf.body : s.prepared.preparedBody)

    const stages: ExchangeHooks['stages'] = {
      'request-admission': () => {
        s.prepared = this.prepareHttpRequest(req, grant, { kind: 'http2' })
      },
      'auth-mutation': async ctx => {
        await this.applyAuthMutationIfNeeded(s.prepared, req, grant, boundSignal(ctx))
      },
      'session-binding': async ctx => {
        const { prepared } = s
        s.ks = ctx.deps.killSwitch
        ;({
          initialOrigin: s.initialOrigin,
          localLab: s.localLab,
          personaHandle: s.personaHandle,
          cleanHeaders: s.cleanHeaders,
          secrets: s.secrets,
          maxRps: s.maxRps,
          timeoutMs: s.timeoutMs,
        } = prepared)
        s.url = new URL(prepared.url.href)
        s.effectivePersona = await this.resolveEffectivePersonaHeaders(
          req,
          grant,
          s.initialOrigin,
          s.personaHandle,
          prepared.resolvedPersonaHeaders,
          internalOptions.refreshedPersonaHeaders,
          s.extraSecrets,
        )
        s.personaHeaders = s.effectivePersona.personaHeaders
        s.includePersona = Boolean(s.personaHeaders && Object.keys(s.personaHeaders).length > 0)
        s.jar = this.getOrCreateSessionJar(req, grant)

        s.started = Date.now()
        s.deadline = AbortSignal.any([boundSignal(ctx), AbortSignal.timeout(s.timeoutMs)])
      },
      'hop-preflight': () => {
        s.ks.assertAllowed(grant.tenantId ?? null)
        s.deadline.throwIfAborted()
      },
      'dns-pin': async () => {
        s.addresses = await this.pinExchangeAddresses(s, grant, {
          method: req.method,
          path: `${s.url.pathname}${s.url.search}`,
          ...(s.includePersona && s.personaHandle ? { persona: s.personaHandle } : {}),
          ...(req.secrets ? { secrets: req.secrets } : {}),
        })
      },
      'credential-injection': () => {
        // Build outbound HTTP/2 headers with transport UA/authorized profile & hop-by-hop stripping.
        const outboundHeaders = (s.outboundHeaders = this.buildH2OutboundHeaders(s, req))
        const { personaCookieRaw, vaultHeaderNames } = injectPersonaHeadersOntoOutbound({
          includePersona: s.includePersona,
          personaHeaders: s.personaHeaders,
          outboundHeaders,
          stripSensitiveHeaders: false,
          setHeader: (headers, key, value) => this.setOutboundHeader(headers, key, value),
        })
        if (s.prepared.syntheticAuthHeader) {
          outboundHeaders[s.prepared.syntheticAuthHeader.name.toLowerCase()] =
            s.prepared.syntheticAuthHeader.value
        }

        const { mergedCookies, jarCookieNames, vaultCookieNames } = this.bindHopCookies(
          s,
          req,
          grant,
          {
            personaCookieRaw,
            isCrossOriginHop: false,
            activeMethod: req.method,
            deny,
          },
        )
        csrf = this.bindExchangeCsrf(s, req, grant, {
          ...{ method: req.method, crossOrigin: s.url.origin !== s.initialOrigin },
          ...{ body: s.prepared.preparedBody, callerHeaders: s.cleanHeaders },
          ...{ outgoingCookies: mergedCookies, vaultHeaderNames },
        })

        s.wireCredentialProvenance = buildWireCredentialProvenance({
          outboundHeaders,
          vaultHeaderNames: csrf.vaultHeaderNames,
          vaultCookieNames,
          jarCookieNames,
          mergedCookieNames: [...mergedCookies.keys()],
          injectedCsrfHeaderName: csrf.injectedHeaderName,
          personaHandle: s.includePersona ? (s.personaHandle ?? null) : null,
          session: s.jar ? s.jar.session : null,
          authMutated: Boolean(req.authMutation),
          ephemeralObservedAuth: s.prepared.ephemeralObservedAuth,
        })
      },
      'rate-limit-lease': async ctx => {
        const chosenAddress = await this.leaseExchangeSlot(s, ctx, req, grant, {
          method: req.method,
          body: hopBody(),
          signal: boundSignal(ctx),
          slot: { bypassConcurrency: false },
        })

        const maxResponseBytes = Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes)
        ctx.hop.method = req.method
        s.wireRequestBody = hopBody() ?? null
        ctx.hop.wire = {
          protocol: 'h2',
          url: s.url,
          address: chosenAddress,
          addresses: s.addresses,
          deadline: s.deadline,
          auditOrigin: s.url.origin,
          allowLocalLab: s.localLab,
          timeoutMs: s.timeoutMs,
          maxResponseBytes,
          options: {
            method: req.method,
            headers: s.outboundHeaders,
            // Same single bridge as H1: a Buffer binary multipart body is written verbatim by the dialer.
            ...(hopBody() !== undefined ? { body: hopBody() as string } : {}),
            maxBodyBytes: maxResponseBytes,
            readBody: true,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: s.ks,
          },
        }
      },
      'response-capture': ctx => {
        s.response = httpResponse(ctx)
        s.ks.assertAllowed(grant.tenantId ?? null)
        s.deadline.throwIfAborted()
        this.observeExchangeResponse(s, req, grant)
        const rejected = rejectedFormSubmit(csrf?.formConsumed ?? null, s.response.status)
        if (rejected) this.noteFormTokenConsumed(s, grant, rejected)
      },
      'session-refresh': async ctx => {
        // Session-expiry auto-refresh on HTTP/2: invoke rate-limited persona re-auth once, then retry.
        const refreshed = await this.refreshExchangePersona(
          ctx,
          s,
          req,
          grant,
          internalOptions.reauthAttempted,
        )
        if (refreshed?.kind === 'recovered') {
          ctx.result = await this.executeHttp2Exchange(req, grant, ctx.request.signal, {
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
        this.captureExchangeJar(s, grant, req.method, hopBody())
      },
      'second-order-canary-scan': () => {
        this.scanExchangeSecondOrder(s, req, grant)
      },
      'redaction-projection': ctx => {
        ctx.result = this.projectExchangeResult(s, req, grant, {
          redirectOrigins: [s.url.origin],
          redirectPaths: [],
          injectedCsrfHeaderName: csrf?.injectedHeaderName,
          csrfCarriers: csrf?.carriers ?? [],
          csrfWireBinding: csrf?.wireBinding ?? null,
        })
      },
    }
    return {
      stages,
      onWireError: (ctx, err) => this.recordExchangeWireError(s, grant, boundSignal(ctx), err),
      onHopLimit: null,
    }
  }
}
