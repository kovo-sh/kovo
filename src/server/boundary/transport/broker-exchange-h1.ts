/**
 * Request-broker HTTP/1.1 layer: the brokered HTTP/1.1 exchange stage hooks with per-hop scope
 * re-admission, CSRF binding, session re-auth retry and redirect following.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { requireCanonicalOrigin, whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isLocalLabRedirectTargetOrigin } from './approval-judge-stages.ts'
import { injectPersonaHeadersOntoOutbound } from '../../broker-session-isolation.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import { missingCompanionHeaders } from '../custody/vault-header-custody.ts'
import { boundSignal, httpResponse } from './pipeline.ts'
import type { ExchangeCtx, ExchangeHooks } from './spi.ts'
import { isErr } from '../../core/fx/result.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { nextRedirectHop } from '../egress/redirect-transition.ts'
import { isSchemefulSameSite } from '../../public-suffix.ts'
import {
  type BrokerHttpRequest,
  buildWireCredentialProvenance,
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
  maxRedirects,
  stageOutboundHeaders,
} from './broker-types.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import { frozenForkSourceKey } from './broker-jar-seed.ts'
import { isJarBudgetExhausted } from './broker-jar-policy.ts'
import { runScopeKey } from './broker-jar-scope.ts'
import {
  type ExchangeHopState,
  type HopCookieBinding,
  type VaultHeaderNames,
} from './broker-exchange-stages.ts'
import { BrokerRefusedSessionBase } from './broker-refused-session.ts'
import {
  type AskerGone,
  type CredentialAnswer,
  type KnownPlace,
  learnPlace,
  mayAskAfter,
  ridesAt,
} from '../auth/credential-place.ts'
import type { CredentialPlace } from '../custody/vault-types.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { heldBackError } from './broker-errors.ts'
import { reauthErrorClass } from '../auth/session-liveness.ts'
import {
  credentialDigest,
  hopPlace,
  lostItsAsker,
  type PageAt,
  SHARED_LOGIN,
} from './broker-credential-place.ts'
import { firstHopRead } from './persona-custody-host.ts'
import { readCompleteBrokerBody } from './broker-response-custody.ts'
import type { Grant, RequestBroker } from './broker.ts'
import { type CsrfWireCarriers, mergeCsrfWireCarriers } from './broker-csrf-wire-binding.ts'
import {
  hopPersonaHeaders,
  hopSpeaksForPersona,
  isDocumentNavigation,
} from './broker-document-navigation.ts'
import { stagedWithVaultAtom } from './broker-vault-atom.ts'
import { carriedJarCookieCount, carriedLoginHeaders, loginRideOf } from './broker-token-alone.ts'
import { atomOmissionRefusal, withheldAtomsOf, withoutOmittedQuery } from './broker-omit-atom.ts'
import { wireCredentialAtomsOf } from './wire-auth-atoms.ts'
import { redeemedHeaderNamesOf } from './broker-redeemed-admission.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import type { WireCsrfBinding } from '../../core/ports/kernel-host-ports.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import { mintRedirectHopArmIdentity } from './broker-arm-identity.ts'
import { rawWirePathOf } from './admitted-request-target.ts'
import {
  FINAL_REDIRECT_OUTCOME,
  type RedirectOutcome,
  type RedirectRefusalCode,
} from './broker-redirect-outcome.ts'

type PreparedHttp = ReturnType<RequestBroker['prepareHttpRequest']>
type H1Options = Parameters<RequestBroker['executePreparedHttp']>[4]

/** H1 hop state: the shared exchange state plus the redirect-following hop fields. */
interface H1HopState extends ExchangeHopState {
  /** The request target as asked for, before `hostOmitCredentialAtoms` took a query credential off it. */
  readonly askedPathAndQuery: string
  signal: AbortSignal
  followRedirects: boolean
  redirectOrigins: Set<string>
  activeMethod: BrokerHttpRequest['method']
  activeBody: PreparedHttp['preparedBody']
  activeHeaders: Record<string, string>
  isCrossOriginHop: boolean
  /** Latched: the chain left the initial schemeful site at some hop, so no later hop is same-site again. */
  isCrossSiteHop: boolean
  vaultHeaderNames: VaultHeaderNames
  cookies: HopCookieBinding
  hopBody: string | Buffer | undefined
  injectedCsrfHeaderName: string | undefined
  /** CSRF carriers the binder bound on ANY hop so far (a redirect never erases an earlier hop's token). */
  csrfCarriers: CsrfWireCarriers
  /** ABN R6: the latest hop's CSRF wire binding (`bindCsrfCarrier`). */
  csrfWireBinding: WireCsrfBinding | null
  readonly redirectPaths: string[]
  /** COUNCIL-ARM-IDENTITY W1: each followed hop's own arm identity, minted before the broker advances past it. */
  readonly redirectHopArmIdentities: Readonly<HostArmIdentity>[]
  stripSensitiveHeaders: boolean
  /** Which of the persona's credentials this hop carries; null: only one of them reaches it, or the request chose. */
  credentialPlace: KnownPlace | null
  redirect: number
  redirectOutcome: RedirectOutcome
}

/** HTTP/1.1 layer of `RequestBroker`. */
export abstract class BrokerH1ExchangeBase extends BrokerRefusedSessionBase {
  /**
   * H1 stage hooks (Section 3.2 `appliesTo` includes 'h1'): the brokered HTTP/1.1 exchange with
   * per-hop scope re-admission, CSRF binding, session re-auth retry and redirect following. A
   * `prepared` request (batch / race burst / re-auth retry) skips re-preparation.
   */
  protected h1ExchangeHooks(
    preparedInput: PreparedHttp | null,
    asked: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): ExchangeHooks {
    const req = withoutOmittedQuery(asked)
    const fresh: Partial<H1HopState> = {
      ...this.newExchangeHopState(grant),
      discardResponseCookies: req.discardResponseCookies === true || req.hostTokenAlone === true,
      crossSite: req.hostCrossSite ?? null,
      identityBaseline: options.identityBaseline === true,
      isMadeUpTwin: options.madeUpTwin === true,
      renewalProofOnlyCookies: options.renewalProofOnlyCookies ?? null,
      companionProof: options.companionProof ?? null,
      askedPathAndQuery: asked.pathAndQuery,
      livenessAblatedAtomHmac: null,
      isCrossOriginHop: false,
      isCrossSiteHop: false,
      redirectPaths: [],
      redirectHopArmIdentities: [],
      csrfCarriers: [],
      csrfWireBinding: null,
      stripSensitiveHeaders: false,
      credentialPlace: null,
      redirect: 0,
      redirectOutcome: FINAL_REDIRECT_OUTCOME,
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
      onSettled: () => s.wireDeadline.dispose(),
    }
  }

  /**
   * Jar capture for every hop: once a response's Set-Cookie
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
      target: s.redirect === 0 ? s.prepared.target : undefined,
    })
    if (!hop.allowed) {
      this.purgeHopOriginJars(req, grant, s.url)
      this.denyH1Hop(s, req, grant, hop.reason)
    }
  }

  private purgeHopOriginJars(req: BrokerHttpRequest, grant: Grant, url: URL): void {
    const runId = runScopeKey(this.resolveScopeRunKey(req, grant))
    const scope = { kind: 'run_origin', runId, origin: url.origin } as const
    this.purgeSessionJars(scope, this.options.storage ?? grant.storage)
  }

  /** Why the broker will not follow a redirect to `target` (`null`: it may). Reads the exchange, never changes it. */
  private redirectTargetRefusal(
    s: H1HopState,
    grant: Grant,
    target: URL,
  ): { readonly reasonCode: RedirectRefusalCode; readonly message: string } | null {
    if (s.redirect === maxRedirects)
      return {
        reasonCode: 'redirect_limit',
        message: 'The response could not be followed within the redirect limit.',
      }
    // Local-lab containment: Tier-3 auto-approval is bound to the isolated lab origin, so a
    // redirect must never carry it to an external host — even if that host was (mis)scoped.
    if (s.localLab && !whenCanonicalOrigin(isLocalLabRedirectTargetOrigin)(target.origin))
      return {
        reasonCode: 'local_lab_redirect_escape',
        message: 'Local-lab requests may not follow redirects outside the isolated lab network.',
      }
    const hop = this.admissionEngine.admitScopeHop(target, grant, {
      allowQuery: true,
      redirectHop: true,
    })
    return hop.allowed ? null : { reasonCode: hop.reasonCode, message: hop.reason }
  }

  /**
   * A redirect that is not rewritten to GET keeps the method and body. A state-changing redirect therefore needs a fresh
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
    // `toAdmissionRequest` is the one builder: host-stamped facts (`hopCustody`, upload mints) ride every re-admission.
    const hop = { ...req, origin: target.origin, method: activeMethod, headers: s.activeHeaders }
    const hopDecision = this.admissionEngine.admit(
      {
        ...this.toAdmissionRequest({ ...hop, pathAndQuery: targetPathAndQuery }, options, grant),
        normalizedHeaders: s.activeHeaders,
        checkCallerHeaders: false,
        body: multipart || typeof bodyForHop !== 'string' ? undefined : bodyForHop,
        personaHandle: includePersona ? (personaHandle ?? null) : null,
        authMutation: undefined, // screened on the first hop; the target is judged on what it is sent
        redirectHop: true,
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
        const why = atomOmissionRefusal(req, preparedInput !== null)
        if (why === null) return
        s.url = s.prepared.url
        s.activeMethod = req.method
        deny(`Credential omission refused: ${why}; no request was sent.`)
      },
      'auth-mutation': async ctx => {
        await this.applyAuthMutationIfNeeded(s.prepared, req, grant, boundSignal(ctx))
      },
      'session-binding': async ctx => {
        const { prepared } = s
        const bound = boundSignal(ctx)
        s.signal = req.askedBy ? AbortSignal.any([bound, req.askedBy]) : bound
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
        // A hop that leaves credentials out leaves them out of the login its source session rides, never another one.
        const source =
          req.hostOmitCredentialAtoms === undefined ? undefined : req.frozenForkFromJarId
        s.effectivePersona = await this.resolveEffectivePersonaHeaders(
          source === undefined ? req : { ...req, session: source },
          grant,
          s.initialOrigin,
          s.personaHandle,
          prepared.resolvedPersonaHeaders,
          options.refreshedPersonaHeaders,
          s.extraSecrets,
          s.signal,
          options.raceBurst,
        )
        const persona = grant.personas?.get(s.personaHandle ?? '')
        const login = s.effectivePersona.personaHeaders
        const held = carriedLoginHeaders(req, login, persona, s.effectivePersona)
        s.personaHeaders = hopPersonaHeaders(req, held)
        s.url = new URL(prepared.url.href)
        const isHostRead = options.renewalProof || options.identityBaseline || options.raceBurst
        if (!isHostRead) await this.ensureIdentityBaseline(s, req, grant)
        if (!req.hostTokenAlone)
          s.jar = this.getOrCreateSessionJar(this.jarRequestOf(req, grant), grant)
        else if (req.pinnedJarSnapshot) deny('A hop that carries no cookie pins no jar snapshot.')
        if (!isHostRead) await this.proveHopRenewal(s, req, grant)

        // Its own answer is the evidence: the page a redirect leads to is another request.
        if (req.hostOmitCredentialAtoms !== undefined) s.followRedirects = false
        s.started = this.now()
        s.deadline = s.wireDeadline.arm(s.signal, s.timeoutMs)
        s.redirectOrigins = new Set<string>([s.url.origin])
        s.activeMethod = req.method
        s.activeBody = prepared.preparedBody
        s.activeHeaders = { ...s.cleanHeaders }
        const jarred = carriedJarCookieCount(req, s.jar?.cookies.values(), s.url)
        // A cross-site request may present the persona's jar though none of its vault cookies rides.
        const signedIn = req.hostCrossSite ? login : held
        s.loginRide = loginRideOf(req, login, held, persona, jarred.leavesOut)
        s.includePersona = hopSpeaksForPersona(signedIn, s.personaHeaders, jarred.carried)
        const personaCookieRaw = headerCI(login ?? {}, 'cookie')
        s.replaceableLogin =
          s.includePersona || req.hostCrossSite
            ? { personaCookieRaw, persona, login: s.effectivePersona }
            : null
        const partial = req.hostTokenAlone ?? req.hostCrossSite
        if (partial !== undefined && !s.includePersona) s.personaHandle = undefined
      },
      'hop-preflight': ctx => {
        s.redirect = ctx.hop.index
        this.checkH1Hop(s, req, grant)
        s.redirectOrigins.add(s.url.origin)
        s.isCrossOriginHop = s.url.origin !== s.initialOrigin
        s.isCrossSiteHop ||= !isSchemefulSameSite(s.url, new URL(s.initialOrigin))
        // Hard invariant: NEVER forward persona credentials across cross-origin redirects.
        if (s.isCrossOriginHop) {
          s.includePersona = false
          s.replaceableLogin = null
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
        const outboundHeaders = (s.outboundHeaders = stageOutboundHeaders(s.activeHeaders))
        const atom = req.hostOnlyVaultAtom
        s.credentialPlace = this.credentialPlaceOf(s, req, grant, options)
        const place = s.credentialPlace?.place ?? 'both'
        const onlyCookies = s.renewalProofOnlyCookies
        const injected = injectPersonaHeadersOntoOutbound({
          includePersona: s.includePersona,
          personaHeaders: Object.fromEntries(
            Object.entries(s.personaHeaders ?? {}).filter(([k]) =>
              atom
                ? stagedWithVaultAtom(atom, k)
                : ridesAt(place, k) && (onlyCookies === null || k.toLowerCase() === 'cookie'),
            ),
          ),
          outboundHeaders,
          stripSensitiveHeaders: s.stripSensitiveHeaders,
          crossOriginSensitiveHeaders: CREDENTIAL_HEADERS,
          setHeader: (headers, key, value) => this.setOutboundHeader(headers, key, value),
        })
        // The persona's token would have replaced a caller's own one: where it is left out, that one never takes its place.
        if (place === 'cookie')
          for (const name of Object.keys(outboundHeaders))
            if (!ridesAt(place, name)) delete outboundHeaders[name]
        const personaCookieRaw = injected.personaCookieRaw
        s.vaultHeaderNames = injected.vaultHeaderNames
        // A companion may itself be a gate the anonymous replay lacks, so a lone vault atom rides without any.
        // Nor does any ride a proof hop: its cookie is the one credential the app may answer to.
        const isLone = atom !== undefined || onlyCookies !== null
        const companionsRide = s.includePersona && !isLone && !isDocumentNavigation(req)
        const persona = companionsRide ? grant.personas?.get(s.personaHandle ?? '') : undefined
        const sent = Object.keys(outboundHeaders)
        const companions = new Map<string, string>()
        for (const [key, value] of persona ? missingCompanionHeaders(sent, persona, s.url) : []) {
          this.setOutboundHeader(outboundHeaders, key, value)
          companions.set(key.toLowerCase(), value)
        }
        s.companionHeaders = companions
        const { syntheticAuthHeader } = s.prepared
        if (syntheticAuthHeader && !s.stripSensitiveHeaders && onlyCookies === null) {
          this.setOutboundHeader(
            outboundHeaders,
            syntheticAuthHeader.name,
            syntheticAuthHeader.value,
          )
        }

        this.applyLabTraceIdHeader(outboundHeaders, req, s.localLab)

        s.cookies = this.bindHopCookies(s, req, grant, {
          personaCookieRaw,
          tokenAlone: place === 'token',
          isCrossSiteHop: s.isCrossSiteHop,
          activeMethod: s.activeMethod,
          onlyCookies,
          deny,
        })
      },
      'csrf-binding': () => {
        this.bindH1HopCsrf(s, req, grant)
      },
    }
  }

  /** Which credentials this hop carries. A request that names or alters one itself is sent as it says. */
  private credentialPlaceOf(
    s: H1HopState,
    req: BrokerHttpRequest,
    grant: Grant,
    { credentialPlace }: H1Options,
  ): KnownPlace | null {
    if (!s.includePersona || req.hostOnlyVaultAtom || req.authMutation) return null
    if (credentialPlace !== undefined) return { place: credentialPlace, from: 'app' }
    const persona = grant.personas?.get(s.personaHandle ?? '')
    const runKey = this.resolveScopeRunKey(req, grant)
    const at = { runKey, persona, method: s.activeMethod, url: s.url }
    return hopPlace(this.credentialPlaces, at, s.personaHeaders, s.effectivePersona)
  }

  /**
   * After a `401` in a part of the app the page never used: ask the app by harmless reads which credentials it takes there
   * (`learnPlace`). True when the request was sent with others than those, so it goes out once more; otherwise the refusal is
   * the answer. A fork, a race, a frozen jar and a request with a credential or cookies of its own are never asked for.
   */
  private async askCredentialPlace(
    s: H1HopState,
    req: BrokerHttpRequest & JarIsolationScope,
    grant: Grant,
    options: H1Options,
  ): Promise<boolean> {
    const { credentialPlace: sent, personaHandle, personaHeaders, url, signal } = s
    const persona = grant.personas?.get(personaHandle ?? '')
    const asks = sent !== null && mayAskAfter(sent) && options.credentialPlace === undefined
    if (!asks || s.response.status !== 401 || !persona || !personaHeaders) return false
    if (signal.aborted) return false
    if (
      options.raceBurst ||
      req.forkDial ||
      req.pinnedJarSnapshot ||
      req.hostCookieSlotSwap ||
      sessionScopeOf(req.session)?.kind === 'frozen_jar'
    )
      return false
    if (req.allowSessionDestructive || s.wireCredentialProvenance.callerAuthHeaderNames.length > 0)
      return false
    const isRead = isReplaySafeReadMethod(s.activeMethod)
    // Like a re-login: a write is only sent again when its first hop was refused.
    if (!isRead && s.redirect > 0) return false
    const template = `${url.origin}${url.pathname}`
    const page = { origin: url.origin, pathAndQuery: `${url.pathname}${url.search}`, template }
    // The reads belong to this request: they enter the hold it is in, and each has as long as the request itself.
    const own = {
      ...(req.leaseToken !== undefined ? { leaseToken: req.leaseToken } : {}),
      ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
    }
    // A sign-in check holds a session of its own and gives it back: a read as its account opens no other one.
    const { session, jarIsolation } = req
    const held = jarIsolation && session !== undefined ? { session, jarIsolation } : {}
    // A cancelled request, or one whose hold ended, says nothing of the app: the next one that waits asks.
    const gone: AskerGone = { kind: 'asker_gone' }
    let isGone = false
    const read = async (as: CredentialAnswer['sent']) => {
      const failed = (message: string, errorClass: string): null => {
        const detail = { persona: persona.handle, sent: as, errorClass }
        const store = this.options.storage ?? grant.storage
        store?.event(s.telemetryRunId, 'broker.credential_place.read_failed', message, detail)
        return null
      }
      const io = { personaHandle: persona.handle, persona, request: req }
      const { probe, hopOf } = firstHopRead(io, page, as === 'nothing' ? 'signed_out' : 'persona')
      try {
        const asked = { ...probe, ...own, ...(as === 'nothing' ? {} : held) }
        const sent = await this.executePreparedHttp(null, asked, grant, signal, {
          ...{ bypassConcurrency: true, reauthAttempted: true },
          ...(as === 'nothing'
            ? {}
            : { refreshedPersonaHeaders: personaHeaders, credentialPlace: as }),
        })
        if (isErr(sent)) {
          const { refusal } = sent.error
          if (refusal.kind !== 'no_turn') throw heldBackError(sent.error)
          isGone = lostItsAsker(refusal)
          const why = 'A read that asks which credentials the app takes was not sent: it got no turn.'
          return isGone ? null : failed(why, refusal.code)
        }
        const { status, respHeaders } = sent.value
        const hop = hopOf({ status, respHeaders, captured: readCompleteBrokerBody(sent.value) })
        return { status: hop.status, expired: hop.expiry !== null }
      } catch (err) {
        const byKovo = err instanceof KillSwitchTrippedError || isJarBudgetExhausted(err)
        if (byKovo || signal.aborted) throw err
        return failed(
          'The app gave no answer to a read that asks which credentials it takes.',
          reauthErrorClass(err),
        )
      }
    }
    const goneOr = (err: unknown): AskerGone => {
      if (signal.aborted && !(signal.reason instanceof KillSwitchTrippedError)) return gone
      throw err
    }
    const refused = { sent: sent.place, status: isRead ? s.response.status : null }
    const learned = await this.credentialPlaces.learn(
      { runKey: this.resolveScopeRunKey(req, grant), persona, url },
      { credential: credentialDigest(personaHeaders), hold: req.leaseToken ?? null },
      s.deadline,
      () => learnPlace(refused, read).then(got => (isGone ? gone : got), goneOr),
    )
    return learned.kind === 'learned' && learned.place !== sent.place && !signal.aborted
  }

  /** What a `method` request of `persona` to `url` carries now in that run, for a host check that sends none itself. */
  credentialPlaceAt(at: PageAt & { readonly method: string }): CredentialPlace {
    const headers = buildPersonaHeader(at.persona, requireCanonicalOrigin(at.url.origin))
    return hopPlace(this.credentialPlaces, at, headers, SHARED_LOGIN)?.place ?? 'both'
  }

  /** What the app answered in that run when it was asked which of `persona`'s present credentials it takes at `url`. */
  credentialAnswersAt({ runKey, persona, url }: PageAt): readonly CredentialAnswer[] {
    const headers = buildPersonaHeader(persona, requireCanonicalOrigin(url.origin))
    return this.credentialPlaces.answersAt(runKey, persona, url, credentialDigest(headers))
  }

  /** Automatic CSRF carrier binding (the shared `bindCsrfCarrier`) + the hop's wire credential provenance. */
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
    this.withholdAtoms(s, req, grant)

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
      hostForgedSession: req.hostForgedSession !== undefined,
      redeemedHeaderNames: redeemedHeaderNamesOf(outboundHeaders, digest =>
        this.isRedeemedTokenAdmitted(
          this.resolveScopeRunKey(req, grant),
          digest,
          req,
          grant,
          s.url.origin,
        ),
      ),
    })
  }

  /**
   * The request whose jar `req` rides. A source session that was never set a cookie holds no jar to fork, and its own
   * hops carry vault credentials alone: a hop that leaves one of those out rides the plain frozen session instead.
   */
  private jarRequestOf(req: BrokerHttpRequest, grant: Grant): BrokerHttpRequest {
    if (req.hostOmitCredentialAtoms === undefined) return req
    const holdsJar = (source: BrokerHttpRequest): boolean =>
      this.sessionJars.has(frozenForkSourceKey(source, grant) ?? '')
    // A first hop inside a lab fork may clone the live source jar (`jarSeedOf`).
    const { forkDial: _dial, ...live } = req
    if (holdsJar(req) || holdsJar(live)) return req
    const { frozenForkFromJarId: _source, ...plain } = req
    return plain
  }

  /** Take the credentials `hostOmitCredentialAtoms` names off the finished hop, after the binder read them. */
  private withholdAtoms(s: H1HopState, req: BrokerHttpRequest, grant: Grant): void {
    const omit = req.hostOmitCredentialAtoms
    if (omit === undefined) return
    const runKey = this.resolveScopeRunKey(req, grant)
    const { outboundHeaders } = s
    const left = withheldAtomsOf(omit, {
      atoms: wireCredentialAtomsOf(this.wireAuthCustody, runKey, {
        ...{ outboundHeaders, attestedHeaderNames: s.vaultHeaderNames },
        url: new URL(s.askedPathAndQuery, s.url),
        secrets: [...s.secrets, ...this.getRegisteredSecrets(runKey), ...s.extraSecrets],
        ...{ vault: { kind: 'no_vault_credential' }, jar: { kind: 'other' } },
      }),
      cookies: s.cookies,
      cookieHeader: headerCI(outboundHeaders, 'cookie'),
    })
    if (left.kind === 'refused')
      return this.denyH1Hop(
        s,
        req,
        grant,
        `Credential omission refused: ${left.why}; no request was sent.`,
      )
    for (const name of Object.keys(outboundHeaders)) {
      const lower = name.toLowerCase()
      if (left.headerNames.has(lower) || lower === 'cookie') delete outboundHeaders[name]
    }
    if (left.cookieHeader !== null)
      this.setOutboundHeader(outboundHeaders, 'Cookie', left.cookieHeader)
    s.vaultHeaderNames = s.vaultHeaderNames.filter(name => !left.headerNames.has(name))
    s.cookies = left.cookies
    if (s.hopCookieLineage) s.hopCookieLineage = { ...s.hopCookieLineage, binding: left.cookies }
    s.jarSnapshot = null
    const mirrored = s.csrfWireBinding?.mirroredCookie ?? null
    if (s.csrfWireBinding && mirrored !== null && !left.cookies.mergedCookies.has(mirrored))
      s.csrfWireBinding = { ...s.csrfWireBinding, mirroredCookie: null }
    s.livenessAblatedAtomHmac = left.livenessAblatedAtomHmac
  }

  /**
   * Follow a `Location` redirect (3xx without `Location`, e.g. a Next.js Server Action 303 +
   * `x-action-redirect`, is not followable: it is the final recorded exchange, never a tool error). A refused target
   * (limit, malformed, lab containment, scope) settles the received 3xx with its `redirectOutcome`; a state-changing
   * redirect that needs an approval still throws (`authorizeH1RedirectTarget`).
   */
  private async followH1Redirect(
    s: H1HopState,
    ctx: ExchangeCtx,
    req: BrokerHttpRequest,
    grant: Grant,
    options: H1Options,
  ): Promise<void> {
    const { response } = s
    if (!s.followRedirects) return
    const next = nextRedirectHop({
      url: s.url,
      method: s.activeMethod,
      headers: new Headers(s.activeHeaders),
      status: response.status,
      location: response.headers.location ?? null,
    })
    if (next.kind === 'final') return
    // Every refusal is decided before the exchange advances: the received 3xx then settles as its own response.
    if (next.kind === 'malformed_location') {
      const refusedTarget = String(response.headers.location)
      this.auditRefusedHop(s, req, grant, {
        ...{ method: s.activeMethod, url: s.url },
        message: 'The redirect destination is invalid.',
      })
      s.redirectOutcome = {
        kind: 'redirect_refused',
        reasonCode: 'malformed_location',
        refusedTarget,
      }
      return
    }
    // A `#fragment` is client-side only and never reaches the wire: drop it before hop admission so a fragment
    // redirect is not mistaken for an out-of-scope hop.
    next.url.hash = ''
    const refusal = this.redirectTargetRefusal(s, grant, next.url)
    if (refusal !== null) {
      const { reasonCode, message } = refusal
      this.auditRefusedHop(s, req, grant, { method: s.activeMethod, url: next.url, message })
      if (reasonCode === 'out_of_scope') this.purgeHopOriginJars(req, grant, next.url)
      s.redirectOutcome = { kind: 'redirect_refused', reasonCode, refusedTarget: next.url.href }
      return
    }
    // Per-hop identity: this hop's own sent bytes, before `s.url` / headers advance to the next hop.
    s.redirectHopArmIdentities.push(this.mintRedirectHopIdentity(s, req, grant))
    s.url = next.url
    if (next.body === 'drop') {
      s.activeMethod = 'GET'
      s.activeBody = undefined
    } else {
      // The same method and body go out again. Re-authorize the exact redirect target before
      // a single byte is sent there; fail closed with the target in BrokerApprovalRequired.
      this.authorizeH1RedirectTarget(s, req, grant, options, s.url, s.hopBody ?? s.activeBody)
      const readFollow =
        response.status < 307 && (s.activeMethod === 'GET' || s.activeMethod === 'HEAD')
      try {
        if (req.egress.plane === 'page_http' && !readFollow)
          await req.egress.admitRepeatedWrite({ method: s.activeMethod, url: s.url.href })
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err)
        return this.denyH1Hop(s, req, grant, `The redirected write was refused: ${reason}`)
      }
    }
    s.activeHeaders = Object.fromEntries(next.headers)
    s.redirectPaths.push(`${s.url.pathname}${s.url.search}`)
    ctx.hop.next = 'redirect'
  }

  /** COUNCIL-ARM-IDENTITY W1 (E1): one followed redirect hop's arm identity from the bytes that hop sent. */
  private mintRedirectHopIdentity(
    s: H1HopState,
    req: BrokerHttpRequest,
    grant: Grant,
  ): Readonly<HostArmIdentity> {
    const runKey = this.resolveScopeRunKey(req, grant)
    const secrets = [...s.secrets, ...this.getRegisteredSecrets(runKey), ...s.extraSecrets]
    return mintRedirectHopArmIdentity(
      this.wireAuthCustody,
      runKey,
      this.hopWireAuthInput(s, req, grant, s.activeMethod, secrets),
    )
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
        const pinned = await this.leaseExchangeSlot(s, ctx, req, grant, {
          method: s.activeMethod,
          body: s.activeBody,
          signal: s.signal,
          slot: options,
          plane: s.redirect === 0 ? req.egress.plane : 'broker_redirect',
          injectedCsrfHeaderName: s.injectedCsrfHeaderName,
        })
        if (isErr(pinned)) return pinned.error
        // On the wire the app may act on it, whoever still waits for the answer.
        if (req.askedBy) s.deadline = s.wireDeadline.arm(boundSignal(ctx), s.timeoutMs)
        const hopRawPath = s.redirect === 0 ? rawWirePathOf(s.prepared.target) : undefined
        ctx.hop.method = s.activeMethod
        if (s.redirect === 0) s.wireRequestBody = s.hopBody ?? null
        ctx.hop.wire = {
          protocol: 'h1',
          url: s.url,
          ...pinned.value,
          deadline: s.deadline,
          auditOrigin: s.url.origin,
          options: {
            method: s.activeMethod,
            headers: s.outboundHeaders,
            ...(s.hopBody !== undefined ? { body: s.hopBody } : {}),
            maxBodyBytes: Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes),
            ...(req.wholeBodyMaxBytes !== undefined
              ? { wholeBodyMaxBytes: req.wholeBodyMaxBytes }
              : {}),
            readBody: true,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: s.ks,
            ...(hopRawPath ? { rawPath: hopRawPath } : {}),
          },
        }
        return null
      },
      'response-capture': ctx => {
        s.response = httpResponse(ctx)
        this.checkH1Hop(s, req, grant)
        this.observeExchangeResponse(s, req, grant)
      },
      'session-refresh': async ctx => {
        // The refusal of a hop that left a credential out says nothing about the persona's own session.
        if (req.hostOmitCredentialAtoms !== undefined) return null
        // Before the session is blamed: the app may only refuse a credential it does not expect there.
        if (await this.askCredentialPlace(s, req, grant, options)) {
          const again = { ...s.prepared, secrets: this.collectRequestSecrets(req, grant) }
          const sent = await this.executePreparedHttp(
            ...([again, req, grant, boundSignal(ctx), options] as const),
          )
          if (isErr(sent)) return sent.error.refusal
          ctx.result = sent.value
          ctx.meta.shortCircuit = {
            by: 'session-refresh',
            reason: 'the app takes other credentials there; exchange retried once',
          }
          return null
        }
        // Session-expiry auto-refresh (401, pre-redirect 3xx login redirect, 403 invalid_token challenge):
        // invoke the rate-limited persona re-auth callback once, then retry with fresh Vault credentials.
        const refreshed = await this.refreshExchangePersona(
          ctx,
          s,
          req,
          grant,
          options.reauthAttempted,
        )
        if (refreshed?.kind === 'recovered' && !s.signal.aborted) {
          const refreshedPrepared = {
            ...s.prepared,
            secrets: this.collectRequestSecrets(req, grant),
            ...(refreshed.rebuilt
              ? { servedGeneration: this.servedGenerationOf(grant, s.personaHandle) }
              : {}),
          }
          const sent = await this.executePreparedHttp(
            refreshedPrepared,
            req,
            grant,
            boundSignal(ctx),
            {
              ...options,
              reauthAttempted: refreshed.credential,
              ...(refreshed.rebuilt ? { refreshedPersonaHeaders: refreshed.rebuilt } : {}),
            },
          )
          if (isErr(sent)) return sent.error.refusal
          ctx.result = sent.value
          ctx.meta.shortCircuit = {
            by: 'session-refresh',
            reason: 'persona re-authenticated; exchange retried once',
          }
        }
        return null
      },
      'cookie-jar-capture': () => {
        // Nor does a cookie it sets or clears: the frozen jar absorbs none, and no custody ledger records it.
        if (req.hostOmitCredentialAtoms !== undefined) return
        this.captureExchangeJar(s, grant, s.activeMethod, s.hopBody ?? s.activeBody)
      },
      'redirect-follow': ctx => this.followH1Redirect(s, ctx, req, grant, options),
      'second-order-canary-scan': () => {
        this.scanExchangeSecondOrder(s, req, grant)
      },
      'redaction-projection': async ctx => {
        const result = this.projectExchangeResult(s, req, grant, {
          method: s.activeMethod,
          redirectOrigins: [...s.redirectOrigins],
          redirectPaths: s.redirectPaths,
          redirectOutcome: s.redirectOutcome,
          injectedCsrfHeaderName: s.injectedCsrfHeaderName,
          csrfCarriers: s.csrfCarriers,
          csrfWireBinding: s.csrfWireBinding,
          redirectHopArmIdentities: s.redirectHopArmIdentities,
        })
        ctx.result = await this.verifyRefusedSessionStanding(result, s, req, grant)
      },
    }
  }
}
