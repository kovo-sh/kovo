/**
 * Request-broker exchange hop-custody layer: the mutable per-exchange hop state plus the hop steps
 * that bind persona/jar cookies. Split out of `broker-exchange-stages.ts` (behavior-preserving).
 */
import { isErr, mapResult, type Result } from '../../core/fx/result.ts'
import type { SlotRefusal } from './broker-errors.ts'
import { requireCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { PersonaSessionStamp } from '../../core/ports/persona-session-stamp.ts'
import type { PersonaHopStanding } from './persona-session-window.ts'
import type { injectPersonaHeadersOntoOutbound } from '../../broker-session-isolation.ts'
import {
  cookieHeaderPairs,
  type CookieSlotScope,
  selectEligibleJarCookies,
} from './broker-hop-cookies.ts'
import {
  type HopCookieBinding,
  mergeHopCookies,
  type VaultCookieCredential,
} from './broker-hop-cookie-merge.ts'
import {
  keepOnlyProofCookies,
  type CompanionProofHop,
  type ProofCookie,
} from './broker-renewal-proof.ts'
import { type NamedSecret, redact } from '../../redact.ts'
import type { BrokerLocalDenialCode } from './broker-http.ts'
import { egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import type {
  AdmittedHop,
  EgressDialTarget,
  EgressForwardJudge,
  EgressPlane,
} from '../../core/ports/egress-judge.ts'
import { egressRefusalReasonCode, type RunEgressSeal } from './live-egress-judge.ts'
import type { CustodyExchange, CustodyPreWireHop } from './persona-auth-custody-types.ts'
import { type GlobalKillSwitch } from '../../kill-switch.ts'
import { DERIVED_JWT_HANDLE_ADMITTED_EVENT, type WireBindingHmac } from './wire-auth-atoms.ts'
import { observed } from './broker-helpers.ts'
import { quiesceWorkerId } from './broker-origin-quiesce.ts'
import { sessionShareRefusal } from '../identity/cookie-ablation.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { resolveJarKey, type SessionJar, type StoredCsrfToken } from './broker-jar.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type HostCookieSlotSwap,
  normalizeRunKey,
  type OriginQuiesceStamp,
  type PublicAddress,
  type PublicObservation,
  type RawHttpResponse,
  routeCircuitKey,
  type RouteScope,
  routeScopeForHop,
  type StagedOutboundHeaders,
  type WireCredentialProvenance,
} from './broker-types.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { addVaultSecretDigests } from './broker-ephemeral-tokens.ts'
import { authorizationCredentialOf } from './request-admission-headers.ts'
import {
  type JarCaptureHost,
  setCookieLinesOf,
  syncObservedJarCsrf,
} from './broker-exchange-cookie-stage.ts'
import type { ExchangeWireDeadline } from './broker-wire-deadline.ts'
import { BrokerWsBase } from './broker-ws.ts'
import type { Grant, JarKeyScope, RequestBroker } from './broker.ts'
import type { PersonaRoundLease } from './persona-round-lease.ts'
import type { ExchangeCtx } from './spi.ts'
import {
  allSetCookiesToleratedForJar,
  bumpJarOnPersonaDrift,
  computeNonCookieContextHeaderDigest,
  computeSentCookieSources,
  type ExchangeJarLineage,
  type HopJarLineageFacts,
} from './broker-jar-incarnation.ts'
import type { JarCookieEntry } from './broker-jar-types.ts'
import { carriedJarCookies, type LoginRide } from './broker-token-alone.ts'
import type {
  ForkSessionGap,
  RuntimeJarSnapshotHandle,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { forgedSessionBindingOf, forgedSessionDigestOf } from './broker-host-cookie-custody.ts'
import { vaultAtomBindingOf } from './broker-vault-atom.ts'
import { cloneDrawnOn, forkCookieGapOf } from './broker-fork-session.ts'
import {
  captureJarSnapshot,
  type JarSnapshotHop,
  pinnedJarEntriesOf,
  pinnedJarSecrets,
} from './broker-jar-snapshot.ts'

type PreparedHttp = ReturnType<RequestBroker['prepareHttpRequest']>

/**
 * Mutable state of one brokered H1/H2 exchange, written stage by stage (`session-binding` binds
 * the prepared request, later stages fill the hop fields). One object per exchange.
 */
export interface ExchangeHopState {
  prepared: PreparedHttp
  initialOrigin: CanonicalOrigin
  localLab: boolean
  personaHandle: PreparedHttp['personaHandle']
  cleanHeaders: PreparedHttp['cleanHeaders']
  secrets: PreparedHttp['secrets']
  maxRps: number
  timeoutMs: number
  ks: GlobalKillSwitch
  started: number
  deadline: AbortSignal
  readonly wireDeadline: ExchangeWireDeadline
  signal?: AbortSignal // caller-bound exchange signal (captured at slot lease); bounds persona re-auth
  effectivePersona: Awaited<ReturnType<RequestBroker['resolveEffectivePersonaHeaders']>>
  personaHeaders: PreparedHttp['resolvedPersonaHeaders']
  /**
   * The whole login whose vault cookies an answer's `Set-Cookie` replaces, those `SameSite` kept off the request included:
   * the browser holds them all the same. `null`: the exchange speaks for nobody, or a redirect left the initial origin.
   */
  replaceableLogin: VaultCookieCredential | null
  url: URL
  jar: SessionJar | undefined
  /** `BrokerHttpRequest.discardResponseCookies`: the jar absorbs nothing of the exchange's responses. */
  discardResponseCookies: boolean
  /** `BrokerHttpRequest.hostCrossSite`: the jar absorbs only the cookies such an answer may set (`null`: every one). */
  crossSite: NonNullable<BrokerHttpRequest['hostCrossSite']> | null
  /** How much of the persona's login the exchange carries. */
  loginRide: LoginRide
  /** The host's own identity baseline read (`broker-identity-baseline.ts`). */
  identityBaseline: boolean
  /** The cookies a renewal proof hop asks about: the jar absorbs those alone of its answer (`null`: no proof hop). */
  renewalProofOnlyCookies: readonly ProofCookie[] | null
  /** The host asks which of the persona's cookies sign it in (`settleHopRenewals`; `null`: no such hop). */
  companionProof: CompanionProofHop | null
  includePersona: boolean
  addresses: PublicAddress[]
  outboundHeaders: StagedOutboundHeaders
  vaultCookies: Map<string, string>
  /** Custody scope of each vault cookie of the hop whose scope is known (`mergeHopCookies`). */
  vaultCookieScopes: ReadonlyMap<string, CookieSlotScope>
  /** Every cookie name the persona's vault or the jar held when the hop was built, whatever its path. */
  heldCookieNames: ReadonlySet<string>
  /**
   * The persona companion headers the broker itself injected on the current hop (`missingCompanionHeaders`; lowercased
   * name -> exact value): persona session custody riding beside the vault credential, never a caller credential.
   */
  companionHeaders: ReadonlyMap<string, string>
  wireCredentialProvenance: WireCredentialProvenance
  hopRouteTemplate: RouteScope
  telemetryRunId: string | null
  /** Whose pacing and breaker state this hop feeds: its fork's own lane, else its origin (`ForkAdmissionLanes`). */
  admissionLane: string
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
  /** The hop's refusal may be the answer to nobody signed in (`ForkSentinelResult`, or `cookies_in_part`). */
  sessionDoubt: boolean
  /** Broker counter before the exchange was sent (`PersonaSessionWindows`). */
  readonly sessionSentAt: number
  sessionStanding: PersonaHopStanding
  /** The check page served the persona's session after this hop was sent (never a declared or fork hop). */
  sessionVerifiedAlive: boolean
  /** The persona hop's answer reads as one to somebody signed out (`classifyBrokerSession`), whatever its status. */
  readsSignedOut: boolean
  /** The current hop as the persona custody read it (`null`: it judged none). */
  custodyExchange: CustodyExchange | null
  /** The hop goes out as an account nobody has (`made-up-account.ts`): no ledger compares it with a real one. */
  isMadeUpTwin: boolean
  /** `null`: no judged hop of a shared or isolated persona session. */
  personaSession: PersonaSessionStamp | null
  /** The persona round lease the exchange rides (`null` = no persona, or the shared persona session). */
  personaLease: PersonaRoundLease | null
  /** DJ-RCP S2: the exchange's jar lineage across its hops (`stampHopJarLineage`, minted at projection). */
  readonly lineage: ExchangeJarLineage
  /** DJ-RCP S2: the current hop's cookie merge + every jar entry eligible to ride it (`bindHopCookies`). */
  hopCookieLineage: {
    readonly binding: HopCookieBinding
    readonly eligibleJarEntries: ReadonlyMap<string, readonly JarCookieEntry[]>
  } | null
  /** The one credential the host left out of the hop (`broker-omit-atom.ts`); `null`: none, or several. */
  livenessAblatedAtomHmac: WireBindingHmac | null
  /** The jar entries a single-hop persona read presented (`captureJarSnapshot`; `null`: none, or a followed redirect). */
  jarSnapshot: RuntimeJarSnapshotHandle | null
  /** Why the cookies of some hop so far are not its fork's own (`forkCookieGapOf`; a live exchange never reads it). */
  forkCookieGap: ForkSessionGap | null
  /** Secrets minted during this exchange (isolated re-mint, rotated/retired jar values) to redact too. */
  readonly extraSecrets: NamedSecret[]
  readonly defaultRps: number
}

export type { HopCookieBinding }

/** A write as its address tells it. */
export interface PlainWrite {
  readonly method: BrokerHttpRequest['method']
  readonly url: URL
}

export type VaultHeaderNames = ReturnType<
  typeof injectPersonaHeadersOntoOutbound
>['vaultHeaderNames']

/** Exchange-stage layer of `RequestBroker` (shared H1/H2 hop steps + jar/CSRF capture). */
/** Hop-custody layer of `RequestBroker` (abstract hooks, cookie binding, per-hop credential custody). */
export abstract class BrokerExchangeHopCustodyBase extends BrokerWsBase {
  protected abstract decodeCsrfToken(
    ...args: Parameters<RequestBroker['decodeCsrfToken']>
  ): ReturnType<RequestBroker['decodeCsrfToken']>
  protected abstract setOutboundHeader(
    ...args: Parameters<RequestBroker['setOutboundHeader']>
  ): ReturnType<RequestBroker['setOutboundHeader']>
  protected abstract executePreparedHttpOrThrow(
    ...args: Parameters<RequestBroker['executePreparedHttpOrThrow']>
  ): ReturnType<RequestBroker['executePreparedHttpOrThrow']>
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
      lineage: this.lineageRegistry,
      decodeToken: raw => this.decodeCsrfToken(raw),
      releaseSlot: (jar, slot, retired) => this.releaseJarSecretSlot(jar, slot, retired),
      bindSlot: (jar, slot, label, value, opts) =>
        this.bindJarSecretSlot(jar, slot, label, value, opts),
      makeCookieRoom: (jar, key, opts) => this.makeJarCookieRoom(jar, key, opts),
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
    // A proof round's script redeems only what its round registered; the run-wide channel carries just the bearer the
    // host itself put there (a `user.loginAs` sign-in's own session).
    if (
      req.hopCustody === 'isolated_prove' &&
      req.egress.plane === 'script_http' &&
      !(req.hostVaultSecrets ?? []).some(
        v => authorizationCredentialOf(v)?.sha256 === tokenDigestSha256,
      )
    )
      return false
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

  /** Audit one refused hop of the exchange (`url`: where it would have gone). */
  protected auditRefusedHop(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hop: {
      readonly method: BrokerHttpRequest['method']
      readonly url: URL
      readonly message: string
    },
  ): void {
    this.auditDenied(
      grant,
      hop.url.origin,
      {
        reasonCode: 'broker_denied',
        reason: hop.message,
        method: hop.method,
        path: `${hop.url.pathname}${hop.url.search}`,
        ...(s.includePersona && s.personaHandle ? { persona: s.personaHandle } : {}),
      },
      req.secrets,
    )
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
    this.auditRefusedHop(s, req, grant, { method, url: s.url, message })
    throw new BrokerDenied(message, reasonCode)
  }

  /**
   * Seal run `runId`'s live target: from here on every HTTP and WebSocket hop of the run is judged before the wire
   * (`live-egress-judge.ts`). Until then every hop of the run is refused.
   */
  bindRunEgressSeal(runId: string, seal: RunEgressSeal): void {
    this.authCustody.liveEgress.bindRun(normalizeRunKey(runId), seal)
  }

  /**
   * The judge of round `roundId` (a request's `egress.roundId`), to read its latched refusal from: it outlives the
   * round's release. `null` when the broker never saw the round.
   */
  openRoundEgressJudge(runId: string, roundId: string): EgressForwardJudge | null {
    return this.authCustody.liveEgress.latchOf(normalizeRunKey(runId), roundId)
  }

  /**
   * Everything that is asked before a request leaves: in one place, for one that this broker sends and for a page's write that leaves
   * by another way (`admitPageWrite`). The first refusal is noted and thrown, and nothing was sent. The address of a call need not name
   * what it changes: the `commit` of a page at the lab's Firestore names none of its documents. So `changes` are the plain writes that
   * would make the same change, and each question goes by the call or by each of them:
   *
   *   the approval of the scan, and its judge       the call with its whole body, once: an approval may be good for one use. Both ways
   *                                                 have it from `prepareHttpRequest` before they come here
   *   the stop switch                               the call
   *   the scan's addresses, and what it left out    each change; the call has it from its approval
   *   whose account an address names, by one read   the call and each change
   *   a round that ends sessions, the lane, a call
   *   that ended a session before, the own account  the call and each change
   *   an account that cannot sign in any more       the account, once and after the others: it may be let through as the one try
   *   the live target, for the copy that is sent    the call and each change
   */
  protected async askBeforeWire(
    leaving: {
      readonly req: BrokerHttpRequest
      readonly grant: Grant
      readonly runKey: string
      readonly plane: EgressPlane
      /** The account that it goes as, and whether by a session of its own. */
      readonly handle: string | null
      readonly isolated: boolean
      readonly call: PlainWrite
      readonly headers: Parameters<typeof routeScopeForHop>[2]
      readonly dial: EgressDialTarget
    },
    changes: readonly PlainWrite[],
    signal: AbortSignal,
  ): Promise<AdmittedHop> {
    const { req, grant, runKey, plane, handle, isolated, call, headers, dial } = leaving
    this.getKillSwitch().assertAllowed(grant.tenantId ?? null)
    const deny = ({ method, url }: PlainWrite, reason: string, code: BrokerLocalDenialCode) => {
      const path = `${url.pathname}${url.search}`
      const persona = handle === null ? {} : { persona: handle }
      const detail = { reasonCode: 'broker_denied', reason, method, path, ...persona } as const
      this.auditDenied(grant, url.origin, detail, req.secrets)
      throw new BrokerDenied(reason, code)
    }
    for (const change of changes) {
      const scope = this.admissionEngine.admitScopeHop(change.url, grant, { allowQuery: true })
      if (!scope.allowed) deny(change, scope.reason, 'exchange_hop_refused')
    }
    const universe = egressUniverseOf(dial.kind === 'fork' ? dial : null)
    const custodyHop = ({ method, url }: PlainWrite): CustodyPreWireHop => {
      const route = routeScopeForHop(method, url.pathname, headers)
      const template = routeCircuitKey(requireCanonicalOrigin(url.origin), route)
      return {
        ...{ runKey, handle, universe, lane: req.lane ?? null, isolated, method, template },
        ...{ origin: url.origin, pathname: url.pathname },
      }
    }
    // One lazy self read-back may scope an unscoped integer own id before the own-principal veto judges this write.
    const vetoJudged = universe.kind === 'canonical' && !req.authMutation
    if (handle !== null && vetoJudged && req.allowSessionDestructive !== true)
      for (const write of [...changes, call])
        await this.selfPrincipalReadBack(req, grant, runKey, handle, write, signal)
    for (const change of changes) {
      const veto = this.authCustody.addressDenial(custodyHop(change), req)
      if (veto !== null) deny(change, veto.message, veto.code)
    }
    const veto = this.authCustody.preWireDenial(custodyHop(call), req, this.now())
    if (veto !== null) deny(call, veto.message, veto.code)
    const { judge } = this.authCustody.liveEgress.judgeOf(runKey, req.egress.roundId)
    const judged = async (write: PlainWrite): Promise<AdmittedHop> => {
      const verdict = await judge({ kind: 'http_request', plane, ...write, dial }, signal)
      if (verdict.kind === 'admit') return verdict.ticket
      return deny(write, verdict.message, egressRefusalReasonCode(verdict))
    }
    for (const change of changes) await judged(change)
    return judged(call)
  }

  /**
   * The ONE lazy `GET <selfReadParent>/<id>` (`PersonaSelfPrincipalLedger.selfReadBackPath`) as the persona's shared
   * session before its own-principal veto judges `write`: it rides the full broker pipeline, so a read-back
   * attesting the identity record scopes the id (the custody observes every persona `GET`). A failed read is reported
   * and the veto stands (fail closed); one that was held back never asked, so the next write asks again.
   */
  private async selfPrincipalReadBack(
    req: BrokerHttpRequest,
    grant: Grant,
    runKey: string,
    handle: string,
    { method, url }: PlainWrite,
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
      ...(req.hostTokenAlone ? { hostTokenAlone: true } : {}), // and with the credential the write carries
      ...(req.hostCrossSite ? { hostCrossSite: req.hostCrossSite } : {}),
    }
    try {
      const options = { bypassConcurrency: true }
      const read = await this.executePreparedHttp(null, readBack, grant, signal, options)
      if (isErr(read)) this.authCustody.selfPrincipals.readBackHeld(runKey, handle, pathAndQuery)
    } catch (err) {
      this.brokerCustodyHost(req, grant, handle, signal, signal).event(
        'broker.persona_self_read_back_failed',
        'Own-principal read-back failed; the own-principal veto stands.',
        { persona: handle, errorClass: err instanceof Error ? err.name : typeof err },
      )
    }
  }

  /**
   * Asks for a page's write that leaves by another way than this broker (one at the lab's Firestore) what is asked before each write
   * leaves (`askBeforeWire`). `req` is the call that it is, and `changes` are the plain writes that would change the same. Nothing is
   * sent or recorded; a refusal throws. Resolves with `takesSlot`, to be called once the write has its turn (`enterPageWrite`): an `Err`
   * when the origin takes no more requests for now.
   */
  async admitPageWrite(
    req: BrokerHttpRequest,
    changes: readonly PlainWrite[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<{ readonly takesSlot: () => Promise<Result<void, SlotRefusal>> }> {
    const { url, initialOrigin: origin, ...prepared } = this.prepareHttpRequest(req, grant)
    const port = Number(url.port || (url.protocol === 'https:' ? '443' : '80'))
    const leaving = {
      ...{ req, grant, runKey: this.resolveScopeRunKey(req, grant), plane: req.egress.plane },
      // The page has the one session that every page of the account has.
      ...{ handle: prepared.personaHandle ?? null, isolated: false },
      ...{ call: { method: req.method, url }, headers: prepared.cleanHeaders },
      dial: { kind: 'logical_unpinned', origin, port },
    } as const
    await this.askBeforeWire(leaving, changes, signal)
    const route = routeScopeForHop(req.method, url.pathname, prepared.cleanHeaders)
    return { takesSlot: () => this.takeSlotInRate(leaving, prepared, route, signal) }
  }

  /**
   * Waits until the rate of the scan at the origin has room for one more request, and as long for it as every write does. The place
   * among the requests under way is given back at once: nobody can say here when an answer comes, and a page must not keep proofs out.
   */
  private async takeSlotInRate(
    {
      grant,
      runKey,
      call,
    }: { readonly grant: Grant; readonly runKey: string; readonly call: PlainWrite },
    { maxRps, localLab, timeoutMs }: Pick<ExchangeHopState, 'maxRps' | 'localLab' | 'timeoutMs'>,
    route: RouteScope,
    signal: AbortSignal,
  ): Promise<Result<void, SlotRefusal>> {
    const { origin } = call.url
    const admission = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
    // Such a write goes to no fork's address, as `enterPageWrite` says too.
    const lane = this.forkAdmission.laneOf(runKey, { origin, forkDial: null })
    const slot = {
      ...{ storage: grant.storage, admissionBudgetMs: timeoutMs, lane },
    }
    const rps = () => resolveGrantMaxRps(grant, maxRps)
    const taken = await this.admitWithinBudget(origin, lane, signal, admission, () =>
      this.acquireSlot(origin, rps, admission, false, route, runKey, slot),
    )
    return mapResult(taken, release => release())
  }

  /**
   * The turn of such a write at its origin, as every write takes one: resolves once no other worker holds the origin, and keeps each
   * exclusive hold waiting until the returned release, which may be called twice. Rejects with an `OriginQuiesceError`.
   */
  async enterPageWrite(
    write: Pick<BrokerHttpRequest, 'origin' | 'runId' | 'assignmentId' | 'leaseToken'>,
    grant: Pick<Grant, 'scopePolicy'>,
    signal: AbortSignal,
  ): Promise<() => void> {
    const { release } = await this.originQuiesce.enterHop({
      ...{ runKey: this.resolveScopeRunKey(write, grant), origin: write.origin },
      ...{ workerId: quiesceWorkerId(write), leaseToken: write.leaseToken ?? null },
      ...{ mutating: true, signal, forkDial: null },
    })
    return release
  }

  /** What to end with each run: the page's writes that have left (`untilRunEnds`). */
  private readonly endsWithRun = new Map<string, Set<() => void>>()

  /** Calls `end` once, when the run of `write` ends, or now when it has ended already; the returned function forgets it. */
  untilRunEnds(
    write: Pick<BrokerHttpRequest, 'runId'>,
    grant: Pick<Grant, 'scopePolicy'>,
    end: () => void,
  ): () => void {
    const runKey = this.resolveScopeRunKey(write, grant)
    if (this.authCustody.liveEgress.hasEnded(runKey)) {
      end()
      return () => undefined
    }
    const ends = this.endsWithRun.get(runKey) ?? new Set()
    this.endsWithRun.set(runKey, ends.add(end))
    return () => {
      ends.delete(end)
      if (ends.size === 0 && this.endsWithRun.get(runKey) === ends) this.endsWithRun.delete(runKey)
    }
  }

  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    const runKey = normalizeRunKey(runId)
    const ends = this.endsWithRun.get(runKey) ?? []
    this.endsWithRun.delete(runKey)
    for (const end of ends) end()
  }

  /**
   * Merge session jar cookies with Persona Vault cookies onto the hop's outbound `Cookie` header.
   * Invariant: the Vault credential wins over a colliding jar cookie UNLESS the jar observed a
   * genuine rotation (2+ Set-Cookie writes for that name), in which case the fresh rotated value
   * supersedes the stale vault cookie. Both planes send only cookies whose path reaches `s.url`, and a
   * vault cookie at a longer path is never superseded by a shorter-path jar entry (RFC 6265 §5.4).
   */
  protected bindHopCookies(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hop: {
      personaCookieRaw: string | undefined
      /** The hop signs in by its token alone (`credential-place.ts`): the jar's cookies stay out as the vault's do. */
      tokenAlone: boolean
      isCrossSiteHop: boolean
      activeMethod: BrokerHttpRequest['method']
      /** The proof hop carries these cookies and no other (`null`: every other hop). */
      onlyCookies: readonly ProofCookie[] | null
      deny: (message: string) => never
    },
  ): HopCookieBinding {
    const { url, jar, personaHandle } = s
    const snapshotHop: JarSnapshotHop = {
      ...{ req, runKey: this.resolveScopeRunKey(req, grant), method: hop.activeMethod },
      ...{ persona: s.includePersona ? (personaHandle ?? null) : null, origin: url.origin },
    }
    const pin = pinnedJarEntriesOf(snapshotHop)
    if (pin.kind === 'refused')
      return hop.deny(`Pinned jar snapshot refused: ${pin.why}; no request was sent.`)
    if (pin.kind === 'pinned') s.extraSecrets.push(...pinnedJarSecrets(pin.entries))
    const held = hop.tokenAlone ? [] : carriedJarCookies(req, [...(jar?.cookies.values() ?? [])])
    const jarCookies = pin.kind === 'pinned' ? pin.entries : held
    const persona = personaHandle ? grant.personas?.get(personaHandle) : undefined
    const merged = mergeHopCookies({
      ...{ jarCookies, jarVaultRefreshedAtMs: jar?.vaultRefreshedAt ?? 0 },
      ...{ personaCookieRaw: hop.personaCookieRaw, persona, login: s.effectivePersona },
      ...{ url, isCrossSiteHop: hop.isCrossSiteHop, activeMethod: hop.activeMethod },
    })
    const { vaultCookies, vaultCookieScopes, personaUpdatedAtMs } = merged
    const hmac = (value: string) => this.wireAuthCustody.bind(snapshotHop.runKey, value)
    const binding =
      hop.onlyCookies === null
        ? merged.binding
        : keepOnlyProofCookies(merged.binding, hop.onlyCookies, hmac)
    const vaultHeader = headerCI(s.personaHeaders ?? {}, 'cookie')
    s.heldCookieNames = new Set([
      ...cookieHeaderPairs(vaultHeader).map(([name]) => name),
      ...(persona?.session?.bundle?.cookies ?? []).map(({ name }) => name),
      ...[...(jar?.cookies.values() ?? []), ...jarCookies].map(({ cookie }) => cookie.name),
    ])
    s.vaultCookies = vaultCookies
    s.vaultCookieScopes = vaultCookieScopes
    // A session cookie is the server's handle on one identity. Two different personas presenting
    // the *same* login-minted session cookie are the same server session, so at most one of them
    // can be served its declared scope. Record it, withhold nothing (the credential is the
    // declared persona's own), and mark the exchange evidence-invalid.
    if (personaHandle && s.vaultCookies.size > 0 && !s.isMadeUpTwin) {
      const sharing = this.notePersonaSessionSharing({
        origin: requireCanonicalOrigin(url.origin),
        persona: personaHandle,
        cookies: s.vaultCookies,
        drawnOn: cloneDrawnOn(req, s.effectivePersona),
        runId: this.resolveScopeRunKey(req, grant),
        ...((this.options.storage ?? grant.storage)
          ? { storage: (this.options.storage ?? grant.storage)! }
          : {}),
      })
      // Fail closed: the request would (or, with cookies left uncompared, could) be answered from another persona's
      // session, so both the bytes on the wire and any claim drawn from them belong to the wrong actor. Send nothing.
      const refusal = sessionShareRefusal(sharing, personaHandle)
      if (refusal !== null) hop.deny(refusal)
    }
    // DJ-RCP S2 (CE-6): a refreshed persona credential moves the jar incarnation before this hop's `atSend` read.
    if (jar) bumpJarOnPersonaDrift(this.lineageRegistry, jar, personaUpdatedAtMs)
    // After the session-sharing check, which still compares the persona's whole credential.
    if (req.hostOnlyVaultAtom !== undefined) {
      const lone = vaultAtomBindingOf(req, req.hostOnlyVaultAtom, {
        ...{ method: hop.activeMethod, vaultCookies: s.vaultCookies },
        vaultNames: s.includePersona ? Object.keys(s.personaHeaders ?? {}) : [],
      })
      if (lone.kind === 'refused')
        return hop.deny(`Lone vault credential refused: ${lone.why}; no request was sent.`)
      s.vaultCookies = new Map(lone.binding.mergedCookies)
      for (const [name, value] of lone.binding.mergedCookies)
        this.setOutboundHeader(s.outboundHeaders, 'Cookie', `${name}=${value}`)
      s.jarSnapshot = null
      s.hopCookieLineage = { binding: lone.binding, eligibleJarEntries: new Map() }
      return lone.binding
    }
    if (req.hostForgedSession !== undefined) {
      const runKey = this.resolveScopeRunKey(req, grant)
      const { jws } = req.hostForgedSession
      const jwsDigest = forgedSessionDigestOf(jws)
      const seenBefore =
        this.wireAuthCustody.observedBefore(
          runKey,
          this.wireAuthCustody.bind(runKey, jws),
          Number.MAX_SAFE_INTEGER,
        ) ||
        this.wireAuthCustody.observedBefore(
          runKey,
          this.wireAuthCustody.bind(runKey, `Bearer ${jws}`),
          Number.MAX_SAFE_INTEGER,
        )
      const forged = forgedSessionBindingOf(req, req.hostForgedSession, {
        ...{ method: hop.activeMethod, includePersona: s.includePersona, grant },
        jarCookies: jarCookies.length,
        credentialHeaders: Object.keys(s.outboundHeaders).filter(k =>
          CREDENTIAL_HEADERS.has(k.toLowerCase()),
        ),
        seenNonForgedAuthAtom: seenBefore && !this.wireAuthCustody.isDerivedJws(runKey, jwsDigest),
        servedEphemeral: this.ephemeralTokenDigestsByRun.get(runKey)?.has(jwsDigest) === true,
      })
      if (forged.kind === 'refused')
        return hop.deny(`Forged session refused: ${forged.why}; no request was sent.`)
      this.wireAuthCustody.registerDerivedJws(runKey, jws, '__host_forged_session__')
      s.extraSecrets.push({ placeholder: '[redacted:forged_session]', value: jws })
      this.setOutboundHeader(s.outboundHeaders, forged.header.name, forged.header.value)
      s.jarSnapshot = null
      s.hopCookieLineage = { binding: forged.binding, eligibleJarEntries: new Map() }
      return forged.binding
    }
    const eligibleJarEntries = new Map<string, JarCookieEntry[]>()
    for (const entry of jarCookies) {
      const one = {
        cookies: [entry],
        url,
        isCrossSiteHop: hop.isCrossSiteHop,
        activeMethod: hop.activeMethod,
      }
      if (selectEligibleJarCookies(one).size === 0) continue
      const { name } = entry.cookie
      if (hop.onlyCookies !== null && !binding.mergedCookies.has(name)) continue
      eligibleJarEntries.set(name, [...(eligibleJarEntries.get(name) ?? []), entry])
    }
    if (req.hostCookieSlotSwap !== undefined) {
      const refusal = hostCookieSlotSwapRefusal(req.hostCookieSlotSwap, binding, {
        vaultCookies: s.vaultCookies,
        eligibleJarEntries,
      })
      if (refusal !== null)
        hop.deny(`Host cookie slot swap refused: ${refusal}; no request was sent.`)
      // In-place `Map.set` keeps the pair's slot, so the `Cookie` bytes differ from the jar's in that value alone.
      binding.mergedCookies.set(req.hostCookieSlotSwap.name, req.hostCookieSlotSwap.value)
    }
    if (binding.mergedCookies.size > 0) {
      this.setOutboundHeader(
        s.outboundHeaders,
        'Cookie',
        [...binding.mergedCookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '),
      )
    }
    // A followed redirect presents a jar per hop: no one snapshot reproduces the exchange. Nor does one of a hop that
    // left cookies out: the replay sends the whole login beside it.
    s.jarSnapshot =
      s.hopCookieLineage === null && hop.onlyCookies === null && s.loginRide === 'whole'
        ? captureJarSnapshot(snapshotHop, eligibleJarEntries)
        : null
    s.hopCookieLineage = { binding, eligibleJarEntries }
    s.forkCookieGap ??= forkCookieGapOf(req, s.hopCookieLineage)
    return binding
  }

  /**
   * DJ-RCP S2: open the hop's principal interval right before its wire dispatch (persona hops only) and settle it on
   * every wire exit (`ctx.hop.release` runs in the `wire` stage's `finally`, `BrokerDenied` / errors included). The
   * settle bumps the persona's `principalEpoch` when no response landed (unknown server effect) or the landed hop may
   * have moved the principal (`hopMovesPrincipal`). It runs before the jar capture, so it reads the pre-capture jar.
   */
  protected stampHopJarLineage(
    s: ExchangeHopState,
    ctx: ExchangeCtx,
    req: BrokerHttpRequest,
    grant: Grant,
    injectedCsrfHeaderName: string | undefined,
  ): void {
    if (s.url.origin !== s.initialOrigin) s.lineage.gap('cross_origin_hop')
    if (!s.includePersona || !s.personaHandle) return
    const runKey = this.resolveScopeRunKey(req, grant)
    const hmac = (value: string) => this.wireAuthCustody.bind(runKey, value)
    const cookies = s.hopCookieLineage
    const facts: HopJarLineageFacts | null =
      s.jar && cookies
        ? {
            jarId: hmac(JSON.stringify(['jar_id', s.jar.jarKey])),
            cell: s.jar.lineage,
            // A swapped, pinned or partly withheld cookie plane is not the one this jar would have sent.
            sent:
              req.hostCookieSlotSwap !== undefined ||
              req.pinnedJarSnapshot !== undefined ||
              req.hostOmitCredentialAtoms !== undefined ||
              s.loginRide !== 'whole'
                ? { kind: 'gap', reason: 'foreign_cookie' }
                : computeSentCookieSources({
                    wireCookieHeader: headerCI(s.outboundHeaders, 'cookie'),
                    mergedCookies: cookies.binding.mergedCookies,
                    jarCookieNames: cookies.binding.jarCookieNames,
                    eligibleJarEntries: cookies.eligibleJarEntries,
                    hmac,
                  }),
            nonCookieContextHeaderDigest: computeNonCookieContextHeaderDigest({
              headers: Object.entries(s.outboundHeaders),
              requestOrigin: s.url.origin,
              browserOriginated: req.browserInitiator !== undefined,
              injectedCsrfHeaderName,
              hmac,
            }),
          }
        : null
    const hop = s.lineage.beginHop(this.lineageRegistry, runKey, s.personaHandle, facts)
    const prior = ctx.response
    const release = ctx.hop.release
    ctx.hop.release = () => {
      release?.()
      const res = ctx.response
      const landed = res !== null && res !== prior && res.protocol !== 'ws' ? res.raw : null
      hop.settle({
        bumpEpoch: landed === null || hopMovesPrincipal(landed, ctx.hop.method, s.jar, s.url),
      })
    }
  }
}

/**
 * DJ-AFL S2.5: why a host cookie slot swap cannot ride this hop (`null`: it can). The swapped name must be a cookie the
 * hop's jar alone supplies (never a vault cookie) from exactly one eligible jar entry, and the stand-in a non-empty
 * RFC 6265 `cookie-octet` run that differs from the jar's value (so it changes that one pair's value bytes only).
 */
function hostCookieSlotSwapRefusal(
  swap: HostCookieSlotSwap,
  binding: HopCookieBinding,
  hop: {
    readonly vaultCookies: ReadonlyMap<string, string>
    readonly eligibleJarEntries: ReadonlyMap<string, readonly JarCookieEntry[]>
  },
): string | null {
  const { name, value } = swap
  if (hop.vaultCookies.has(name) || binding.vaultCookieNames.includes(name))
    return 'the cookie is persona vault custody'
  if (!binding.jarCookieNames.includes(name) || !binding.mergedCookies.has(name))
    return 'the cookie is not on this hop from its jar'
  if ((hop.eligibleJarEntries.get(name) ?? []).length !== 1)
    return 'the cookie name is not one jar entry on this hop'
  if (value === '' || ![...value].every(isCookieOctet)) return 'the stand-in is not a cookie value'
  if (binding.mergedCookies.get(name) === value) return 'the stand-in equals the jar value'
  return null
}

/** RFC 6265 §4.1.1 `cookie-octet`: `%x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E`. */
function isCookieOctet(c: string): boolean {
  const code = c.charCodeAt(0)
  return (
    c.length === 1 &&
    code >= 0x21 &&
    code <= 0x7e &&
    code !== 0x22 &&
    code !== 0x2c &&
    code !== 0x3b &&
    code !== 0x5c
  )
}

/** RFC 9110 refusals that change no server state: 400 / 422 validation, 403 forbidden, non-gone 404 (kernel parity). */
const CLEAN_REFUSAL_STATUSES: ReadonlySet<number> = new Set([400, 403, 404, 422])

/**
 * DJ-RCP FIX2: a landed hop moves its persona's `principalEpoch` when it is a non-read that is not a clean refusal, a
 * `3xx`, or carries any `Set-Cookie` that is not wholly an `allSetCookiesToleratedForJar` re-issue (jar-less,
 * `frozen_jar`, cut and unparseable lines included, CE-22). The same decision keeps the jar incarnation quiet at capture.
 */
function hopMovesPrincipal(
  landed: RawHttpResponse,
  method: string | null,
  jar: SessionJar | undefined,
  url: URL,
): boolean {
  const read = method !== null && isReplaySafeReadMethod(method)
  if (!read && !CLEAN_REFUSAL_STATUSES.has(landed.status)) return true
  if (landed.status >= 300 && landed.status <= 399) return true
  if (landed.headers['set-cookie'] === undefined) return false
  return !allSetCookiesToleratedForJar({
    status: landed.status,
    jar,
    setCookieLines: setCookieLinesOf(landed),
    url: url.href,
    responseSetCookieHeaderTruncated: landed.setCookieLineTruncated === true,
  })
}
