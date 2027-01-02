/**
 * Request-broker admission layer: request admission and grant-scope checks, address resolution,
 * admission leases, and status recording (circuit primitives live in `./broker-admission-helpers.ts`).
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { EgressGateway } from '../egress/gateway.ts'
import type { AddressRefusal } from '../egress/gateway-types.ts'
import { egressDenied } from './broker-lifecycle-custody.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  classifyTargetLoadStatus,
  resolveThrottleCooldownMs,
  resolveThrottleScope,
  stepThrottlePacing,
  stepThrottleRecovery,
  TARGET_LOAD_POLICY_DEFAULTS,
  type ThrottleScope,
} from '../../target-load-policy.ts'
import { isApplicationErrorStatus } from './breaker-status-exemptions.ts'
import {
  type AdmissionDecision,
  type AdmissionRequest,
  isLocalLabEnabled,
} from './request-admission.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { withAbort } from './wire-helpers.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import { stripBracketsAndZone, requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  type BrokerRejection,
  err,
  isOk,
  ok,
  type Result,
  unwrapOrThrow,
} from '../../core/fx/index.ts'
import { BrokerCircuitBase } from './broker-admission-helpers.ts'
import { ConfirmedGraphqlEndpoints } from './confirmed-graphql-endpoints.ts'
import { ForkAdmissionLanes, loadSourceOf } from './broker-fork-admission.ts'
import {
  breakerScopeOf,
  recordOriginWireAnswer,
  resolveRunOriginBudgetBreaker,
} from './origin-budget-breaker.ts'
import {
  type AllowedAdmissionDecision,
  BrokerApprovalRequired,
  type BrokerHttpRequest,
  type GrantScopeCheck,
  normalizeRunKey,
  type OriginHealth,
  type PublicAddress,
  routeCircuitKey,
  type RouteScope,
  routeScopeLabel,
  routeScopeTemplate,
  routeTemplateForPath,
  type RouteThrottleHealth,
  toBrokerDenied,
} from './broker-types.ts'
import type { SlotRefusal } from './broker-errors.ts'
import { runScopeKey } from './broker-jar-scope.ts'
import { vaultHeaderGuard } from './broker-redeemed-admission.ts'
import type { Grant, RequestBroker } from './broker.ts'
import { parseRateLimitHeaders } from './rate-limit-headers.ts'

const sessionHandleRegex = /^[a-z0-9_-]{1,32}$/

/** What a request knows of its own dial once it is answered. */
export interface AnsweredDial {
  /** Time from its slot to its answer. */
  readonly wireMs: number
  /** It was on its way together with other requests of the holder of the site (`isInHolderBurst`). */
  readonly ownBurst: boolean
}

/** Admission, load-shaping, and circuit-breaker layer of `RequestBroker`. */
export abstract class BrokerAdmissionBase extends BrokerCircuitBase {
  /** Route-scoped 429 cooldowns (`routeCircuitKey` -> state); self-pruned once cooled down and out of the window. */
  protected readonly routeThrottles = new Map<string, RouteThrottleHealth>()
  /**
   * Origin -> 429 escalation evidence: `latest` / `prior` are the latest admitted (2xx–4xx, non-429) answers from the
   * two most recent distinct route templates (`null` = route unknown) — enough to answer "did ANOTHER route get
   * admitted after this route's 429?" in O(1). Such a 429 came from a route-local limiter (the origin kept serving
   * other traffic), so it never counts toward FIRST origin-wide escalation; the same route recovering after its own
   * cooldown proves nothing about the limiter's scope. `escalatedAt` is the last origin-scope escalation, which holds
   * for its circuit window. Same lifetime as `origins`.
   */
  protected readonly originThrottleEvidence = new Map<string, OriginThrottleEvidence>()

  /** Fork hops admit on their fork's own lane, so forks never pace or trip each other or the live target. */
  protected readonly forkAdmission = new ForkAdmissionLanes((lane, runKey) => {
    this.resetCircuit(lane)
    this.origins.delete(lane)
    resolveRunOriginBudgetBreaker(runKey)?.forgetForkLane(lane)
  })

  /** The paths each run saw answer as GraphQL: written per answered hop, read by {@link toAdmissionRequest} alone. */
  protected readonly graphqlEndpoints = new ConfirmedGraphqlEndpoints()

  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  protected abstract isEphemeralTokenAuthorized(
    ...args: Parameters<RequestBroker['isEphemeralTokenAuthorized']>
  ): ReturnType<RequestBroker['isEphemeralTokenAuthorized']>
  protected abstract isLedgerDerivedJwsAdmitted(
    ...args: Parameters<RequestBroker['isLedgerDerivedJwsAdmitted']>
  ): ReturnType<RequestBroker['isLedgerDerivedJwsAdmitted']>
  protected abstract isRedeemedTokenAdmitted(
    ...args: Parameters<RequestBroker['isRedeemedTokenAdmitted']>
  ): ReturnType<RequestBroker['isRedeemedTokenAdmitted']>
  protected abstract personaVaultValues(
    ...args: Parameters<RequestBroker['personaVaultValues']>
  ): ReturnType<RequestBroker['personaVaultValues']>

  /**
   * Admission lease wrapper. Callers arm the per-request wire deadline only AFTER this returns, so Retry-After / token /
   * queue waits never consume the network timeout; an admission abort while queued (run still live) is a `throttled`
   * refusal, never a `TimeoutError` that host breakers would count as an origin hang. A refusal of the lease itself
   * (open circuit, or a deferral that already carries its own wait) passes through unchanged.
   */
  protected async admitWithinBudget(
    origin: string,
    lane: string,
    run: AbortSignal,
    admission: AbortSignal,
    lease: () => Promise<Result<() => void, SlotRefusal>>,
  ): Promise<Result<() => void, SlotRefusal>> {
    try {
      return await lease()
    } catch (cause) {
      if (run.aborted || !admission.aborted || cause instanceof KillSwitchTrippedError) throw cause
      const until = this.origins.get(lane)?.retryAfterUntil
      return err({
        ...{ kind: 'throttled', origin },
        retryAfterMs: Math.max(0, (until ?? this.now()) - this.now()),
        detail: 'admission queue wait exceeded its budget',
      })
    }
  }

  protected recordStatus(
    origin: string,
    status: number,
    audit: Grant['audit'],
    meta: {
      routeTemplate?: RouteScope
      headers?: IncomingHttpHeaders
      configuredRps?: number
      /** Present on active probe traffic (exchange telemetry); breaker exemptions are status-based, never class-based. */
      probeClass?: string | undefined
      /** A rate-limit probe's own 429 is its evidence: it arms the declared cooldown for others but never paces. */
      rawRateLimitProbe?: boolean
      runId?: string | null
      storage?: SecondOrderStore | undefined
      /** The admission lane that answered (`ForkAdmissionLanes`): a fork hop's own, else the origin itself. */
      lane: string
      /** The dial that got this status. */
      dial?: AnsweredDial
    },
  ) {
    const { lane, dial } = meta
    if (dial) {
      const scope = breakerScopeOf(requireCanonicalOrigin(origin), lane)
      recordOriginWireAnswer(meta.runId, scope, dial.wireMs)
    }
    const state = this.health(lane, meta.configuredRps ?? defaultMaxRpsPerOrigin)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold5xx =
      this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    const threshold429 =
      this.options.circuit429Threshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit429Threshold
    const statusClass = classifyTargetLoadStatus(status)
    state.errors5xx = state.errors5xx.filter(ts => now - ts < windowMs)
    state.errors429 = state.errors429.filter(ts => now - ts < windowMs)
    state.probeInduced5xx = state.probeInduced5xx.filter(ts => now - ts < windowMs)
    const echoCredit = this.liveThrottleEchoCredit(state, now, windowMs)
    // Server-declared rate-limit facts: the reset is the authoritative cooldown; the windowed quota caps recovery.
    const declared = parseRateLimitHeaders(meta.headers, now)
    if (declared.policy !== null) state.declaredQuota = declared.policy

    if (statusClass === 'throttled') {
      const retryAfter = declared.resetSec
      const configured = Math.max(1, meta.configuredRps ?? defaultMaxRpsPerOrigin)
      const routeTemplate = meta.routeTemplate
      const scope = this.recordRouteThrottle(
        lane,
        routeTemplate,
        retryAfter,
        now,
        windowMs,
        dial?.ownBurst === true,
      )
      // Self-induced (our own burst) 429s never pace the shared origin; they only answer an in-flight slot.
      // A rate-limit probe's own 429 is its evidence: like a self-induced one it never paces the origin.
      const unpaced = scope === 'self_induced' || meta.rawRateLimitProbe === true
      const step = unpaced
        ? { pacing: 'echo' as const, echoCredit: Math.max(0, echoCredit - 1) }
        : stepThrottlePacing({ echoCredit, othersInFlight: state.inFlight })
      state.throttleEchoCredit = step.echoCredit
      const paced = !unpaced && step.pacing === 'pace'
      if (paced) state.throttlePacedAt = now
      // The decreased rate takes effect for the very next dispatch: drop the burst allowance banked at the old rate,
      // so requests queued behind this burst refill at `adaptiveRps` instead of each landing as a fresh pace step.
      if (paced && scope === 'origin') state.tokens = 0
      if (scope === 'origin') {
        if (retryAfter !== null && retryAfter > 0) state.retryAfterUntil = now + retryAfter * 1000
        // AIMD: one multiplicative decrease per pace step; in-flight echoes of that burst never re-halve.
        if (paced) {
          state.adaptiveRps = Math.max(1, Math.floor((state.adaptiveRps ?? configured) / 2))
          state.adaptiveStepAt = now
        }
      }
      // Only pace steps feed the shared origin 429 window (echoes were dispatched before pacing took effect).
      if (paced) state.errors429.push(now)
      const where =
        scope === 'origin' || routeTemplate === undefined
          ? `Target ${origin}`
          : `Route ${routeScopeLabel(routeTemplate)} on ${origin}${scope === 'self_induced' ? ' (our own burst)' : ''}`
      const rpsNote = `${
        scope === 'origin'
          ? `adaptiveRps=${state.adaptiveRps}/${configured}`
          : `${scope}-scoped; origin adaptiveRps untouched`
      }${step.pacing === 'echo' && scope !== 'self_induced' ? '; in-flight echo of the last pace step' : ''}`
      this.emitLoadEvent(
        {
          kind: 'broker.target_throttled',
          runId: meta.runId ?? null,
          origin,
          from: loadSourceOf(requireCanonicalOrigin(origin), lane),
          status,
          statusClass,
          ...(retryAfter !== null ? { retryAfterSec: retryAfter } : {}),
          ...(state.adaptiveRps !== undefined ? { adaptiveRps: state.adaptiveRps } : {}),
          configuredRps: configured,
          ...(scope !== 'origin' && routeTemplate !== undefined
            ? { routeTemplate: routeScopeTemplate(routeTemplate) }
            : {}),
          reason:
            retryAfter !== null && retryAfter > 0
              ? `${where} returned HTTP ${status} (declared reset=${retryAfter}s${
                  declared.resetClamped ? ' (clamped to maxRetryAfterSeconds)' : ''
                }; ${rpsNote}).`
              : `${where} returned HTTP ${status} (${rpsNote}).`,
        },
        meta.storage,
      )
      if (paced && scope === 'origin' && state.errors429.length >= threshold429) {
        this.armOriginThrottleCooldown(origin, state, now, windowMs, {
          runId: meta.runId ?? null,
          storage: meta.storage,
          lane,
          status,
          declaredResetSec: retryAfter,
        })
      }
      return
    }
    // Every other response also answers one in-flight slot of the last pace step's burst.
    if (echoCredit > 0) state.throttleEchoCredit = echoCredit - 1

    // Global gateway/availability/edge origin-down failures (502–504 and Cloudflare 520–526)
    // ALWAYS keep origin-wide protection regardless of worker-declared `probeClass` so dead or
    // edge-failing origins trip cleanly even during active injection phases.
    if (statusClass === 'origin_down') {
      state.errors5xx.push(now)
      // A set `openReason` is an open (echo) or half-open breaker: one failure re-opens it after the backoff expiry.
      if (state.errors5xx.length >= threshold5xx || state.openReason !== undefined) {
        this.openOriginCircuit(
          origin,
          state,
          `Observed ${state.errors5xx.length} HTTP ${status} responses within ${Math.round(windowMs / 1000)}s.`,
          audit,
          { runId: meta.runId ?? null, storage: meta.storage, status, lane },
        )
      }
      return
    }

    // Plain 500/501 are application-level evidence (differential/error probing provokes them by design), never an
    // availability signal: they are accounted, but never trip a route or origin breaker — so recording one can never
    // throw `BrokerCircuitOpen` mid-capture and discard the response, nor block sibling clean/control arms. Only
    // origin-down gateway/edge statuses (above), 429 storms, and transport failures trip protection.
    if (isApplicationErrorStatus(status)) {
      state.probeInduced5xx.push(now)
      this.markOriginAnswered(state, now)
      return
    }

    if (statusClass === 'transient') {
      const routeTemplate = meta.routeTemplate ?? routeTemplateForPath('/')
      this.recordRouteStatus(origin, routeTemplate, status, audit, {
        runId: meta.runId ?? null,
        storage: meta.storage,
        lane,
      })
      return
    }

    // Any 2xx–4xx (non-429) response proves the origin is up — and that no origin-wide limiter rejected it.
    this.markOriginAnswered(state, now)
    this.recordOriginAdmission(lane, meta.routeTemplate, now)
    // Healthy response: recover an adaptive RPS cap toward the configured ceiling.
    if (statusClass === 'healthy') {
      state.throttleCooldowns = 0
      if (state.adaptiveRps !== undefined) {
        // AIMD additive increase: one `+1 req/s` step per recovery window, capped by the declared quota rate.
        const step = stepThrottleRecovery({
          adaptiveRps: state.adaptiveRps,
          configuredRps: Math.max(1, meta.configuredRps ?? defaultMaxRpsPerOrigin),
          // A rate decreased before this field existed anchors its first window at this response.
          lastStepAt: state.adaptiveStepAt ?? now,
          now,
          declaredPolicy: state.declaredQuota ?? null,
        })
        state.adaptiveRps = step.adaptiveRps
        state.adaptiveStepAt = step.adaptiveRps === undefined ? undefined : step.stepAt
      }
      if (state.retryAfterUntil !== undefined && now >= state.retryAfterUntil)
        state.retryAfterUntil = undefined
    }

    // Any non-5xx response from a route proves half-open recovery for that route only.
    if (status < 500 && meta.routeTemplate) {
      const route = this.routeCircuits.get(
        routeCircuitKey(requireCanonicalOrigin(lane), meta.routeTemplate),
      )
      if (route) {
        route.failures = []
        route.halfOpen = false
        route.consecutiveOpens = 0
        route.openUntil = undefined
      }
      const throttle = this.routeThrottles.get(
        routeCircuitKey(requireCanonicalOrigin(lane), meta.routeTemplate),
      )
      if (throttle && now >= throttle.retryAfterUntil) throttle.consecutive = 0
    }
  }

  /** Slide an admitted answer into the origin's two-distinct-route admission evidence. */
  private recordOriginAdmission(origin: string, route: RouteScope | undefined, now: number): void {
    const template = route === undefined ? null : routeScopeTemplate(route)
    const evidence = this.originThrottleEvidence.get(origin) ?? emptyOriginThrottleEvidence()
    if (template !== null && evidence.latest.template === template) evidence.latest.at = now
    else {
      evidence.prior = evidence.latest
      evidence.latest = { template, at: now }
    }
    this.originThrottleEvidence.set(origin, evidence)
  }

  /**
   * Route-scoped 429 bookkeeping: arm THIS route's cooldown (declared reset, else the doubling circuit backoff; our own
   * burst honors Retry-After only) and decide the blast radius via `resolveThrottleScope`.
   */
  private recordRouteThrottle(
    origin: string,
    route: RouteScope | undefined,
    retryAfterSec: number | null,
    now: number,
    windowMs: number,
    ownBurst: boolean,
  ): ThrottleScope {
    this.pruneRouteThrottles(now, windowMs)
    if (route === undefined) {
      return resolveThrottleScope({
        exclusiveHolder: ownBurst,
        routeKnown: false,
        distinctThrottledTemplates: 0,
      })
    }
    const key = routeCircuitKey(requireCanonicalOrigin(origin), route)
    const entry: RouteThrottleHealth = this.routeThrottles.get(key) ?? {
      origin,
      template: routeScopeTemplate(route),
      retryAfterUntil: 0,
      lastAmbient429At: Number.NEGATIVE_INFINITY,
      consecutive: 0,
    }
    entry.consecutive += 1
    if (!ownBurst) entry.lastAmbient429At = now
    const cooldownMs =
      retryAfterSec !== null
        ? retryAfterSec * 1000
        : ownBurst
          ? 0
          : this.cooldownMs(entry.consecutive)
    // A positive declared reset is authoritative (never extended by an earlier, longer backoff deadline).
    entry.retryAfterUntil =
      retryAfterSec !== null && retryAfterSec > 0
        ? now + cooldownMs
        : Math.max(entry.retryAfterUntil, now + cooldownMs)
    this.routeThrottles.set(key, entry)
    // Escalation evidence: distinct templates throttled in the window with NO admitted answer from ANOTHER route since
    // their 429. A 429 followed by another route's admitted answer is a per-endpoint limiter, so sibling-endpoint 429s
    // interleaved with admitted traffic stay route-scoped; an origin-wide limiter rejects everything, so >= 2 templates
    // still escalate. Once escalated, the origin-wide verdict holds for the window (persisting throttling stays origin).
    const evidence = this.originThrottleEvidence.get(origin) ?? emptyOriginThrottleEvidence()
    const escalated = now - evidence.escalatedAt < windowMs
    const templates = new Set<string>()
    for (const t of this.routeThrottles.values()) {
      if (t.origin !== origin || now - t.lastAmbient429At >= windowMs) continue
      if (escalated || t.lastAmbient429At >= admittedElsewhereAt(evidence, t.template))
        templates.add(t.template)
    }
    const scope = resolveThrottleScope({
      exclusiveHolder: ownBurst,
      routeKnown: true,
      distinctThrottledTemplates: templates.size,
    })
    if (scope === 'origin') {
      evidence.escalatedAt = now
      this.originThrottleEvidence.set(origin, evidence)
    }
    return scope
  }

  /**
   * Origin-wide 429 exhaustion is pacing, never a breaker: the target is up and asking us to slow down. Arm an origin
   * cooldown on `retryAfterUntil` (doubling per consecutive exhaustion until a healthy response, at least the
   * target's Retry-After) so admissions wait — or are refused as `throttled` past their budget — and drop the
   * banked burst. Never throws and never sets `openReason`: the response that tripped it is still delivered, and only
   * gateway/edge 5xx and transport failures open the hard `BrokerCircuitOpen`.
   */
  private armOriginThrottleCooldown(
    origin: string,
    state: OriginHealth,
    now: number,
    windowMs: number,
    meta: {
      runId: string | null
      storage: SecondOrderStore | undefined
      /** The admission lane `state` belongs to. */
      lane: string
      status: number
      /** Server-declared reset (`parseRateLimitHeaders`); authoritative cooldown when positive. */
      declaredResetSec: number | null
    },
  ): void {
    const observed = state.errors429.length
    state.throttleCooldowns = (state.throttleCooldowns ?? 0) + 1
    const backoffMs = resolveThrottleCooldownMs({
      backoffMs: this.cooldownMs(state.throttleCooldowns),
      declaredResetSec: meta.declaredResetSec,
    })
    state.retryAfterUntil = Math.max(state.retryAfterUntil ?? 0, now + backoffMs)
    state.errors429 = []
    state.tokens = 0
    this.emitLoadEvent(
      {
        kind: 'broker.target_throttled',
        runId: meta.runId,
        origin,
        from: loadSourceOf(requireCanonicalOrigin(origin), meta.lane),
        status: meta.status,
        statusClass: classifyTargetLoadStatus(meta.status),
        ...(meta.declaredResetSec !== null ? { retryAfterSec: meta.declaredResetSec } : {}),
        ...(state.adaptiveRps !== undefined ? { adaptiveRps: state.adaptiveRps } : {}),
        backoffMs,
        reason: `Observed ${observed} HTTP 429 rate-limit responses within ${Math.round(windowMs / 1000)}s; origin admissions paced for ${backoffMs}ms (cooldown #${state.throttleCooldowns}).`,
      },
      meta.storage,
    )
  }

  /** Echo credits of the last 429 pace step; they expire with the circuit window, so origin state stays bounded. */
  private liveThrottleEchoCredit(state: OriginHealth, now: number, windowMs: number): number {
    if (state.throttlePacedAt !== undefined && now - state.throttlePacedAt < windowMs)
      return state.throttleEchoCredit ?? 0
    state.throttlePacedAt = undefined
    state.throttleEchoCredit = undefined
    return 0
  }

  /** Drop route throttles whose cooldown elapsed and whose last ambient 429 left the window (bounds the map). */
  private pruneRouteThrottles(now: number, windowMs: number): void {
    for (const [key, t] of this.routeThrottles) {
      if (now >= t.retryAfterUntil && now - t.lastAmbient429At >= windowMs)
        this.routeThrottles.delete(key)
    }
  }

  /** Retry-After admission wait (ms) for one dial: the origin-wide deadline or THIS route's own 429 cooldown. */
  protected retryAfterWaitMs(
    origin: string,
    state: OriginHealth,
    route: RouteScope | undefined,
    now: number,
  ): number {
    const routeUntil =
      route !== undefined
        ? (this.routeThrottles.get(routeCircuitKey(requireCanonicalOrigin(origin), route))
            ?.retryAfterUntil ?? 0)
        : 0
    return Math.max(0, Math.max(state.retryAfterUntil ?? 0, routeUntil) - now)
  }

  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.forkAdmission.disposeRun(normalizeRunKey(runId))
    this.graphqlEndpoints.disposeRun(normalizeRunKey(runId))
  }

  override resetCircuit(origin?: string): void {
    super.resetCircuit(origin)
    if (origin === undefined) {
      this.routeThrottles.clear()
      this.originThrottleEvidence.clear()
      return
    }
    this.originThrottleEvidence.delete(origin)
    const h = this.origins.get(origin)
    if (h) {
      h.throttlePacedAt = h.throttleEchoCredit = undefined
      h.throttleCooldowns = 0
    }
    for (const [key, t] of this.routeThrottles)
      if (t.origin === origin) this.routeThrottles.delete(key)
  }

  protected toAdmissionRequest(
    req: BrokerHttpRequest,
    opts: { raceBurst?: boolean } = {},
    grant?: Grant,
  ): AdmissionRequest {
    const runKey = this.resolveScopeRunKey(req, grant)
    const isAuthorizedEphemeralBearer = grant
      ? (digest: string) => this.isEphemeralTokenAuthorized(runKey, digest, req, grant)
      : undefined
    const isLedgerDerivedJws = grant
      ? (digest: string) => this.isLedgerDerivedJwsAdmitted(runKey, digest, req, grant)
      : undefined
    const isRedeemedToken = grant
      ? (digest: string) => this.isRedeemedTokenAdmitted(runKey, digest, req, grant, req.origin)
      : undefined
    const isVaultSecretValue = grant
      ? vaultHeaderGuard(req, () => this.personaVaultValues(req, grant))
      : undefined
    const personaHandle = req.persona ?? req.personaHandle ?? null
    return {
      kind: 'http',
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      singleHop: req.followRedirects === false,
      headers: req.headers,
      body: req.body,
      multipartParts: req.multipartParts,
      bodyBase64: req.bodyBase64,
      execMints: req.execMints,
      personaHandle,
      authMutation: req.authMutation,
      ...(isAuthorizedEphemeralBearer ? { isAuthorizedEphemeralBearer } : {}),
      ...(isLedgerDerivedJws ? { isLedgerDerivedJws } : {}),
      ...(isRedeemedToken ? { isRedeemedToken } : {}),
      ...(isVaultSecretValue ? { isVaultSecretValue } : {}),
      isRaceBurst: opts.raceBurst === true,
      runId: req.runId,
      assignmentId: req.assignmentId,
      hopCustody: req.hopCustody,
      confirmedGraphqlEndpoints: this.graphqlEndpoints.of(runKey),
    }
  }

  /**
   * fx-5 typed admission seam: performs the same deny/approval audit + out-of-scope jar purge as
   * before, but returns `Err(BrokerRejection)` (`denied` | `approval_required`) instead of throwing.
   */
  tryValidateRequestAdmission(
    decision: AdmissionDecision,
    req: {
      pathAndQuery: string
      persona?: string | undefined
      secrets?: readonly NamedSecret[] | undefined
      runId?: string | undefined
    },
    grant: Grant,
  ): Result<AllowedAdmissionDecision, BrokerRejection> {
    if (decision.outcome === 'allow') return ok(decision as AllowedAdmissionDecision)
    const audit = (origin: string) =>
      this.auditDenied(
        grant,
        origin,
        {
          reasonCode: decision.reasonCode,
          reason: decision.reason,
          method: decision.normalizedMethod,
          path: req.pathAndQuery,
          ...(req.persona ? { persona: req.persona } : {}),
        },
        req.secrets,
        req.runId,
      )
    const meta = {
      origin: decision.normalizedOrigin ?? '',
      method: decision.normalizedMethod,
      reasonCode: decision.reasonCode,
      ...(decision.matchedRule !== null ? { matchedRule: decision.matchedRule } : {}),
    }
    if (decision.outcome === 'require_approval') {
      if (decision.matchedRule === 'tier3_redirect_approval_required' && decision.normalizedOrigin)
        audit(decision.normalizedOrigin)
      return err({ kind: 'approval_required', message: decision.reason, meta })
    }
    const origin = decision.normalizedOrigin
    if (
      origin &&
      (decision.reasonCode === 'out_of_scope' ||
        decision.reasonCode === 'port_not_allowed' ||
        decision.reasonCode === 'protocol_not_allowed')
    ) {
      const runId = runScopeKey(req.runId ?? grant.scopePolicy?.runId)
      this.purgeSessionJars(
        { kind: 'run_origin', runId, origin },
        this.options.storage ?? grant.storage,
      )
    }
    if (origin && decision.reasonCode !== 'malformed_origin') audit(origin)
    return err({ kind: 'denied', message: decision.reason, meta })
  }

  /** Throwing wrapper over {@link tryValidateRequestAdmission}; public error types/messages unchanged. */
  protected enforceAdmission(
    decision: AdmissionDecision,
    req: {
      pathAndQuery: string
      persona?: string | undefined
      secrets?: readonly NamedSecret[] | undefined
      runId?: string | undefined
    },
    grant: Grant,
  ): asserts decision is AllowedAdmissionDecision {
    unwrapOrThrow(this.tryValidateRequestAdmission(decision, req, grant), rejection =>
      rejection.kind === 'approval_required'
        ? new BrokerApprovalRequired(
            decision.normalizedOrigin!,
            decision.normalizedMethod,
            req.pathAndQuery,
          )
        : toBrokerDenied(rejection),
    )
  }

  /** fx-5 typed grant-scope seam: session-handle shape, and scope-revision freshness. */
  tryCheckGrantScope(
    req: Pick<BrokerHttpRequest, 'runId' | 'session' | 'scopeRevision'>,
    grant: Grant,
  ): Result<GrantScopeCheck, BrokerRejection> {
    if (req.session !== undefined && !sessionHandleRegex.test(req.session)) {
      return err({
        kind: 'denied',
        message: 'Invalid session handle; expected /^[a-z0-9_-]{1,32}$/.',
      })
    }
    const scopeRunId = this.resolveScopeRunKey(req, grant)
    const reqScopeRev = req.scopeRevision ?? grant.scopeRevision
    if (reqScopeRev === undefined) return ok({ scopeRunId })
    const latestForRun = this.latestScopeRevisionByRun.get(scopeRunId) ?? 0
    if (reqScopeRev < latestForRun) {
      return err({
        kind: 'denied',
        message: 'Request scopeRevision is stale relative to the current scope revision.',
        meta: { requested: reqScopeRev, latest: latestForRun },
      })
    }
    return ok(
      reqScopeRev > latestForRun ? { scopeRunId, advanceToRevision: reqScopeRev } : { scopeRunId },
    )
  }

  protected async resolveAndCheckAddresses(
    hostname: string,
    grant: Grant,
    deadline: AbortSignal,
    originForAudit: string,
    auditContext?: {
      method?: string
      path?: string
      persona?: string | undefined
      secrets?: readonly NamedSecret[] | undefined
    },
    allowLocalLabOverride?: boolean,
  ): Promise<PublicAddress[]> {
    const localLab =
      allowLocalLabOverride !== undefined ? allowLocalLabOverride : isLocalLabEnabled(grant)
    const customResolve = this.options.resolve
    const validationUrl = brokerValidationUrl(hostname, originForAudit)
    const validationOrigin = new URL(validationUrl).origin
    const checked = await withAbort(
      EgressGateway.resolveAndValidateHost(validationUrl, {
        allowLocalLab: localLab,
        // Scheme admission is the broker's; the gateway validates the dialed host/port/addresses only.
        allowHttp: true,
        // The broker already scope-admitted THIS origin, so it is the explicit local-lab grant (B5 rebind guard).
        allowLocalLabOrigin: origin => origin === validationOrigin,
        labTargetOrigin: origin => {
          // A sign-in provider or a page's asset host is no target: it keeps its public address.
          const role =
            grant.scopePolicy && defaultScopeEvaluator.originRole(grant.scopePolicy, origin)
          const isSupport = role === 'auth' || role === 'asset' || grant.pageAssetOrigin === origin
          return localLab && !isSupport
        },
        ...(customResolve
          ? { resolveHost: async host => (await customResolve(host)).map(a => a.address) }
          : {}),
      }),
      deadline,
    )
    if (isOk(checked)) {
      deadline.throwIfAborted()
      return checked.value.addresses
    }
    const { code } = checked.error
    const reason = refusedAddressReason(checked.error)
    this.auditDenied(
      grant,
      originForAudit,
      {
        reasonCode: code,
        reason,
        ...(auditContext?.method ? { method: auditContext.method } : {}),
        ...(auditContext?.path ? { path: auditContext.path } : {}),
        ...(auditContext?.persona ? { persona: auditContext.persona } : {}),
      },
      auditContext?.secrets,
    )
    throw egressDenied(code, reason)
  }
}

/** What the audit and the model read: the gateway's own text, but never which internal address a name has. */
function refusedAddressReason({ code, reason }: AddressRefusal): string {
  switch (code) {
    case 'metadata_blocked':
      return 'The target hostname resolved to a link-local/metadata address; cloud metadata and link-local endpoints are never permitted.'
    case 'private_ip_blocked':
    case 'loopback_blocked':
      return 'The target hostname did not resolve exclusively to public addresses.'
    case 'invalid_url':
    case 'scheme_blocked':
    case 'userinfo_blocked':
    case 'host_denied':
    case 'scope_denied':
    case 'dns_empty':
    case 'dns_failed':
    case 'public_ip_blocked':
    case 'lab_not_running':
      return reason
    default:
      return assertNever(code)
  }
}

/**
 * B5: the gateway validates the REAL scheme + port the broker dials (from the admitted origin; `ws`/`wss` map to
 * `http`/`https`), never a hardcoded `https://<host>/` port 443, so Docker control ports (`:2375`) are refused on
 * every H1/WS/race/TLS path.
 */
function brokerValidationUrl(hostname: string, origin: string): string {
  const parsed = new URL(origin)
  const scheme = parsed.protocol === 'http:' || parsed.protocol === 'ws:' ? 'http:' : 'https:'
  const defaultPort = scheme === 'https:' ? 443 : 80
  const port = parsed.port ? Number(parsed.port) : defaultPort
  const bare = stripBracketsAndZone(hostname)
  const host = bare.includes(':') ? `[${bare}]` : bare
  return `${scheme}//${host}${port === defaultPort ? '' : `:${port}`}/`
}

type AdmittedRoute = { readonly template: string | null; at: number }
type OriginThrottleEvidence = { latest: AdmittedRoute; prior: AdmittedRoute; escalatedAt: number }

function emptyOriginThrottleEvidence(): OriginThrottleEvidence {
  const never = Number.NEGATIVE_INFINITY
  return {
    latest: { template: null, at: never },
    prior: { template: null, at: never },
    escalatedAt: never,
  }
}

/** Latest admitted answer from a route OTHER than `template` (`latest` and `prior` hold distinct templates). */
function admittedElsewhereAt(evidence: OriginThrottleEvidence, template: string): number {
  return evidence.latest.template !== template ? evidence.latest.at : evidence.prior.at
}
