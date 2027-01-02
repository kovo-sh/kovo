/**
 * Multi-profile provider pool: ordered failover inside the safe window (until the first model output), same-provider
 * retry planning, circuit routing, and the synthetic connection test. Every attempt is one `openProfileStream`.
 */
import type { Api, AssistantMessageEvent, ProviderStreams } from '@earendil-works/pi-ai'
import { lazyStream } from '@earendil-works/pi-ai'
import { createModels, createProvider } from '@earendil-works/pi-ai/models'
import { obj, str } from '@earendil-works/pi-schema'
import { providerOptionsFor } from '../../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { LLM_POOL_COOLDOWN_WAIT_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import { egressDeniedError, type EgressRefusal } from '../../boundary/egress/gateway-types.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { err, isErr, ok, type Result } from '../../core/fx/result.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { assertNever } from '../../run-status.ts'
import { poolFailureCooldownUntilMs } from './failure-policy.ts'
import {
  canFailover,
  orderProfiles,
  outsizesOverflow,
  planSameProfileRetry,
  roundRobinTickForRuntime,
  type PoolAffinityState,
} from './model-pool.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import {
  type ModelCallFailure,
  modelCallErrorOf,
  ProviderFailureError,
} from './provider-core-errors.ts'
import {
  createTelemetryEmitter,
  defaultMaxTransportRetries,
  defaultTransportRetryBaseMs,
  providerId,
  type CallRecorder,
  type ProviderAttemptState,
  type ProviderOptions,
  type ProviderTestSeams,
} from './provider-core-options.ts'
import {
  recordAttemptFailure,
  settleFailedAttempt,
  settleServedAttempt,
} from './provider-attempt-settlement.ts'
import {
  buildProviderModel,
  openProfileStream,
  pricesRoseSince,
  type OpenProfileStream,
  type ProfileStreamCall,
} from './provider-core-stream.ts'
import { ProviderCircuitBreakerRouter } from './provider-circuit.ts'
import { classifyProviderFailure } from './provider-failure-classifier.ts'
import { resolveSecretSource } from './provider-stream.ts'
import { HardFailedProfiles, PoolExhaustionFailure } from './pool-hard-failures.ts'
import { planSiblingCooldownWait } from './retry-backoff.ts'

/** Why one logical call ended without an answer. */
type PoolCallEnd =
  | ModelCallFailure
  /** No failure of the call: an abort, the run's limit, or a bug. It is thrown on as it came. */
  | { readonly kind: 'threw'; readonly error: unknown }

/** What one logical call left for `withTypedPoolFailures`, past the `pi-ai` stream that flattens it to text. */
type PoolCallBox = { end: PoolCallEnd | null; lastFailure: ProviderFailureError | null }
const emptyBox = (): PoolCallBox => ({ end: null, lastFailure: null })

function thrownOf(end: PoolCallEnd): unknown {
  return end.kind === 'threw' ? end.error : modelCallErrorOf(end)
}
type PoolStreamResult = Awaited<ReturnType<OpenProfileStream['stream']['result']>>

type PoolProfiles = readonly ResolvedModelProfile[]
/** One logical call's routing: first round, per-recovery-round re-route, and sibling cooldown wait planner. */
interface PoolCallRoute {
  readonly ordered: PoolProfiles
  readonly sessionKey: string | null
  readonly reroute: () => PoolProfiles
  /** Wait for the soonest sibling left out of `tried` that can take the call (`null` = nothing recovers in budget). */
  readonly siblingCooldownWaitMs: (tried: PoolProfiles, need: SiblingNeed) => number | null
}

/** What an exhausted round still needs of a sibling it did not dial. */
interface SiblingNeed {
  readonly waitedMs: number
  /** Only a strictly larger window can hold the prompt (`0`: none refused it yet). */
  readonly overflowedWindow: number
  /**
   * The round ended on an overflow, so a sibling whose cooldown ran out meanwhile is taken at once. Each overflow raises
   * `overflowedWindow`, so this never loops; after any other failure a zero wait could.
   */
  readonly endedOnOverflow: boolean
}

/** A profile's transient failure: should every later profile prove too small for the prompt, it is the one to retry. */
interface TransientPoolFailure {
  readonly profile: ResolvedModelProfile
  readonly typed: ProviderFailureError
  readonly streamAccepted: boolean
  readonly sameProfileAttempt: number
}

/** Mutable state of one logical pool call, carried across its recovery rounds. */
interface PoolCallState {
  /** The failure the call surfaces when it fails: one profile's hard failure never types a mixed pool. */
  readonly exhaustion: PoolExhaustionFailure<ProviderFailureError>
  /** Soft failures other than an overflow, oldest first. */
  readonly transientFailures: TransientPoolFailure[]
  transientAttempts: number
  cooldownWaitedMs: number
  /**
   * Sibling cooldown wait planned when the round's last profile failed (`null` = the call fails). Hard-failed profiles
   * are never waited on, so only a pool with no non-hard profile left fails fast.
   */
  siblingWaitMs: number | null
  /** Largest declared window that already refused this prompt: no profile up to it is dialed again. */
  overflowedWindow: number
}

/** The latest transient failure of a profile whose window may still hold the prompt. */
const latestTransientFailure = (state: PoolCallState): TransientPoolFailure | undefined =>
  state.transientFailures.findLast(f => outsizesOverflow(f.profile, state.overflowedWindow))

/** Per-pool state shared by every call (built once in `openProviderPool`). */
interface PoolCallContext {
  /** The pool was configured with one profile (a cooling sibling still counts as a second one). */
  readonly loneProfile: boolean
  readonly runtime: HostRuntime
  /** The pool's abort signal (a never-aborting one when the caller passed none). */
  readonly signal: AbortSignal
  readonly scenario: string
  readonly options: ProviderOptions
  readonly testSeams: ProviderTestSeams
  readonly callCounter: { count: number; readonly maxCalls: number }
  readonly emitTelemetry: ReturnType<typeof createTelemetryEmitter>
  readonly retryBaseMs: number
  readonly noteAttempt: (attempt: ProviderAttemptState) => void
  readonly noteCandidateFailure: (
    candidate: ResolvedModelProfile,
    typed: ProviderFailureError,
    session: string | null,
    startedAtMs: number,
  ) => void
  readonly noteCandidateSuccess: (
    candidateId: string,
    session: string | null,
    served: { readonly startedAtMs: number; readonly latencyMs: number },
    burstCooldownUntilMs?: number,
  ) => void
}

/** Sleep that ends the call with the caller's abort reason. */
async function sleepInCall(
  ctx: PoolCallContext,
  waitMs: number,
): Promise<Result<void, PoolCallEnd>> {
  try {
    return ok(await ctx.runtime.sleep(waitMs, ctx.signal))
  } catch (waitErr) {
    return err({ kind: 'threw', error: ctx.options.signal?.reason ?? waitErr })
  }
}

/**
 * One logical pool call: failover runs strictly inside the safe window (before any model output). A round walks every
 * routable profile in order; when all of them failed (a hard auth / quota failure only drops its own profile) while
 * non-hard siblings sit in a transient cooldown, the call sleeps (abortable, `LLM_POOL_COOLDOWN_WAIT_BOUNDS`) until the
 * soonest sibling recovers and re-routes, instead of failing after only the 1–2 profiles that happened to be routable.
 */
async function* runPoolCall(
  ctx: PoolCallContext,
  call: ProfileStreamCall,
  route: PoolCallRoute,
  box: PoolCallBox,
): AsyncGenerator<AssistantMessageEvent, Result<void, PoolCallEnd>> {
  const { callCounter, runtime } = ctx
  if (callCounter.count + 1 > callCounter.maxCalls) return err({ kind: 'call_limit' })
  callCounter.count += 1

  const state: PoolCallState = {
    exhaustion: new PoolExhaustionFailure<ProviderFailureError>(),
    transientFailures: [],
    transientAttempts: 0,
    cooldownWaitedMs: 0,
    siblingWaitMs: null,
    overflowedWindow: 0,
  }
  let ordered = route.ordered
  for (;;) {
    state.siblingWaitMs = null
    const round = yield* runPoolRound(ctx, call, route, ordered, state, box)
    if (isErr(round)) return round
    if (round.value === 'settled') return ok(undefined)
    if (state.siblingWaitMs === null) break
    // Every routable profile failed transiently while a sibling cools down: wait for the soonest recovery (plus a
    // jittered wake spread so parked calls do not re-hit it in one burst), re-route. Profile cooldowns are wall-clock,
    // the circuit's are monotonic, and a timer can fire ~1ms early: the re-route waits until both clocks passed the wake.
    const waitMs: number = state.siblingWaitMs
    const [wallMs, monotonicMs] = [runtime.wallNow() + waitMs, runtime.monotonicNow() + waitMs]
    for (let leftMs = waitMs; leftMs > 0;) {
      const slept = await sleepInCall(ctx, leftMs)
      if (isErr(slept)) return slept
      leftMs = Math.max(wallMs - runtime.wallNow(), monotonicMs - runtime.monotonicNow())
    }
    state.cooldownWaitedMs += waitMs
    ordered = route.reroute()
  }
  // A smaller backup's overflow never hides the transient failure of a profile that can hold the prompt.
  const failure =
    latestTransientFailure(state)?.typed ??
    state.exhaustion.surfaced ??
    new ProviderFailureError('All configured model profiles failed.', {
      kind: 'server',
      emitted: false,
      retryable: false,
      hard: false,
    })
  return err({ kind: 'provider_failed', failure })
}

/**
 * One failover round over `ordered`: a profile `settled` the call, or every profile `failed_over`. When the last profile
 * that could be dialed overflows, the larger one that failed transiently before it gets the last candidate's retry.
 */
async function* runPoolRound(
  ctx: PoolCallContext,
  call: ProfileStreamCall,
  route: PoolCallRoute,
  ordered: PoolProfiles,
  state: PoolCallState,
  box: PoolCallBox,
): AsyncGenerator<AssistantMessageEvent, Result<'settled' | 'failed_over', PoolCallEnd>> {
  const { options } = ctx
  const maxTransportRetries =
    options.maxTransportRetries !== undefined
      ? Math.max(0, Math.floor(options.maxTransportRetries))
      : ordered.length === 1
        ? defaultMaxTransportRetries
        : 1

  const planRetry = (failed: TransientPoolFailure, isLastCandidate: boolean) =>
    // The re-send of an accepted stream only spares a cold failover: a lone profile has none, so its caller decides.
    ctx.loneProfile && failed.streamAccepted
      ? null
      : planSameProfileRetry(failed.typed, {
          streamAccepted: failed.streamAccepted,
          isLastCandidate,
          attempt: failed.sameProfileAttempt,
          transientAttempts: state.transientAttempts,
          maxTransportRetries,
          baseMs: ctx.retryBaseMs,
          random: defaultRuntimeEnv().random,
        })
  const siblingWaitMs = (overflowedWindow: number, endedOnOverflow: boolean) =>
    route.siblingCooldownWaitMs(ordered, {
      waitedMs: state.cooldownWaitedMs,
      overflowedWindow,
      endedOnOverflow,
    })
  const plan = [...ordered]
  // `plan` may grow while it is walked: the iterator reaches what is pushed.
  for (const [idx, candidate] of plan.entries()) {
    if (!outsizesOverflow(candidate, state.overflowedWindow)) continue
    for (let sameProfileAttempt = 0; ; sameProfileAttempt++) {
      if (options.signal?.aborted)
        return err({ kind: 'threw', error: options.signal.reason ?? new Error('Aborted') })
      const ended = yield* runPoolAttempt(
        ctx,
        call,
        candidate,
        route.sessionKey,
        box,
        typed =>
          canFailover(typed, candidate, [
            ...plan.slice(idx + 1),
            ...state.transientFailures.map(f => f.profile),
          ]) ||
          (typed.kind === 'context_overflow' &&
            siblingWaitMs(candidate.contextWindow, true) !== null),
      )
      if (isErr(ended)) return ended
      if (ended.value.kind === 'final') return ok('settled')

      const { typed, attempt, startedAtMs } = ended.value
      const isOverflow = typed.kind === 'context_overflow'
      if (isOverflow)
        state.overflowedWindow = Math.max(state.overflowedWindow, candidate.contextWindow)
      const isLastCandidate = !plan
        .slice(idx + 1)
        .some(p => outsizesOverflow(p, state.overflowedWindow))
      const { streamAccepted } = attempt
      const failed = { profile: candidate, typed, streamAccepted, sameProfileAttempt }
      const retried = isOverflow && isLastCandidate ? latestTransientFailure(state) : failed
      const retry = retried ? planRetry(retried, isLastCandidate) : null
      const retryMs = retry?.waitMs ?? null
      // A first peak-load rejection or error frame is no evidence of the profile's health yet: only its failed retry
      // opens a cooldown.
      if (retried !== failed || retry?.kind !== 'peak_load')
        ctx.noteCandidateFailure(candidate, typed, route.sessionKey, startedAtMs)
      state.exhaustion.note(typed)
      if (!isOverflow && !typed.hard) state.transientFailures.push(failed)
      if (retryMs === null && isLastCandidate)
        state.siblingWaitMs = siblingWaitMs(state.overflowedWindow, isOverflow)
      const continues = retryMs !== null || !isLastCandidate || state.siblingWaitMs !== null
      recordAttemptFailure(
        ctx.emitTelemetry,
        candidate,
        attempt,
        typed,
        continues,
        retryMs ?? state.siblingWaitMs,
      )
      if (retryMs === null) break
      state.transientAttempts++
      const slept = retryMs > 0 ? await sleepInCall(ctx, retryMs) : ok(undefined)
      if (isErr(slept)) return slept
      if (retried && retried !== failed) {
        plan.push(retried.profile)
        break
      }
    }
  }
  return ok('failed_over')
}

type PoolAttemptSettlement =
  /** The attempt settled the call: served, aborted, or failed past the safe window. */
  | { readonly kind: 'final' }
  /** Failed before any model output with a failure another attempt may recover from; the round records its health. */
  | {
      readonly kind: 'failover'
      readonly typed: ProviderFailureError
      readonly attempt: ProviderAttemptState
      /** Permit grant on the monotonic clock. */
      readonly startedAtMs: number
    }

/**
 * One attempt on `candidate`. `pi-ai` pushes `start` on the HTTP 200 headers, before any body byte, so `start` (and a
 * failure that precedes output) is held back until real output arrives: only then does the safe window close.
 */
async function* runPoolAttempt(
  ctx: PoolCallContext,
  call: ProfileStreamCall,
  candidate: ResolvedModelProfile,
  session: string | null,
  box: PoolCallBox,
  canFailover: (typed: ProviderFailureError) => boolean,
  /** The call was refused at the prices known before, and is sent once more at those of now. */
  isRepriced = false,
): AsyncGenerator<AssistantMessageEvent, Result<PoolAttemptSettlement, PoolCallEnd>> {
  const { options } = ctx
  box.lastFailure = null // of a profile this one took over from
  let opening: Awaited<ReturnType<typeof openProfileStream>>
  try {
    opening = await openProfileStream(candidate, ctx.scenario, options, ctx.testSeams, call)
  } catch (error) {
    return err({ kind: 'threw', error }) // the run limit or an abort while queued for the permit: no request was sent
  }
  if (isErr(opening)) return opening
  const opened = opening.value
  // Stamped once the permit is held: time queued in our own governor is not the provider's latency. Monotonic like the
  // circuit's own clock, which compares it with its last trip and last counted failure: a wall-clock stamp never overlaps.
  const startedAtMs = ctx.runtime.monotonicNow()
  const { stream, attempt, release } = opened
  ctx.noteAttempt(attempt)
  try {
    const held: AssistantMessageEvent[] = []
    let emitted = false
    let result: PoolStreamResult | undefined
    let failed: { readonly error: unknown } | undefined
    try {
      for await (const event of stream) {
        if (!emitted && (event.type === 'start' || event.type === 'error')) {
          held.push(event)
          continue
        }
        if (!emitted) yield* held
        emitted = true
        yield event
      }
      result = await stream.result()
      const errored = result.stopReason === 'error' || held.some(event => event.type === 'error')
      if (errored) failed = { error: result.errorMessage ?? 'Model error' }
    } catch (error) {
      failed = { error }
    }

    if (!failed) {
      if (result?.stopReason === 'aborted') return ok({ kind: 'final' })
      // E2-A: closes (or burst-cools) the candidate pool-locally and pins the now-warm profile.
      ctx.noteCandidateSuccess(
        candidate.id,
        session,
        { startedAtMs, latencyMs: Math.round(ctx.runtime.monotonicNow() - startedAtMs) },
        settleServedAttempt(opened, candidate.id, options),
      )
      return ok({ kind: 'final' })
    }

    if (attempt.overBudget) return err(attempt.overBudget) // the run refused it: no provider failure, no failover
    const pastSafeWindow = emitted || attempt.outputStarted
    if (!isRepriced && (await pricesRoseSince(candidate, attempt, options, ctx.testSeams))) {
      release()
      return yield* runPoolAttempt(ctx, call, candidate, session, box, canFailover, true)
    }
    const typed = settleFailedAttempt(opened, failed.error, {
      emitted: pastSafeWindow,
      profileId: candidate.id,
    })
    if (typed) box.lastFailure = typed
    if (!pastSafeWindow && typed && canFailover(typed))
      return ok({ kind: 'failover', typed, attempt, startedAtMs })
    recordAttemptFailure(ctx.emitTelemetry, candidate, attempt, typed, false, null)
    if (!result)
      return err(
        typed
          ? { kind: 'provider_failed', failure: typed }
          : { kind: 'threw', error: failed.error },
      )
    if (!emitted) yield* held
    return ok({ kind: 'final' })
  } finally {
    release()
  }
}

/**
 * The pool as a `pi-ai` model registry whose failed calls end in an error result. Every `stream` call routes over all
 * `profiles`; `lastFailure` / `lastEgressDenial` read the latest attempt of any call.
 */
export function openProviderPool(
  profiles: PoolProfiles,
  scenario: string,
  callerOptions: ProviderOptions,
  testSeams: ProviderTestSeams,
) {
  const runtime = callerOptions.runtime ?? liveHostRuntime
  const { roleAffinity } = callerOptions
  // The nominal model of the pool; every attempt builds its own candidate's.
  const [primary] = orderProfiles(profiles, roleAffinity, undefined, runtime.wallNow())
  if (!primary) throw new Error('No enabled workspace model profiles are configured.')
  const poolKeySecrets: readonly NamedSecret[] = profiles.map(p => ({
    value: p.key,
    placeholder: '[redacted]',
  }))
  const options: ProviderOptions = {
    ...callerOptions,
    secrets: () => {
      const base = resolveSecretSource(callerOptions.secrets)
      return base.length ? [...base, ...poolKeySecrets] : poolKeySecrets
    },
  }
  let affinity: PoolAffinityState = { tick: roundRobinTickForRuntime(runtime)(), pinnedId: null }
  // V9-A5: sticky-session circuit breaker over `orderProfiles`.
  const circuitRouter =
    options.circuitBreaker ?? new ProviderCircuitBreakerRouter({ now: runtime.monotonicNow })
  /** Cooldown expiry this pool observed per profile (`null` = served since); it supersedes the persisted snapshot. */
  const observedCooldowns = new Map<string, number | null>()
  const currentProfiles = (): PoolProfiles =>
    profiles.map(p => {
      const cooldownUntil = observedCooldowns.get(p.id)
      if (cooldownUntil === undefined) return p
      return { ...p, healthState: cooldownUntil === null ? 'closed' : 'open', cooldownUntil }
    })
  /** Auth / quota-dead profiles: routed around (and never waited on) while a non-hard sibling remains. */
  const hardFailed = new HardFailedProfiles(runtime)
  let lastAttempt: ProviderAttemptState | undefined

  /** Wait for the soonest recovery (persisted or observed cooldown, run circuit) of a profile left out of `tried`. */
  const siblingCooldownWaitMs = (tried: PoolProfiles, need: SiblingNeed) => {
    const now = runtime.wallNow()
    const siblings = currentProfiles()
      .filter(
        p =>
          !tried.some(t => t.id === p.id) &&
          !hardFailed.excludes(p.id) &&
          outsizesOverflow(p, need.overflowedWindow),
      )
      .map(p => {
        const cooldownMs = p.healthState === 'open' ? (p.cooldownUntil ?? 0) : 0
        const circuitMs = now + circuitRouter.cooldownRemainingMs(p.id)
        return { profileId: p.id, recoversInMs: Math.max(0, cooldownMs - now, circuitMs - now) }
      })
      .filter(s => need.endedOnOverflow || s.recoversInMs > 0)
    const budgetLeftMs = LLM_POOL_COOLDOWN_WAIT_BOUNDS.maxTotalWaitMs - need.waitedMs
    const { random } = defaultRuntimeEnv()
    return planSiblingCooldownWait({ siblings, budgetLeftMs, random })?.waitMs ?? null
  }
  const ctx: PoolCallContext = {
    loneProfile: profiles.length === 1,
    runtime,
    signal: options.signal ?? new AbortController().signal,
    scenario,
    options,
    testSeams,
    callCounter: { count: 0, maxCalls: options.maxCalls ?? Number.POSITIVE_INFINITY },
    emitTelemetry: createTelemetryEmitter(options),
    retryBaseMs:
      options.transportRetryBaseMs !== undefined && Number.isFinite(options.transportRetryBaseMs)
        ? Math.max(0, Math.floor(options.transportRetryBaseMs))
        : defaultTransportRetryBaseMs,
    noteAttempt: attempt => {
      lastAttempt = attempt
    },
    noteCandidateFailure: (candidate, typed, session, startedAtMs) => {
      // The prompt's size, never the profile's health.
      if (typed.kind === 'context_overflow' || typed.kind === 'request_size_limit') return
      const { kind, hard } = typed
      const answered = { status: typed.status ?? null, retryAfterMs: typed.retryAfterMs ?? null }
      const cooldownUntilMs = poolFailureCooldownUntilMs(typed, runtime.wallNow())
      circuitRouter.recordFailure(candidate.id, { kind, ...answered, hard, startedAtMs }, session)
      options.onProfileFailure?.(candidate.id, typed.message, hard, {
        kind,
        ...answered,
        cooldownUntilMs,
      })
      // A hard failure leaves routing through `hardFailed`, so an all-hard pool still re-surfaces its typed failure.
      if (!hard && cooldownUntilMs !== null) observedCooldowns.set(candidate.id, cooldownUntilMs)
      hardFailed.note(candidate.id, hard)
    },
    noteCandidateSuccess: (candidateId, session, served, burstCooldownUntilMs) => {
      affinity = { ...affinity, pinnedId: candidateId }
      observedCooldowns.set(candidateId, burstCooldownUntilMs ?? null)
      circuitRouter.recordSuccess(candidateId, session, served)
      hardFailed.clear(candidateId)
    },
  }

  const streamMethod =
    (method: ProfileStreamCall['method'], box: PoolCallBox): ProviderStreams['stream'] =>
    (selected, transcript, streamOptions) => {
      const session = {
        sessionId: streamOptions?.sessionId ?? options.sessionId ?? null,
        investigatorId: options.investigatorId ?? null,
      }
      const routeOnce = () => {
        const ranked = orderProfiles(currentProfiles(), roleAffinity, affinity, runtime.wallNow())
        return circuitRouter.orderCandidates(hardFailed.route(ranked), session)
      }
      const { ordered, sessionKey } = routeOnce()
      const route: PoolCallRoute = {
        ordered,
        sessionKey,
        reroute: () => routeOnce().ordered,
        siblingCooldownWaitMs,
      }
      const call: ProfileStreamCall = { method, transcript, streamOptions }
      const served = async function* () {
        const ended = yield* runPoolCall(ctx, call, route, box)
        if (!isErr(ended)) return
        box.end = ended.error
        throw thrownOf(ended.error) // `pi-ai` ends the stream in an error result with its text
      }
      return lazyStream(selected, async () => served(), undefined, options.signal)
    }

  const model = buildProviderModel(primary, scenario, options)
  /** The registry whose calls report into `box` (one per call when the caller wants typed failures). */
  const modelsFor = (box: PoolCallBox) => {
    const models = createModels({ identity: { attribution: null } })
    models.setProvider(
      createProvider<Api>({
        id: providerId,
        // R2-H-2: never expose a profile key at pool auth scope; `openProfileStream` stamps each candidate's own.
        auth: {
          apiKey: {
            name: 'Workspace provider pool',
            resolve: async () => ({ auth: { apiKey: 'kovo-pool-per-candidate-key' } }),
          },
        },
        api: {
          stream: streamMethod('stream', box),
          streamSimple: streamMethod('streamSimple', box),
        },
        models: [model],
      }),
    )
    return models
  }
  return {
    models: modelsFor(emptyBox()),
    model,
    modelsFor,
    lastFailure: () => lastAttempt?.failure ?? null,
    lastEgressDenial: () => lastAttempt?.egressDenied ?? null,
  }
}

type Models = ReturnType<typeof createModels>
type ModelStream = ReturnType<Models['streamSimple']>

/**
 * `pi-ai` flattens thrown errors into `{ stopReason: 'error', errorMessage }`. This view throws the call's typed
 * `ProviderFailureError` / budget / abort error instead, and attaches a non-enumerable `providerFailure` to the
 * mid-stream `stopReason: 'error'` results it keeps. `lastCallFailure` is for a caller behind a library that flattens
 * what the stream throws.
 */
export function withTypedPoolFailures({ modelsFor, model }: ReturnType<typeof openProviderPool>) {
  let latest = emptyBox()
  const typed = (open: (models: Models) => ModelStream): ModelStream => {
    const box = emptyBox()
    latest = box
    const inner = open(modelsFor(box))
    const view = {
      async *[Symbol.asyncIterator]() {
        for await (const event of inner) {
          if (event.type === 'error' && box.end !== null) throw thrownOf(box.end)
          yield event
        }
        if (box.end !== null) throw thrownOf(box.end)
      },
      async result() {
        const res = await inner.result()
        if (box.end !== null) throw thrownOf(box.end)
        if (res.stopReason === 'error' && box.lastFailure) {
          Object.defineProperty(res, 'providerFailure', {
            value: box.lastFailure,
            enumerable: false,
            configurable: true,
          })
        }
        return res
      },
    }
    return view as unknown as ModelStream
  }
  const models = modelsFor(emptyBox())
  models.stream = (selected, context, streamOptions) =>
    typed(own => own.stream(selected, context, streamOptions))
  models.streamSimple = (selected, context, streamOptions) =>
    typed(own => own.streamSimple(selected, context, streamOptions))
  /** Why the newest call has no answer, asked once it ended without one; `null`: an abort, the run's limit, or a bug. */
  const lastCallFailure = (): ModelCallFailure | null => {
    const { end, lastFailure } = latest
    if (end !== null) return end.kind === 'threw' ? null : end
    return lastFailure ? { kind: 'provider_failed', failure: lastFailure } : null
  }
  return { models, model, lastCallFailure }
}

/** Why the synthetic call of the connection test does not prove the model usable. */
export type ConnectionFailure =
  | { readonly kind: 'provider_failed'; readonly failure: ProviderFailureError }
  /** Kovo's own gateway did not let the request out, or could not look the host up: nothing is known of the key. */
  | { readonly kind: 'egress_denied'; readonly denial: EgressRefusal }
  /** The call ended without a reply, and nothing known says why. */
  | { readonly kind: 'no_reply' }
  /** The model answered, but not with the tool call it was told to make. */
  | { readonly kind: 'no_tool_call' }

/** What a signature that throws throws for `failure`. */
export function connectionErrorOf(failure: ConnectionFailure): Error {
  switch (failure.kind) {
    case 'provider_failed':
      return failure.failure
    case 'egress_denied':
      return egressDeniedError(failure.denial)
    case 'no_reply':
      return new Error(
        'The provider connection failed. Check the base URL, model, key, and protocol.',
      )
    case 'no_tool_call':
      return new Error('The model did not return the expected streamed tool call.')
    default:
      return assertNever(failure, 'ConnectionFailure')
  }
}

export async function testProviderConnection(
  profile: ResolvedModelProfile,
  record: CallRecorder | undefined,
  testSeams: ProviderTestSeams,
): Promise<Result<void, ConnectionFailure>> {
  const { models, model, lastFailure, lastEgressDenial } = openProviderPool(
    [profile],
    'connection',
    providerOptionsFor(undefined, 'fast', 'connection', {
      ...(record !== undefined ? { record } : {}),
      maxCalls: 2,
      maxTransportRetries: 0,
    }),
    testSeams,
  )
  const stream = models.stream(model, {
    systemPrompt: 'Kovo connection test. Call kovo_connection with status ready. Do not add prose.',
    messages: [
      { role: 'user', content: 'Check the Kovo connection.', timestamp: liveHostRuntime.wallNow() },
    ],
    tools: [
      {
        name: 'kovo_connection',
        description: 'Return status ready to confirm this synthetic connection test.',
        parameters: obj({ status: str() }),
      },
    ],
  })
  let toolEvents = false
  for await (const event of stream) {
    if (event.type === 'toolcall_delta' || event.type === 'toolcall_end') toolEvents = true
  }
  const result = await stream.result()
  if (result.stopReason === 'error' || result.stopReason === 'aborted') {
    // Asked before the failure: a failed name lookup is both, and is no fault of the stored key.
    const denied = lastEgressDenial()
    if (denied) return err({ kind: 'egress_denied', denial: denied })
    const error = redact(result.errorMessage ?? '')
    const typed = lastFailure() ?? classifyProviderFailure(error, { profileId: profile.id })
    return err(typed ? { kind: 'provider_failed', failure: typed } : { kind: 'no_reply' })
  }
  if (
    !toolEvents ||
    !result.content.some(
      part =>
        part.type === 'toolCall' &&
        part.name === 'kovo_connection' &&
        part.arguments.status === 'ready',
    )
  ) {
    return err({ kind: 'no_tool_call' })
  }
  return ok(undefined)
}
