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
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { poolFailureCooldownUntilMs } from './failure-policy.ts'
import {
  canFailover,
  orderProfiles,
  planSameProfileRetry,
  roundRobinTickForRuntime,
  type PoolAffinityState,
} from './model-pool.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import {
  BudgetExceededError,
  ProviderFailureError,
  withProviderFailureContext,
} from './provider-core-errors.ts'
import {
  createTelemetryEmitter,
  defaultMaxTransportRetries,
  defaultTransportRetryBaseMs,
  notifyProactiveBurstCooldown,
  providerId,
  type CallRecorder,
  type ProviderAttemptState,
  type ProviderOptions,
  type ProviderTestSeams,
} from './provider-core-options.ts'
import {
  buildProviderModel,
  openProfileStream,
  type OpenProfileStream,
  type ProfileStreamCall,
} from './provider-core-stream.ts'
import type { LlmConcurrencyGovernor } from './llm-concurrency-governor.ts'
import { ProviderCircuitBreakerRouter } from './provider-circuit.ts'
import { classifyProviderFailure } from './provider-fetch-transport.ts'
import { resolveSecretSource } from './provider-stream.ts'
import { HardFailedProfiles, PoolExhaustionFailure } from './pool-hard-failures.ts'
import { spreadSiblingWakeMs } from './retry-backoff.ts'

/** What one logical call throws or attaches, read by `withTypedPoolFailures`. */
type PoolCallBox = { thrown?: unknown; lastFailure?: ProviderFailureError }
type PoolStreamResult = Awaited<ReturnType<OpenProfileStream['stream']['result']>>

type PoolProfiles = readonly ResolvedModelProfile[]
/** One logical call's routing: first round, per-recovery-round re-route, and sibling cooldown wait planner. */
interface PoolCallRoute {
  readonly ordered: PoolProfiles
  readonly sessionKey: string | null
  readonly reroute: () => PoolProfiles
  /** Wait for the soonest cooling sibling left out of `tried` (`null` = nothing recovers in budget). */
  readonly siblingCooldownWaitMs: (tried: PoolProfiles, waitedMs: number) => number | null
}

/** Mutable state of one logical pool call, carried across its recovery rounds. */
interface PoolCallState {
  /** The failure the call surfaces when it fails: one profile's hard failure never types a mixed pool. */
  readonly exhaustion: PoolExhaustionFailure<ProviderFailureError>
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

/** Per-pool state shared by every call (built once in `openProviderPool`). */
interface PoolCallContext {
  readonly runtime: HostRuntime
  /** The pool's abort signal (a never-aborting one when the caller passed none). */
  readonly signal: AbortSignal
  readonly scenario: string
  readonly options: ProviderOptions
  readonly testSeams: ProviderTestSeams
  /** The session's warm (last-served) profile. */
  readonly pinnedId: () => string | null
  readonly callCounter: { count: number; readonly maxCalls: number }
  readonly emitTelemetry: ReturnType<typeof createTelemetryEmitter>
  readonly retryBaseMs: number
  readonly noteAttempt: (attempt: ProviderAttemptState) => void
  readonly noteCandidateFailure: (
    candidate: ResolvedModelProfile,
    typed: ProviderFailureError,
    session: string | null,
    governor: LlmConcurrencyGovernor,
  ) => void
  readonly noteCandidateSuccess: (
    candidateId: string,
    session: string | null,
    burstCooldownUntilMs?: number,
  ) => void
}

/** Sleep that surfaces the caller's abort reason as the call's thrown error. */
async function sleepInCall(ctx: PoolCallContext, waitMs: number, box: PoolCallBox): Promise<void> {
  try {
    await ctx.runtime.sleep(waitMs, ctx.signal)
  } catch (waitErr) {
    box.thrown = ctx.options.signal?.reason ?? waitErr
    throw box.thrown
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
): AsyncGenerator<AssistantMessageEvent, void> {
  const { callCounter, runtime } = ctx
  if (callCounter.count + 1 > callCounter.maxCalls) {
    box.thrown = new BudgetExceededError('The model call budget for this operation was reached.')
    throw box.thrown
  }
  callCounter.count += 1

  const state: PoolCallState = {
    exhaustion: new PoolExhaustionFailure<ProviderFailureError>(),
    transientAttempts: 0,
    cooldownWaitedMs: 0,
    siblingWaitMs: null,
    overflowedWindow: 0,
  }
  let ordered = route.ordered
  for (;;) {
    state.siblingWaitMs = null
    if (yield* runPoolRound(ctx, call, route, ordered, state, box)) return
    if (state.siblingWaitMs === null) break
    // Every routable profile failed transiently while a sibling cools down: wait for the soonest recovery (plus a
    // jittered wake spread so parked calls do not re-hit it in one burst), re-route. Profile cooldowns are wall-clock,
    // the circuit's are monotonic, and a timer can fire ~1ms early: the re-route waits until both clocks passed the wake.
    const waitMs = spreadSiblingWakeMs({
      waitMs: state.siblingWaitMs,
      budgetLeftMs: LLM_POOL_COOLDOWN_WAIT_BOUNDS.maxTotalWaitMs - state.cooldownWaitedMs,
      random: defaultRuntimeEnv().random,
    })
    const [wallMs, monotonicMs] = [runtime.wallNow() + waitMs, runtime.monotonicNow() + waitMs]
    for (let leftMs: number = waitMs; leftMs > 0;) {
      await sleepInCall(ctx, leftMs, box)
      leftMs = Math.max(wallMs - runtime.wallNow(), monotonicMs - runtime.monotonicNow())
    }
    state.cooldownWaitedMs += waitMs
    ordered = route.reroute()
  }
  box.thrown =
    state.exhaustion.surfaced ??
    new ProviderFailureError('All configured model profiles failed.', {
      kind: 'server',
      emitted: false,
      retryable: false,
      hard: false,
    })
  throw box.thrown
}

/** One failover round over `ordered`: `true` once a profile settled the call, `false` when every profile failed over. */
async function* runPoolRound(
  ctx: PoolCallContext,
  call: ProfileStreamCall,
  route: PoolCallRoute,
  ordered: PoolProfiles,
  state: PoolCallState,
  box: PoolCallBox,
): AsyncGenerator<AssistantMessageEvent, boolean> {
  const { options } = ctx
  const maxTransportRetries =
    options.maxTransportRetries !== undefined
      ? Math.max(0, Math.floor(options.maxTransportRetries))
      : ordered.length === 1
        ? defaultMaxTransportRetries
        : 1

  for (let idx = 0; idx < ordered.length; idx++) {
    const candidate = ordered[idx]
    if (candidate.contextWindow <= state.overflowedWindow) continue
    for (let sameProfileAttempt = 0; ; sameProfileAttempt++) {
      if (options.signal?.aborted) {
        box.thrown = options.signal.reason ?? new Error('Aborted')
        throw box.thrown
      }
      const settled = yield* runPoolAttempt(ctx, call, candidate, route.sessionKey, box, typed =>
        canFailover(typed, candidate, ordered.slice(idx + 1)),
      )
      if (settled.kind === 'final') return true

      const { typed, attempt } = settled
      // An accepted stream that failed is not re-sent to the profile that failed it: only a sibling may take over.
      const retryMs = attempt.streamAccepted
        ? null
        : planSameProfileRetry(typed, {
            isPinned: candidate.id === ctx.pinnedId(),
            isLastCandidate: idx === ordered.length - 1,
            attempt: sameProfileAttempt,
            transientAttempts: state.transientAttempts,
            maxTransportRetries,
            baseMs: ctx.retryBaseMs,
            random: defaultRuntimeEnv().random,
          })
      state.exhaustion.note(typed)
      if (typed.kind === 'context_overflow')
        state.overflowedWindow = Math.max(state.overflowedWindow, candidate.contextWindow)
      if (retryMs === null && idx + 1 >= ordered.length)
        state.siblingWaitMs = route.siblingCooldownWaitMs(ordered, state.cooldownWaitedMs)
      const continues = retryMs !== null || idx + 1 < ordered.length || state.siblingWaitMs !== null
      recordAttemptFailure(
        ctx,
        candidate,
        attempt,
        typed,
        continues,
        retryMs ?? state.siblingWaitMs,
      )
      if (retryMs === null) break
      state.transientAttempts++
      if (retryMs > 0) await sleepInCall(ctx, retryMs, box)
    }
  }
  return false
}

type PoolAttemptSettlement =
  /** The attempt settled the call: served, aborted, or failed past the safe window. */
  | { readonly kind: 'final' }
  /** Failed before any model output with a failure another attempt may recover from. */
  | {
      readonly kind: 'failover'
      readonly typed: ProviderFailureError
      readonly attempt: ProviderAttemptState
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
): AsyncGenerator<AssistantMessageEvent, PoolAttemptSettlement> {
  const { options, runtime } = ctx
  let opened: OpenProfileStream
  try {
    opened = await openProfileStream(candidate, ctx.scenario, options, ctx.testSeams, call)
  } catch (error) {
    box.thrown = error // the run limit or an abort while queued for the permit: no request was sent
    throw error
  }
  const { stream, attempt, governor, release } = opened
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
      if (result?.stopReason === 'aborted') return { kind: 'final' }
      if (attempt.burstCooldown) {
        governor.noteThrottle('burst_cooldown')
        const { onProfileFailure } = options
        ctx.noteCandidateSuccess(
          candidate.id,
          session,
          notifyProactiveBurstCooldown(
            candidate.id,
            200,
            attempt.burstCooldown,
            runtime.wallNow(),
            onProfileFailure,
          ),
        )
      } else {
        governor.noteSuccess()
        ctx.noteCandidateSuccess(candidate.id, session) // E2-A: closes the candidate pool-locally and pins the now-warm profile.
        options.onProfileSuccess?.(candidate.id)
      }
      return { kind: 'final' }
    }

    const pastSafeWindow = emitted || attempt.outputStarted
    const context = { emitted: pastSafeWindow, profileId: candidate.id }
    const typed = attempt.failure
      ? withProviderFailureContext(attempt.failure, context)
      : classifyProviderFailure(failed.error, context)
    if (typed) box.lastFailure = typed
    if (!pastSafeWindow && typed && canFailover(typed)) {
      ctx.noteCandidateFailure(candidate, typed, session, governor)
      return { kind: 'failover', typed, attempt }
    }
    recordAttemptFailure(ctx, candidate, attempt, typed, false, null)
    if (!result) {
      box.thrown = typed ?? failed.error
      throw box.thrown
    }
    if (!emitted) yield* held
    return { kind: 'final' }
  } finally {
    release()
  }
}

/** Telemetry of a failed attempt (`waitMs` = the planned backoff before the next one, `null` when none). */
function recordAttemptFailure(
  { emitTelemetry }: PoolCallContext,
  candidate: ResolvedModelProfile,
  attempt: ProviderAttemptState,
  typed: ProviderFailureError | null,
  continues: boolean,
  waitMs: number | null,
): void {
  if (!emitTelemetry) return
  const event = {
    profileId: candidate.id,
    providerName: candidate.name,
    model: candidate.model,
    costUsd: 0,
    http429: typed?.status === 429,
    retryWaitMs: waitMs ?? 0,
  }
  if (continues) {
    emitTelemetry({
      ...event,
      outcome: 'retried',
      retried: true,
      countCall: !attempt.telemetryRecorded,
    })
  } else if (!attempt.telemetryRecorded) {
    emitTelemetry({ ...event, outcome: 'error' })
  }
  attempt.telemetryRecorded = true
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
  if (!profiles.length) throw new Error('No enabled workspace model profiles are configured.')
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
  const runtime = options.runtime ?? liveHostRuntime
  const { roleAffinity } = options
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

  /** Soonest recovery (persisted or observed cooldown, run circuit) of a profile left out of `tried`. */
  const siblingCooldownWaitMs = (tried: PoolProfiles, waitedMs: number) => {
    const now = runtime.wallNow()
    let soonestMs = Number.POSITIVE_INFINITY
    for (const p of currentProfiles()) {
      if (tried.some(t => t.id === p.id)) continue
      if (hardFailed.excludes(p.id)) continue
      const cooldownMs = p.healthState === 'open' ? (p.cooldownUntil ?? 0) : 0
      const circuitMs = now + circuitRouter.cooldownRemainingMs(p.id)
      const recoversAtMs = Math.max(cooldownMs, circuitMs)
      if (recoversAtMs > now) soonestMs = Math.min(soonestMs, recoversAtMs - now)
    }
    return soonestMs <= LLM_POOL_COOLDOWN_WAIT_BOUNDS.maxTotalWaitMs - waitedMs ? soonestMs : null
  }
  const ctx: PoolCallContext = {
    runtime,
    signal: options.signal ?? new AbortController().signal,
    scenario,
    options,
    testSeams,
    pinnedId: () => affinity.pinnedId,
    callCounter: { count: 0, maxCalls: options.maxCalls ?? Number.POSITIVE_INFINITY },
    emitTelemetry: createTelemetryEmitter(options),
    retryBaseMs:
      options.transportRetryBaseMs !== undefined && Number.isFinite(options.transportRetryBaseMs)
        ? Math.max(0, Math.floor(options.transportRetryBaseMs))
        : defaultTransportRetryBaseMs,
    noteAttempt: attempt => {
      lastAttempt = attempt
    },
    noteCandidateFailure: (candidate, typed, session, governor) => {
      if (typed.kind === 'context_overflow') return // the prompt's size, never the profile's health
      const { kind, status, retryAfterMs, hard } = typed
      const cooldownUntilMs = poolFailureCooldownUntilMs(typed, runtime.wallNow())
      // C26 W0: provider back-pressure shrinks the profile's AIMD in-flight limit.
      if (status === 429 || kind === 'rate_limited') governor.noteThrottle('http_429')
      circuitRouter.recordFailure(candidate.id, { kind, status, retryAfterMs, hard }, session)
      options.onProfileFailure?.(candidate.id, typed.message, hard, {
        kind,
        status: status ?? null,
        retryAfterMs: retryAfterMs ?? null,
        cooldownUntilMs,
      })
      // A hard failure leaves routing through `hardFailed`, so an all-hard pool still re-surfaces its typed failure.
      if (!hard && cooldownUntilMs !== null) observedCooldowns.set(candidate.id, cooldownUntilMs)
      hardFailed.note(candidate.id, hard)
    },
    noteCandidateSuccess: (candidateId, session, burstCooldownUntilMs) => {
      affinity = { ...affinity, pinnedId: candidateId }
      observedCooldowns.set(candidateId, burstCooldownUntilMs ?? null)
      circuitRouter.recordSuccess(candidateId, session)
      hardFailed.clear(candidateId)
    },
  }

  const streamMethod =
    (method: ProfileStreamCall['method'], box: PoolCallBox): ProviderStreams['stream'] =>
    (selected, transcript, streamOptions) => {
      const session = {
        sessionId: streamOptions?.sessionId ?? options.sessionId,
        investigatorId: options.investigatorId,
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
      const setup = async () => runPoolCall(ctx, call, route, box)
      return lazyStream(selected, setup, undefined, options.signal)
    }

  // The nominal model of the pool; every attempt builds its own candidate's.
  const [primary] = orderProfiles(profiles, roleAffinity, undefined, runtime.wallNow())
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
    models: modelsFor({}),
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
 * mid-stream `stopReason: 'error'` results it keeps.
 */
export function withTypedPoolFailures({ modelsFor, model }: ReturnType<typeof openProviderPool>) {
  const typed = (open: (models: Models) => ModelStream): ModelStream => {
    const box: PoolCallBox = {}
    const inner = open(modelsFor(box))
    const view = {
      async *[Symbol.asyncIterator]() {
        for await (const event of inner) {
          if (event.type === 'error' && box.thrown !== undefined) throw box.thrown
          yield event
        }
        if (box.thrown !== undefined) throw box.thrown
      },
      async result() {
        const res = await inner.result()
        if (box.thrown !== undefined) throw box.thrown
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
  const models = modelsFor({})
  models.stream = (selected, context, streamOptions) =>
    typed(own => own.stream(selected, context, streamOptions))
  models.streamSimple = (selected, context, streamOptions) =>
    typed(own => own.streamSimple(selected, context, streamOptions))
  return { models, model }
}

export async function testProviderConnection(
  profile: ResolvedModelProfile,
  record: CallRecorder | undefined,
  testSeams: ProviderTestSeams,
): Promise<{ ok: true }> {
  const { models, model, lastFailure, lastEgressDenial } = openProviderPool(
    [profile],
    'connection',
    providerOptionsFor(undefined, 'fast', 'connection', {
      record,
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
    const denied = lastEgressDenial()
    if (denied) throw denied
    const error = redact(result.errorMessage ?? '')
    const typed = lastFailure() ?? classifyProviderFailure(error, { profileId: profile.id })
    if (typed) throw typed
    throw new Error('The provider connection failed. Check the base URL, model, key, and protocol.')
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
    throw new Error('The model did not return the expected streamed tool call.')
  }
  return { ok: true as const }
}
