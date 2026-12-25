/**
 * Provider facade: backward-compatible export surface for the split `provider-core-*.ts` modules.
 * `makeFetch` (egress + env-tuned stream timeouts) and `classifyProviderFailure` stay here and are
 * handed to the stream/pool modules through one frozen `ProviderCoreHost` (no back-imports).
 */
import { isLocalModelEnvEnabled } from '../../../domain.ts'
import { EgressDeniedError, EgressGateway } from '../../boundary/egress/gateway.ts'
import { type HostTimer, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { registerLlmJudgePort, type UsageCostSource } from '../../core/ports/llm-judge.ts'
import type { LlmStallPhase } from '../../core/ports/llm-telemetry.ts'
import { providerOptionsFor, resolveProviderRuntimePolicy } from '../../provider-runtime-policy.ts'
import type { NamedSecret } from '../../redact.ts'
import { FAILURE_POLICY, isTransientFailureStatus, resolveStatusFailureRule } from './failure-policy.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import {
  BudgetExceededError,
  ProviderFailureError,
  ProviderRequestMutationError,
  diagnoseLocalMutation400,
  extractConciseProviderErrorDetail,
  KOVO_PROVIDER_FAILURE_MESSAGES as KOVO_MSG,
  classifyUntypedProviderError,
  failureFromHttpStatus,
  isQuotaResponseBody,
  notifyUsageObserver,
  parseRetryAfterMs,
  structuredFrameFailure,
  withProviderFailureContext,
  type FailureContext,
} from './provider-core-errors.ts'
import { LLM_CHARS_PER_TOKEN } from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  createTelemetryEmitter,
  defaultMaxRequestBytes,
  defaultMaxTransportRetries,
  defaultTransportRetryBaseMs,
  cacheWriteTelemetry,
  estimateAbortUsage,
  estimateUsageCostUsd,
  isStallAbortReason,
  maxRequestBytesCeiling,
  notifyProactiveBurstCooldown,
  noProviderTestSeams,
  resolveProviderEndpoint,
  resolveProviderTimeouts,
  type CallRecorder,
  type MakeFetchInternalOptions,
  type ProviderConfig,
  type ProviderCoreHost,
  type ProviderOptions,
  type ProviderTestSeams,
} from './provider-core-options.ts'
import type { AttemptAwareHost, AttemptFailureState } from './provider-core-options.ts'
import { providerPoolWithHost, testProviderWithHost } from './provider-core-pool.ts'
import { providerWithHost } from './provider-core-stream.ts'
import { isStreamErrorFrame, isSubstantiveStreamFrame } from './stream-substance.ts'
import {
  SseUsageAccumulator,
  applySessionAffinityHeaders,
  defaultStreamResponseLimit,
  redactProviderText,
  resolveSecretSource,
  sanitizeProviderStream,
  sanitizeProviderValue,
  scrubOutboundProviderRequest,
  verifyOutboundProviderRequestIntegrity,
} from './provider-stream.ts'
import type { SecretSource } from './provider-stream.ts'
import { SseResponseSignalTracker, StreamFault } from './provider-stream-inbound.ts'
import { runProviderResponseCooldownHooks } from './provider-transport-hooks.ts'
import { createProviderStreamDeadline } from './provider-stream-deadline.ts'
import { withParallelToolCalls } from './parallel-tool-calls.ts'
import { forcedToolChoiceRetryBody, withForcedToolChoiceCapability } from './forced-tool-choice.ts'
import { reasoningUnsupportedRetryBody, withReasoningCapability } from './reasoning-capability.ts'
import { hasUnprovenGroupedToolReplay, peekGroupedToolReplay, withGroupedToolReplayCapability } from './responses-grouped-tool-replay.ts'
import { computeProviderRetryBackoffMs } from './retry-backoff.ts'
import type { ProviderUsageTelemetryOutcome } from './token-telemetry.ts'

export type { SecretSource }
export { orderProfiles, type PoolAffinityState } from './model-pool.ts'

export type { ProviderFailureKind, UsageCallback, UsageEvent } from '../../core/ports/llm-judge.ts'
export { SseToolCallArgTracker, TOOL_CALL_ARGS_ERROR_PREFIX } from './provider-core-tool-args.ts'
export { BudgetExceededError, ProviderFailureError, QuotaExhaustedError } from './provider-core-errors.ts'
export {
  defaultFirstEventTimeoutMs,
  defaultIdleTimeoutMs,
  defaultTotalTimeoutMs,
  defaultExplicitProviderTimeouts,
  estimateCostUsd,
  type CallRecorder,
  type ProviderCall,
  type ProviderConfig,
  type ProviderOptions,
  type ProviderTestSeams,
  type ProviderTimeouts,
  type TelemetryCallback,
} from './provider-core-options.ts'

/** Turn counter key: a `responses` body whose grouped tool replay was interleaved (pre-egress or after a rejection). */
export const GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER = 'llm.grouped_tool_replay.interleaved'

/**
 * Single authoritative provider failure classifier across `makeFetch`, `providerPool`,
 * `exec-dispatch`, `exec-worker-runner`, and `approval-judge`.
 */
export function classifyProviderFailure(
  error: unknown,
  opts: {
    status?: number
    retryAfterMs?: number
    emitted?: boolean
    profileId?: string
    body?: string
  } = {},
): ProviderFailureError | null {
  const emitted = Boolean(opts.emitted)
  const profileId = opts.profileId
  if (error instanceof ProviderFailureError) {
    return withProviderFailureContext(error, {
      ...(opts.emitted !== undefined ? { emitted: opts.emitted } : {}),
      ...(profileId !== undefined ? { profileId } : {}),
    })
  }
  if (
    error
    && typeof error === 'object'
    && 'providerFailure' in error
    && (error as { providerFailure?: unknown }).providerFailure instanceof ProviderFailureError
  ) {
    return withProviderFailureContext((error as { providerFailure: ProviderFailureError }).providerFailure, {
      ...(opts.emitted !== undefined ? { emitted: opts.emitted } : {}),
      ...(profileId !== undefined ? { profileId } : {}),
    })
  }
  if (
    error instanceof BudgetExceededError
    || error instanceof EgressDeniedError
    || error instanceof ProviderRequestMutationError || error instanceof StreamFault
  ) {
    return null
  }

  const rawMessage = error instanceof Error
    ? error.message
    : typeof error === 'string'
      ? error
      : ''
  const msg = rawMessage.trim()
  const status = opts.status
  const retryAfterMs = opts.retryAfterMs
  const cause = error instanceof Error ? error : undefined

  const ctx: FailureContext = { emitted, profileId, cause, retryAfterMs }
  if (status !== undefined) return failureFromHttpStatus(status, opts.body, msg, ctx)
  return classifyUntypedProviderError(error, msg, ctx)
}

function makeFetch(
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  callCounter: { count: number; maxCalls: number },
  profileId: string | undefined,
  internal: MakeFetchInternalOptions,
) {
  const runtime = options.runtime ?? liveHostRuntime
  const chargeLogicalTurn = internal.chargeLogicalTurn ?? true
  const retryTransientInFetch = internal.retryTransientInFetch ?? false
  const emitTelemetry = createTelemetryEmitter(options, {
    ...(profileId ?? settings.id ? { profileId: profileId ?? settings.id } : {}),
    ...(settings.name ? { providerName: settings.name } : {}),
    ...(settings.model ? { model: settings.model } : {}),
    ...(internal.affinity.sessionId ? { workerId: internal.affinity.sessionId } : {}), // attested call session key
  })
  const endpoint = resolveProviderEndpoint(settings)
  const maxRequestBytes = Math.max(
    64 * 1024,
    Math.min(maxRequestBytesCeiling, options.maxRequestBytes ?? defaultMaxRequestBytes),
  )
  const candidatePolicy = internal.candidatePolicy ?? resolveProviderRuntimePolicy(settings, {
    role: options.roleAffinity,
    purpose: scenario === 'connection' ? 'connection' : options.purpose,
    thinkingLevel: scenario === 'connection' ? 'off' : options.thinkingLevel,
  })
  const {
    firstEventMs: firstEventTimeoutMs,
    idleMs: idleTimeoutMs,
    totalMs: totalTimeoutMs,
  } = resolveProviderTimeouts(options.timeouts, candidatePolicy)
  const { fetch: seamFetch, resolveHost: seamResolveHost } = internal.testSeams
  const responseLimit = options.responseLimit ?? defaultStreamResponseLimit
  const maxTransportRetries = options.maxTransportRetries !== undefined ? Math.max(0, Math.floor(options.maxTransportRetries)) : defaultMaxTransportRetries
  const retryBaseMs = options.transportRetryBaseMs !== undefined && Number.isFinite(options.transportRetryBaseMs) ? Math.max(0, Math.floor(options.transportRetryBaseMs)) : defaultTransportRetryBaseMs
  const getSecrets = (): readonly NamedSecret[] => resolveSecretSource(options.secrets)
  /** Emit one attempt's telemetry and mark the attempt recorded (no-op without a telemetry sink). */
  const recordAttempt = (event: Parameters<NonNullable<typeof emitTelemetry>>[0]): void => {
    if (!emitTelemetry) return
    emitTelemetry(event)
    if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = true
  }

  /** One interleaved grouped tool replay (`GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER`); never counted as a call. */
  const noteGroupedToolReplayInterleaved = (): void => emitTelemetry?.({ groupedToolReplayInterleaved: 1, countCall: false })

  const send: typeof fetch = async (input, init) => {
    options.beforeCall?.()
    if (chargeLogicalTurn) {
      if (callCounter.count + 1 > callCounter.maxCalls) throw new BudgetExceededError('The model call budget for this operation was reached.')
      callCounter.count += 1
    }
    const request = new Request(input, init)
    const actual = new URL(request.url)
    const beta = settings.protocol === 'messages' && actual.search === '?beta=true'
    if (beta) actual.search = ''
    if (actual.href !== endpoint || request.method !== 'POST') throw new Error('Unexpected model endpoint.')
    if (process.env.KOVO_OFFLINE === '1' && actual.hostname !== '127.0.0.1' && actual.hostname !== 'localhost') {
      throw new Error('Offline mode requires a loopback model fixture endpoint.')
    }
    const headers = new Headers(request.headers)
    // R2-H-2: Explicitly strip incoming auth headers and stamp solely from this candidate profile's `settings.key`.
    headers.delete('authorization'); headers.delete('x-api-key'); headers.delete('api-key')
    const endpointOrigin = new URL(endpoint).origin
    if (endpointOrigin === 'https://openrouter.ai' || settings.protocol === 'responses' || settings.protocol === 'chat-completions') {
      headers.set('authorization', 'Bearer ' + settings.key)
    } else {
      headers.set('x-api-key', settings.key)
    }
    applySessionAffinityHeaders(headers, internal.affinity) // hooks already ran once in `makeCallContext`

    const raw = await request.text()
    if (Buffer.byteLength(raw) > maxRequestBytes) throw new Error('The model request exceeded Kovo’s size limit.')
    const payload = JSON.parse(raw) as Record<string, unknown>
    // R3-H-10 / H-8: Scrub live registered/rotated secrets EXCLUSIVELY from content-bearing leaves.
    const currentSecrets = getSecrets()
    const scrubbedPayload = scrubOutboundProviderRequest(payload, settings.key, currentSecrets)
    const integrityViolation = verifyOutboundProviderRequestIntegrity(payload, scrubbedPayload)
    if (integrityViolation) {
      throw new ProviderRequestMutationError(`Local provider request integrity check failed: protected protocol field "${integrityViolation}" was corrupted before egress.`)
    }
    const locallyMutated = scrubbedPayload !== payload
    const outboundPayload = withParallelToolCalls(settings.protocol, scrubbedPayload) // tool-bearing -> parallel_tool_calls: true
    // Known reasoning-unsupported `(endpoint, model)` pairs are stripped before egress (no repeat 400 round-trip).
    const sendableRaw = outboundPayload !== payload ? JSON.stringify(outboundPayload) : raw
    let outboundRaw = withForcedToolChoiceCapability(settings, withReasoningCapability(settings, sendableRaw))
    const groupedReplayRaw = withGroupedToolReplayCapability(settings, outboundRaw) // pairs known to reject grouped replays
    if (groupedReplayRaw !== outboundRaw) noteGroupedToolReplayInterleaved()
    outboundRaw = groupedReplayRaw
    const peekGroupedReplay = hasUnprovenGroupedToolReplay(settings, outboundPayload)
    if (outboundRaw !== raw && Buffer.byteLength(outboundRaw) > maxRequestBytes) throw new Error('The model request exceeded Kovo’s size limit.')
    // Prompt spend of an attempt aborted before a usage frame; the session's served prefix bills at the cached rate.
    const abortUsage = estimateAbortUsage(Buffer.byteLength(outboundRaw, 'utf8'), options.estimatedCachedInputTokens)
    const emitPreStreamAbortUsage = () => {
      const costUsd = estimateUsageCostUsd(settings, abortUsage)
      notifyUsageObserver(options.onUsage, { ...abortUsage, costUsd, costEstimated: true, costSource: 'abort_delta_estimate', profileId })
    }
    const targetUrl = beta ? endpoint + '?beta=true' : endpoint
    const allowLocalModel = isLocalModelEnvEnabled()

    let transportRetry = 0
    for (;;) {
      internal.argTracker?.reset()
      const attemptStartMs = runtime.monotonicNow() // TTFT origin: request send, not response headers
      if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = false
      if (internal.attemptFailureState) internal.attemptFailureState.error = internal.attemptFailureState.egressDenied = undefined
      const deadline = createProviderStreamDeadline(totalTimeoutMs, attemptStartMs, runtime) // extends once streaming
      const totalSignal = AbortSignal.any([
        request.signal,
        deadline.signal,
        ...(options.signal ? [options.signal] : []),
      ])
      const firstEventController = new AbortController()
      const streamAbortController = new AbortController()
      const firstEventTimeoutError = () => new ProviderFailureError(
        KOVO_MSG.firstEventTimeout,
        { kind: 'stall', emitted: false, retryable: true, hard: false, profileId },
      )
      let firstEventCleared = false
      let firstEventTimer: HostTimer | undefined
      let onFirstEventTimeout: ((err: Error) => void) | undefined
      let onTotalAbortHook: (() => void) | undefined
      const clearFirstEventTimer = () => {
        if (firstEventCleared) return
        firstEventCleared = true
        firstEventTimer?.dispose()
        firstEventTimer = undefined
      }
      if (Number.isFinite(firstEventTimeoutMs) && firstEventTimeoutMs > 0) {
        firstEventTimer = runtime.schedule(firstEventTimeoutMs, () => {
          if (!firstEventCleared) {
            const err = firstEventTimeoutError()
            onFirstEventTimeout?.(err)
            firstEventController.abort(err)
          }
        }, 'unref')
      }
      const onTotalAbort = () => {
        clearFirstEventTimer()
        onTotalAbortHook?.()
      }
      totalSignal.addEventListener('abort', onTotalAbort, { once: true })
      // Enforce firstEventTimeoutMs until the first SUBSTANTIVE frame (`isSubstantiveStreamFrame`): `response.created` /
      // keepalives never disarm it; once output flows only the idle timer runs, so healthy streams never abort mid-body.
      const fetchSignal = AbortSignal.any([totalSignal, firstEventController.signal, streamAbortController.signal])
      let handoffToStream = false
      let awaitingResponse = true

      try {
        let response = seamFetch
          ? await seamFetch(targetUrl, {
              method: 'POST',
              headers,
              body: outboundRaw,
              redirect: 'error',
              signal: fetchSignal,
            })
          : await EgressGateway.egressFetchStream(
              targetUrl,
              {
                method: 'POST',
                headers,
                body: outboundRaw,
                redirect: 'error',
                signal: fetchSignal,
              },
              {
                allowLocalLab: false,
                allowedLoopbackOnlyHosts: allowLocalModel ? ['127.0.0.1', 'localhost'] : undefined,
                timeoutMs: totalTimeoutMs,
                maxResponseBytes: Math.max(responseLimit * 2, 4 * 1024 * 1024),
                ...(seamResolveHost ? { resolveHost: seamResolveHost } : {}),
              },
            )
        awaitingResponse = false

        const contentType = response.headers.get('content-type') ?? 'application/json'
        const recordResponse = options.record && ((body: string) => {
          const recordSecrets = getSecrets()
          options.record!({
            scenario,
            endpoint: redactProviderText(new URL(endpoint).pathname, settings.key, recordSecrets),
            request: sanitizeProviderValue(scrubbedPayload, settings.key, undefined, recordSecrets) as Record<string, unknown>,
            status: response.status,
            contentType: redactProviderText(contentType, settings.key, recordSecrets),
            body,
          })
        })

        if (!response.ok) {
          clearFirstEventTimer()
          const errText = await response.text().catch(() => '')
          // Self-bounding: at most one retry per rejected request knob.
          const strippedRaw = reasoningUnsupportedRetryBody(settings, outboundRaw, response.status, errText)
            ?? forcedToolChoiceRetryBody(settings, outboundRaw, response.status, errText)
          if (strippedRaw !== null) { outboundRaw = strippedRaw; continue }
          const hookCooldown429 = response.status === 429 ? runProviderResponseCooldownHooks({ endpoint: settings.endpoint, status: response.status, headers: response.headers }) : null
          const retryAfterMs = parseRetryAfterMs(response.headers.get('retry-after'), runtime.wallNow()) ?? hookCooldown429?.cooldownMs
          const effectiveStatus = response.status === 429 && isQuotaResponseBody(errText) ? 402 : response.status
          const detail400 = effectiveStatus === 400 ? extractConciseProviderErrorDetail(errText, settings.key, currentSecrets) : ''
          const statusMessage = resolveStatusFailureRule(effectiveStatus)?.message
            ?? (detail400 ? `The model provider returned HTTP 400: ${detail400}` : `The model provider returned HTTP ${effectiveStatus}.`)
          // The provider's structured body types the failure first (e.g. `context_length_exceeded`); only an untyped 400
          // after local scrubbing is diagnosed as a local request mutation, so the diagnostic never erases a wire code.
          const typedFailure = classifyProviderFailure(statusMessage, {
            status: effectiveStatus, retryAfterMs, emitted: false, profileId, body: errText,
          })
          const localMutationDiagnostic = effectiveStatus === 400 && !typedFailure
            ? diagnoseLocalMutation400(errText, locallyMutated, settings.key, currentSecrets)
            : null
          const message = localMutationDiagnostic ?? statusMessage
          if (internal.attemptFailureState) internal.attemptFailureState.error = typedFailure ?? undefined
          if (retryTransientInFetch && typedFailure?.retryable && isTransientFailureStatus(effectiveStatus) && transportRetry < maxTransportRetries) {
            transportRetry += 1
            const waitMs = computeProviderRetryBackoffMs({
              retryAfterMs: typedFailure.retryAfterMs,
              attempt: transportRetry,
              baseMs: retryBaseMs,
              maxBackoffMs: FAILURE_POLICY.transport.maxBackoffMs,
              maxRetryAfterMs: FAILURE_POLICY.transport.maxRetryAfterSleepMs,
              random: defaultRuntimeEnv().random,
            })
            recordAttempt({ outcome: 'retried', retried: true, costUsd: 0, http429: effectiveStatus === 429, retryWaitMs: waitMs })
            if (waitMs > 0) await runtime.sleep(waitMs, totalSignal)
            continue
          }
          if (retryTransientInFetch) recordAttempt({ outcome: 'error', costUsd: 0, http429: effectiveStatus === 429 })
          const error = JSON.stringify({ error: { message } })
          recordResponse?.(error)
          return new Response(error, { status: effectiveStatus, headers: { 'content-type': 'application/json' } })
        }
        if (peekGroupedReplay) { // in-stream `invalid_request_error` on a grouped tool replay -> one interleaved retry
          const peeked = await peekGroupedToolReplay(settings, outboundRaw, response, responseLimit)
          if (peeked.retryBody !== null) {
            clearFirstEventTimer(); outboundRaw = peeked.retryBody; noteGroupedToolReplayInterleaved(); continue
          }
          response = peeked.response
        }

        const hookCooldown2xx = runProviderResponseCooldownHooks({ endpoint: settings.endpoint, status: response.status, headers: response.headers })
        if (hookCooldown2xx && internal.attemptBurstCooldownState) internal.attemptBurstCooldownState.cooldown = hookCooldown2xx
        else if (hookCooldown2xx) {
          notifyProactiveBurstCooldown(profileId, response.status, hookCooldown2xx, runtime.wallNow(), options.onProfileFailure)
        }
        if (!response.body || !contentType.toLowerCase().includes('text/event-stream')) {
          clearFirstEventTimer()
          await response.body?.cancel()
          const dropErr = new ProviderFailureError(
            KOVO_MSG.notStreaming,
            { kind: 'stream_drop', emitted: false, retryable: true, hard: false, profileId },
          )
          if (internal.attemptFailureState) internal.attemptFailureState.error = dropErr
          throw dropErr
        }

        // Move O4: True pass-through TransformStream over sanitizeProviderStream.
        // Enforces per-chunk idleTimeoutMs + firstEventTimeoutMs while streaming chunks directly
        // to the consumer before EOF, and flushes usage + transcript idempotently in finalize()
        // on normal EOF, timeout, error, or mid-stream consumer cancel/abort.
        const usageAccumulator = new SseUsageAccumulator()
        const responseSignals = new SseResponseSignalTracker() // finish / refusal / empty classification
        const recordedParts: string[] = []
        const streamDecoder = new TextDecoder()
        const streamStartMs = runtime.monotonicNow()
        let idleTimer: HostTimer | undefined
        let finalized = false
        let errored = false
        let stalled: LlmStallPhase | null = null // the watchdog phase that stalled this attempt
        let ttftMs: number | undefined
        let streamAborted = false
        let sawErrorFrame = false
        let emittedAnyChunk = false
        let transformController: TransformStreamDefaultController<Uint8Array> | undefined

        const clearIdleTimer = () => {
          idleTimer?.dispose()
          idleTimer = undefined
        }

        const finalize = () => {
          if (finalized) return
          finalized = true
          clearFirstEventTimer()
          clearIdleTimer()
          deadline.dispose()
          totalSignal.removeEventListener('abort', onTotalAbort)
          if (options.streamTelemetry) {
            if (stalled) {
              options.streamTelemetry.recordStallAbort()
            } else if (!streamAborted && !errored && !sawErrorFrame) {
              options.streamTelemetry.recordCompletedTurn(
                Math.round(runtime.monotonicNow() - streamStartMs),
                candidatePolicy.slowTurnThresholdMs,
              )
            }
          }
          if (options.record) {
            const tail = streamDecoder.decode()
            if (tail) recordedParts.push(tail)
            if (recordedParts.length > 0) {
              try { recordResponse?.(recordedParts.join('')) } catch { /* recording must never throw */ }
            }
          }
          if (options.onUsage || emitTelemetry) {
            const usage = usageAccumulator.snapshot(settings.protocol)
            const reasoningTokens = usageAccumulator.reasoningSnapshot()
            const reportedCostUsd = usageAccumulator.reportedCostSnapshot()
            const deltaChars = usageAccumulator.streamedDeltaCharsSnapshot()
            const hasReportedUsage = usage.inputTokens > 0 || usage.outputTokens > 0
            const isAbortOrErrorPath = stalled || streamAborted || errored || sawErrorFrame

            let effectiveInputTokens = usage.inputTokens
            let effectiveOutputTokens = usage.outputTokens
            let effectiveCachedInputTokens = usage.cachedInputTokens
            let costUsd = 0
            let costEstimated = false
            let costSource: UsageCostSource = 'token_rates'

            if (reportedCostUsd !== undefined && (reportedCostUsd > 0 || !hasReportedUsage)) { // a reported $0 beside billed tokens is "no price", not free
              costUsd = reportedCostUsd
              costEstimated = false
              costSource = 'provider_reported'
            } else if (hasReportedUsage || reasoningTokens > 0) {
              costUsd = estimateUsageCostUsd(settings, usage)
              costEstimated = false
              costSource = 'token_rates'
            } else if (deltaChars > 0 || (isAbortOrErrorPath && emittedAnyChunk) || stalled || streamAborted) {
              // Mid-stream abort/stall/drop (or a stall/abort before any chunk) without a terminal usage frame:
              // estimate output from streamed deltas + input from the outbound request (served prefix cached), as an estimate.
              effectiveInputTokens = abortUsage.inputTokens // no usage frame: hasReportedUsage is false on this branch
              effectiveCachedInputTokens = abortUsage.cachedInputTokens
              effectiveOutputTokens = deltaChars > 0 ? Math.max(1, Math.ceil(deltaChars / LLM_CHARS_PER_TOKEN)) : 0
              costUsd = estimateUsageCostUsd(settings, { ...usage, ...abortUsage, outputTokens: effectiveOutputTokens })
              costEstimated = true
              costSource = 'abort_delta_estimate'
            }

            const shouldEmitUsage = hasReportedUsage || reportedCostUsd !== undefined || costEstimated
            if (shouldEmitUsage) {
              notifyUsageObserver(options.onUsage, {
                inputTokens: effectiveInputTokens,
                cachedInputTokens: effectiveCachedInputTokens,
                outputTokens: effectiveOutputTokens,
                ...(reasoningTokens > 0 ? { reasoningTokens } : {}),
                costUsd,
                ...(costEstimated ? { costEstimated: true } : {}),
                costSource,
                profileId,
              })
            }
            if (emitTelemetry) {
              const isStalled = stalled !== null
              const isAborted = !isStalled && streamAborted
              const isErrored = !isStalled && !isAborted && (errored || (sawErrorFrame && retryTransientInFetch))
              // A failed stream cut its tool JSON short itself: that is the drop, never a truncated model reply.
              const truncatedToolCalls = isErrored ? 0 : internal.argTracker?.allDiagnostics().length ?? 0
              const signals = responseSignals.snapshot()
              const notable = isStalled || truncatedToolCalls > 0 || isAborted || isErrored
                || (signals !== null && (signals.refused || signals.empty || signals.finish === 'length'))
              if (shouldEmitUsage || reasoningTokens > 0 || notable) {
                const outcome: ProviderUsageTelemetryOutcome = isStalled ? 'stalled' : isErrored ? 'error'
                  : truncatedToolCalls > 0 ? 'truncated' : isAborted ? 'aborted' : 'ok'
                recordAttempt({
                  inputTokens: effectiveInputTokens,
                  cachedInputTokens: effectiveCachedInputTokens, ...cacheWriteTelemetry(usage),
                  usageProvenance: costSource === 'abort_delta_estimate' ? 'estimated' : 'measured',
                  outputTokens: effectiveOutputTokens,
                  reasoningTokens,
                  costUsd,
                  outcome,
                  stalled: isStalled, ...(stalled ? { stallPhase: stalled } : {}), ...(ttftMs !== undefined ? { ttftMs } : {}),
                  truncatedToolCalls,
                  ...signals,
                })
              }
            }
          }
        }

        const failStream = (err: Error) => {
          if (errored) return
          errored = true
          try { transformController?.error(err) } catch { /* stream already closed/errored */ }
          finalize()
        }

        const armIdleTimer = () => {
          clearIdleTimer()
          if (finalized || errored || !Number.isFinite(idleTimeoutMs) || idleTimeoutMs <= 0) return
          idleTimer = runtime.schedule(idleTimeoutMs, () => {
            idleTimer = undefined
            const err = new ProviderFailureError(
              KOVO_MSG.idleTimeout,
              { kind: 'stall', emitted: emittedAnyChunk, retryable: true, hard: false, profileId },
            )
            if (internal.attemptFailureState) internal.attemptFailureState.error = err
            stalled = 'idle'
            failStream(err)
            if (!streamAbortController.signal.aborted) {
              streamAbortController.abort(err)
            }
          }, 'unref')
        }

        onFirstEventTimeout = err => {
          const typed = err instanceof ProviderFailureError ? err : firstEventTimeoutError()
          if (internal.attemptFailureState) internal.attemptFailureState.error = typed
          stalled = 'first_event'
          failStream(typed)
        }
        onTotalAbortHook = () => {
          const reason = totalSignal.reason
          const err = reason instanceof Error
            ? reason
            : new Error(typeof reason === 'string' && reason ? reason : 'The model stream was aborted.')
          if (isStallAbortReason(reason ?? err)) {
            const stallErr = err instanceof ProviderFailureError
              ? withProviderFailureContext(err, { emitted: emittedAnyChunk, profileId })
              : new ProviderFailureError(err.message, {
                  kind: 'stall',
                  emitted: emittedAnyChunk,
                  retryable: true,
                  hard: false,
                  profileId,
                  cause: err,
                })
            if (internal.attemptFailureState) internal.attemptFailureState.error = stallErr
            stalled = 'deadline'
            failStream(stallErr)
            return
          }
          streamAborted = true
          failStream(err)
        }

        const sanitized = sanitizeProviderStream(response.body, settings.key, settings.protocol, {
          secrets: getSecrets,
          responseLimit,
          onFirstChunk: () => { emittedAnyChunk = true },
          onFrame: data => {
            if (isSubstantiveStreamFrame(data)) {
              ttftMs ??= Math.round(runtime.monotonicNow() - attemptStartMs)
              clearFirstEventTimer(); armIdleTimer(); deadline.noteActiveStream()
              options.onStreamActivity?.()
            }
            usageAccumulator.feedData(data)
            responseSignals.feedData(data)
            internal.argTracker?.feedData(data)
            if (data && data !== '[DONE]') {
              if (isStreamErrorFrame(data)) {
                sawErrorFrame = true
                if (internal.attemptFailureState && !internal.attemptFailureState.error) {
                  const frameMsg =
                    typeof (data.error as { message?: unknown } | undefined)?.message === 'string'
                      ? (data.error as { message: string }).message
                      : typeof ((data.response as { error?: { message?: unknown } } | undefined)?.error?.message) === 'string'
                        ? (data.response as { error: { message: string } }).error.message
                        : KOVO_MSG.streamFailed
                  internal.attemptFailureState.error =
                    classifyProviderFailure(frameMsg, { emitted: emittedAnyChunk, profileId, ...structuredFrameFailure(data) })
                    ?? new ProviderFailureError(frameMsg, {
                      kind: 'stream_drop',
                      emitted: emittedAnyChunk,
                      retryable: true,
                      hard: false,
                      profileId,
                    })
                }
              }
            }
          },
        })

        const monitorTransformer: Transformer<Uint8Array, Uint8Array> & { cancel?: () => void } = {
          start(controller) {
            transformController = controller
            if (totalSignal.aborted) {
              onTotalAbortHook?.()
              return
            }
            if (firstEventController.signal.aborted) {
              const typed = firstEventTimeoutError()
              if (internal.attemptFailureState) internal.attemptFailureState.error = typed
              stalled = 'first_event'
              failStream(typed)
              return
            }
            if (firstEventTimer === undefined) armIdleTimer() // else armed by the first substantive frame
          },
          transform(chunk, controller) {
            emittedAnyChunk = true
            armIdleTimer()
            if (options.record) {
              const decoded = streamDecoder.decode(chunk, { stream: true })
              if (decoded) recordedParts.push(decoded)
            }
            controller.enqueue(chunk)
          },
          flush() {
            finalize()
          },
          cancel() {
            streamAborted = true
            finalize()
            if (!streamAbortController.signal.aborted) {
              streamAbortController.abort(new Error('The model stream consumer canceled.'))
            }
          },
        }
        const monitor = new TransformStream<Uint8Array, Uint8Array>(monitorTransformer as Transformer<Uint8Array, Uint8Array>)

        handoffToStream = true
        void sanitized.pipeTo(monitor.writable, { preventAbort: true }) // source errors become a typed drop via failStream
          .catch((pipeErr: unknown) => {
            if (!errored && !stalled && !streamAborted) {
              if (pipeErr instanceof StreamFault) { // local refusal: untyped, so never re-sent
                recordedParts.push('') // the HTTP exchange happened: record its status, body withheld
                return failStream(pipeErr)
              }
              const dropErr = pipeErr instanceof ProviderFailureError
                ? withProviderFailureContext(pipeErr, { emitted: emittedAnyChunk, profileId })
                : new ProviderFailureError(KOVO_MSG.streamDropped, {
                    kind: 'stream_drop',
                    emitted: emittedAnyChunk,
                    retryable: true,
                    hard: false,
                    profileId,
                    cause: pipeErr,
                  })
              if (internal.attemptFailureState) internal.attemptFailureState.error = dropErr
              failStream(dropErr)
              return
            }
            errored = true
          })
          .finally(() => finalize())

        return new Response(monitor.readable, {
          status: response.status,
          headers: { 'content-type': 'text/event-stream' },
        })
      } catch (error) {
        if (error instanceof EgressDeniedError && internal.attemptFailureState) internal.attemptFailureState.egressDenied = error
        // Fetch stalled/aborted before any response: no stream finalize will run, so record the prompt spend once here.
        if (awaitingResponse && (firstEventController.signal.aborted || totalSignal.aborted)) emitPreStreamAbortUsage()
        if (firstEventController.signal.aborted && !totalSignal.aborted) {
          const stallErr = firstEventController.signal.reason instanceof ProviderFailureError
            ? firstEventController.signal.reason
            : firstEventTimeoutError()
          if (internal.attemptFailureState) internal.attemptFailureState.error = stallErr
          options.streamTelemetry?.recordStallAbort()
          recordAttempt({ outcome: 'stalled', stalled: true, stallPhase: 'first_event', costUsd: 0 })
          throw stallErr
        }
        if (emitTelemetry || options.streamTelemetry) {
          const isStall = isStallAbortReason(totalSignal.aborted ? totalSignal.reason : error)
          if (isStall) options.streamTelemetry?.recordStallAbort()
          if (isStall) recordAttempt({ outcome: 'stalled', stalled: true, stallPhase: 'deadline', costUsd: 0 })
          else if (totalSignal.aborted) recordAttempt({ outcome: 'aborted', costUsd: 0 })
          else if (retryTransientInFetch) recordAttempt({ outcome: 'error', costUsd: 0 })
        }
        if (!totalSignal.aborted) {
          const classified = classifyProviderFailure(error, { emitted: false, profileId })
          if (classified) {
            if (internal.attemptFailureState) internal.attemptFailureState.error = classified
            throw classified
          }
        }
        throw error
      } finally {
        if (!handoffToStream) {
          clearFirstEventTimer()
          deadline.dispose()
          totalSignal.removeEventListener('abort', onTotalAbort)
        }
      }
    }
  }
  return send
}

/** The single host handed to `provider-core-stream.ts` / `provider-core-pool.ts` (see `ProviderCoreHost`). */
const providerCoreHost: ProviderCoreHost = Object.freeze({ makeFetch, classifyProviderFailure })
/**
 * `classifyProviderFailure` prefers the attempt's typed failure over re-reading the surfaced message, so a failed
 * 2xx stream keeps its typed kind (e.g. `stream_drop`) instead of untyped provider prose.
 */
function attemptAwareHost(): AttemptAwareHost {
  const attemptFailureState: AttemptFailureState = {}
  const host: ProviderCoreHost = {
    makeFetch: (s, sc, o, counter, id, internal) => makeFetch(s, sc, o, counter, id, { ...internal, attemptFailureState }),
    classifyProviderFailure: (error, opts) => classifyProviderFailure(attemptFailureState.error ?? error, opts),
  }
  const lastFailure = () => attemptFailureState.error ?? null
  return { host: Object.freeze(host), lastFailure, lastEgressDenial: () => attemptFailureState.egressDenied ?? null }
}
/** Bounded GET under the provider egress policy (local-lab off; loopback only if `isLocalModelEnvEnabled`): `/models` probes. */
export function providerEgressGet(url: string, headers: Record<string, string>, limits: { timeoutMs: number; maxResponseBytes: number }) {
  const policy = { ...limits, allowedLoopbackOnlyHosts: isLocalModelEnvEnabled() ? ['127.0.0.1', 'localhost'] : undefined }
  return EgressGateway.egressFetch(url, { method: 'GET', headers, redirect: 'error' }, policy)
}

export function provider(
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  testSeams: ProviderTestSeams = noProviderTestSeams,
) {
  const { host, lastFailure } = attemptAwareHost()
  return { ...providerWithHost(host, settings, scenario, options, testSeams), lastFailure }
}

export function providerPool(
  profiles: readonly ResolvedModelProfile[],
  scenario: string,
  options: ProviderOptions,
  testSeams: ProviderTestSeams = noProviderTestSeams,
) {
  return providerPoolWithHost(providerCoreHost, profiles, scenario, options, testSeams)
}

export async function testProvider(
  settings: ProviderConfig,
  record?: CallRecorder,
  testSeams: ProviderTestSeams = noProviderTestSeams,
): Promise<{ ok: true }> {
  return testProviderWithHost(attemptAwareHost(), settings, record, testSeams)
}

// Boundary -> runtime inversion: the Tier-3 Safety Judge opens its single tool-less `fast` stream through this port.
registerLlmJudgePort({
  classifyFailure: classifyProviderFailure,
  openFastStream: async (profiles, purpose, request, { runId, fetch, ...callbacks }) => {
    const { resolveProfilePoolForRole } = await import('./model-settings.ts') // lazy: model-settings value-imports this module
    const routed = resolveProfilePoolForRole('fast', profiles as readonly ResolvedModelProfile[])
    const options = providerOptionsFor(runId, 'fast', purpose, {
      ...callbacks,
      maxCalls: 1,
      maxTransportRetries: 0,
      thinkingLevel: 'off',
    })
    const { models, model } = providerPool(routed, purpose, options, fetch ? { fetch } : noProviderTestSeams)
    return models.stream(model, request)
  },
})
