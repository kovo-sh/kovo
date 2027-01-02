/**
 * Provider wire transport: `makeFetch`, one attempt over the egress gateway, watchdog-timed and redacted.
 */
import { isPrivacySwitchOn } from '../../../domain/env-switch.ts'
import { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import { type HostTimer, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { isErr } from '../../core/fx/result.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import type { LlmStallPhase } from '../../core/ports/llm-telemetry.ts'
import type { NamedSecret } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { resolveStatusFailureRule } from './failure-policy.ts'
import { chargeOfStream, estimatedOrigin, neverConnected } from './provider-attempt-charge.ts'
import {
  ProviderFailureError,
  diagnoseLocalMutation400,
  extractConciseProviderErrorDetail,
  failureFromFrame,
  isQuotaResponseBody,
  KOVO_PROVIDER_FAILURE_MESSAGES as KOVO_MSG,
  notifyUsageObserver,
  parseRetryAfterMs,
  withProviderFailureContext,
} from './provider-core-errors.ts'
import { wirePartsOf } from './counted-input.ts'
import {
  cacheWriteTelemetry,
  costTelemetry,
  createTelemetryEmitter,
  defaultMaxRequestBytes,
  estimateAbortUsage,
  estimateUsageCostUsd,
  isStallAbortReason,
  maxCallCostUsd,
  maxRequestBytesCeiling,
  requestedOutputTokens,
  resolveProviderEndpoint,
  resolveProviderTimeouts,
  settleAttemptUsage,
  type MakeFetchInternalOptions,
  type ProviderConfig,
  type ProviderOptions,
} from './provider-core-options.ts'
import { readProviderErrorBody, unreadableErrorBodyFailure } from './provider-error-body.ts'
import { classifyProviderFailure, knownProviderFailure } from './provider-failure-classifier.ts'
import { providerKeyHeader } from './provider-key-header.ts'
import { attributeOpenRouterUpstream, noHostLeft, withProviderRouting } from './provider-routing.ts'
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
import { createProviderStreamDeadline } from './provider-stream-deadline.ts'
import { classifyStreamEnd, isDoneSentinel } from './provider-stream-end.ts'
import {
  SseResponseSignalTracker,
  sseFrameProgress,
  type StreamFault,
} from './provider-stream-inbound.ts'
import { runProviderResponseCooldownHooks } from './provider-transport-hooks.ts'
import {
  prepareOutboundPayload,
  type OutboundWire,
  withInterleavedToolReplay,
  withoutRejectedKnob,
} from './provider-wire-capabilities.ts'
import { providerWireFetch } from './provider-wire-fetch.ts'
import { peekGroupedToolReplay } from './responses-grouped-tool-replay.ts'
import type { ProviderUsageTelemetryOutcome } from './token-telemetry.ts'

/**
 * The `fetch` of one provider attempt: credential stamping, outbound scrubbing, egress policy, stream watchdogs, usage
 * and telemetry. It sends the turn once (re-sent only to adapt a request knob the provider rejected); retries, failover
 * and the logical call budget belong to `providerPool`.
 */
export function makeFetch(
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  internal: MakeFetchInternalOptions,
): typeof fetch {
  const runtime = options.runtime ?? liveHostRuntime
  const { model, protocol } = settings
  /** The profile a failure, a charge and telemetry belong to; an endpoint without one names none. */
  const ofProfile = settings.id ? { profileId: settings.id } : {}
  const { attempt, argTracker, candidatePolicy, route } = internal
  const emitTelemetry = createTelemetryEmitter(options, {
    ...ofProfile,
    ...(settings.name ? { providerName: settings.name } : {}),
    ...(settings.model ? { model: settings.model } : {}),
    ...(internal.affinity.sessionId ? { workerId: internal.affinity.sessionId } : {}), // attested call session key
  })
  const endpoint = resolveProviderEndpoint(settings)
  const maxRequestBytes = Math.max(
    64 * 1024,
    Math.min(maxRequestBytesCeiling, options.maxRequestBytes ?? defaultMaxRequestBytes),
  )
  const {
    firstEventMs: firstEventTimeoutMs,
    idleMs: idleTimeoutMs,
    totalMs: totalTimeoutMs,
  } = resolveProviderTimeouts(options.timeouts, candidatePolicy)
  const responseLimit = options.responseLimit ?? defaultStreamResponseLimit
  const getSecrets = (): readonly NamedSecret[] => resolveSecretSource(options.secrets)
  /** Emit one attempt's telemetry and mark the attempt recorded (no-op without a telemetry sink). */
  const recordAttempt = (event: Parameters<NonNullable<typeof emitTelemetry>>[0]): void => {
    if (!emitTelemetry) return
    // The permit wait belongs to the attempt, so only its first record carries it.
    emitTelemetry(attempt.telemetryRecorded ? event : { ...attempt.permit, ...event })
    attempt.telemetryRecorded = true
  }

  const wireFetch = providerWireFetch(options, internal.testSeams, totalTimeoutMs)
  const hold = attempt.budget?.hold

  /** Size the hold to the exact body about to be sent; one the budget no longer covers is never sent. */
  const holdExactly = (wire: OutboundWire): void => {
    if (!attempt.budget) return
    const outputTokens = requestedOutputTokens(wire.payload, candidatePolicy.contextWindow)
    const { listed, input } = attempt.budget
    const inputTokens = input.mostSent(
      wirePartsOf(settings, wire.payload, Buffer.byteLength(wire.body, 'utf8')),
    )
    const most = maxCallCostUsd(settings, inputTokens, outputTokens, listed)
    const held = attempt.budget.hold.resize(most)
    if (!isErr(held)) return
    attempt.overBudget = held.error
    throw new Error(held.error.message) // ends `fetch`; the caller reads the refusal off the attempt
  }

  /** Later calls count on the provider's count of a finished call, unless it was charged for more than it counted. */
  const noteCounted = ({ usage, reported }: ReturnType<typeof settleAttemptUsage>): void => {
    const { inputTokens, outputTokens, costUsd, costEstimated } = usage
    if (!attempt.budget || !reported || costEstimated) return
    const { listed, input } = attempt.budget
    const most = maxCallCostUsd(settings, inputTokens, outputTokens, listed)
    if (costUsd <= most * (1 + Number.EPSILON * 8)) input.countedAs(usage)
  }

  /** One interleaved grouped tool replay (`GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER`); never counted as a call. */
  const noteGroupedToolReplayInterleaved = (): void =>
    emitTelemetry?.({ groupedToolReplayInterleaved: 1, countCall: false })

  /** Recorded on the attempt before it is thrown: the SDK above `fetch` rethrows any error as its own connection error. */
  const assertRequestSize = (body: string): void => {
    if (Buffer.byteLength(body) <= maxRequestBytes) return
    const failure = new ProviderFailureError(KOVO_MSG.requestSizeLimit, {
      kind: 'request_size_limit',
      ...ofProfile,
    })
    attempt.failure = failure
    throw failure
  }

  const send: typeof fetch = async (input, init) => {
    const request = new Request(input, init)
    const actual = new URL(request.url)
    const beta = settings.protocol === 'messages' && actual.search === '?beta=true'
    if (beta) actual.search = ''
    if (actual.href !== endpoint || request.method !== 'POST')
      throw new Error('Unexpected model endpoint.')
    if (
      isPrivacySwitchOn(defaultRuntimeEnv().env.KOVO_OFFLINE) &&
      actual.hostname !== '127.0.0.1' &&
      actual.hostname !== 'localhost'
    ) {
      throw new Error('Offline mode requires a loopback model fixture endpoint.')
    }
    if (route.kind === 'refused') {
      attempt.failure = route.failure
      throw route.failure
    }
    const headers = new Headers(request.headers)
    // R2-H-2: Explicitly strip incoming auth headers and stamp solely from this candidate profile's `settings.key`.
    headers.delete('authorization')
    headers.delete('x-api-key')
    headers.delete('api-key')
    const endpointOrigin = new URL(endpoint).origin
    const keyHeader = providerKeyHeader({
      endpoint,
      protocol: settings.protocol,
      key: settings.key,
    })
    headers.set(keyHeader.name, keyHeader.value)
    applySessionAffinityHeaders(headers, internal.affinity) // hooks already ran once in `makeCallContext`

    const raw = await request.text()
    assertRequestSize(raw)
    const payload = JSON.parse(raw) as Record<string, unknown>
    // R3-H-10 / H-8: Scrub live registered/rotated secrets EXCLUSIVELY from content-bearing leaves.
    const currentSecrets = getSecrets()
    const scrubbedPayload = scrubOutboundProviderRequest(payload, settings.key, currentSecrets)
    const integrityViolation = verifyOutboundProviderRequestIntegrity(payload, scrubbedPayload)
    if (integrityViolation) {
      throw new Error(
        `Local provider request integrity check failed: protected protocol field "${integrityViolation}" was corrupted before egress.`,
      )
    }
    const locallyMutated = scrubbedPayload !== payload
    const routed = withProviderRouting(route, scrubbedPayload)
    let wire = prepareOutboundPayload(settings, { raw, payload }, routed)
    if (wire.groupedReplay === 'interleaved') noteGroupedToolReplayInterleaved()
    if (wire.body !== raw) assertRequestSize(wire.body)
    // Prompt spend of an attempt aborted before a usage frame; the session's served prefix bills at the cached rate.
    const abortUsage = estimateAbortUsage(
      Buffer.byteLength(wire.body, 'utf8'),
      options.estimatedCachedInputTokens,
    )
    /** Charges that estimate to the run, and returns it for the attempt's telemetry. */
    const emitPreStreamAbortUsage = () => {
      const costUsd = estimateUsageCostUsd(settings, abortUsage)
      const costSource = 'abort_delta_estimate' as const
      const { inputTokens: tokens, cachedInputTokens } = abortUsage
      const origin = estimatedOrigin(cachedInputTokens)
      hold?.settle({ kind: 'unknown', usd: costUsd, tokens, origin })
      notifyUsageObserver(options.onUsage, {
        ...abortUsage,
        costUsd,
        costEstimated: true,
        costSource,
        ...ofProfile,
      })
      return { ...abortUsage, usageProvenance: 'estimated' as const, costUsd, costSource }
    }
    const targetUrl = beta ? endpoint + '?beta=true' : endpoint

    for (;;) {
      argTracker.reset()
      const attemptStartMs = runtime.monotonicNow() // TTFT origin: request send, not response headers
      attempt.telemetryRecorded = false
      attempt.failure = attempt.egressDenied = null
      const deadline = createProviderStreamDeadline(totalTimeoutMs, attemptStartMs, runtime) // extends once streaming
      const totalSignal = AbortSignal.any([
        request.signal,
        deadline.signal,
        ...(options.signal ? [options.signal] : []),
      ])
      const firstEventController = new AbortController()
      const streamAbortController = new AbortController()
      const firstEventTimeoutError = () =>
        new ProviderFailureError(KOVO_MSG.firstEventTimeout, {
          kind: 'stall',
          emitted: false,
          retryable: true,
          hard: false,
          ...ofProfile,
        })
      let firstEventCleared = false
      let firstEventTimer: HostTimer | undefined
      let onFirstEventTimeout: ((err: ProviderFailureError) => void) | undefined
      let onTotalAbortHook: (() => void) | undefined
      const clearFirstEventTimer = () => {
        if (firstEventCleared) return
        firstEventCleared = true
        firstEventTimer?.dispose()
        firstEventTimer = undefined
      }
      if (Number.isFinite(firstEventTimeoutMs) && firstEventTimeoutMs > 0) {
        firstEventTimer = runtime.schedule(
          firstEventTimeoutMs,
          () => {
            if (!firstEventCleared) {
              const err = firstEventTimeoutError()
              onFirstEventTimeout?.(err)
              firstEventController.abort(err)
            }
          },
          'unref',
        )
      }
      const onTotalAbort = () => {
        clearFirstEventTimer()
        onTotalAbortHook?.()
      }
      totalSignal.addEventListener('abort', onTotalAbort, { once: true })
      // Enforce firstEventTimeoutMs until the first non-idle frame (`sseFrameProgress`): `response.created` /
      // keepalives never disarm it; once output flows only the idle timer runs, so healthy streams never abort mid-body.
      const fetchSignal = AbortSignal.any([
        totalSignal,
        firstEventController.signal,
        streamAbortController.signal,
      ])
      let handoffToStream = false
      let awaitingResponse = true
      /** The provider answered with an error status: it charges nothing for it. */
      let answeredError = false

      try {
        holdExactly(wire)
        hold?.sent()
        let response = await wireFetch(targetUrl, {
          method: 'POST',
          headers,
          body: wire.body,
          redirect: 'error',
          signal: fetchSignal,
        })
        awaitingResponse = false

        const contentType = response.headers.get('content-type') ?? 'application/json'
        const recordResponse =
          options.record &&
          ((body: string) => {
            const recordSecrets = getSecrets()
            options.record!({
              scenario,
              endpoint: redactProviderText(new URL(endpoint).pathname, settings.key, recordSecrets),
              request: sanitizeProviderValue(
                scrubbedPayload,
                settings.key,
                undefined,
                recordSecrets,
              ) as Record<string, unknown>,
              status: response.status,
              contentType: redactProviderText(contentType, settings.key, recordSecrets),
              body,
            })
          })

        if (!response.ok) {
          answeredError = true
          clearFirstEventTimer()
          const errorBody = await readProviderErrorBody(response)
          if (errorBody.kind === 'unreadable' && totalSignal.aborted) throw errorBody.cause
          const errText = errorBody.kind === 'read' ? errorBody.text : ''
          // Self-bounding: a rejected knob is dropped, a rejected effort value replaced at most twice before that.
          const strippedWire = withoutRejectedKnob(settings, wire, response.status, errText, a =>
            options.onReasoningAdaptation?.({ ...a, model, protocol }),
          )
          if (strippedWire !== null) {
            wire = strippedWire
            continue
          }
          const hookCooldown429 =
            response.status === 429
              ? runProviderResponseCooldownHooks({
                  endpoint: settings.endpoint,
                  status: response.status,
                  headers: response.headers,
                })
              : null
          const retryAfterMs =
            parseRetryAfterMs(response.headers.get('retry-after'), runtime.wallNow()) ??
            hookCooldown429?.cooldownMs
          if (errorBody.kind === 'unreadable') {
            const context = {
              emitted: false,
              ...ofProfile,
              ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
            }
            const dropErr = unreadableErrorBodyFailure(response.status, errorBody.cause, context)
            if (dropErr) throw dropErr
          }
          const effectiveStatus =
            response.status === 429 && isQuotaResponseBody(errText) ? 402 : response.status
          const detail400 =
            effectiveStatus === 400
              ? extractConciseProviderErrorDetail(errText, settings.key, currentSecrets)
              : ''
          const statusMessage =
            resolveStatusFailureRule(effectiveStatus)?.message ??
            (detail400
              ? `The model provider returned HTTP 400: ${detail400}`
              : `The model provider returned HTTP ${effectiveStatus}.`)
          // The provider's structured body types the failure first (e.g. `context_length_exceeded`); only an untyped 400
          // after local scrubbing is diagnosed as a local request mutation, so the diagnostic never erases a wire code.
          const explained =
            noHostLeft(route, effectiveStatus) ??
            knownProviderFailure(settings.endpoint, effectiveStatus)
          const typedFailure = classifyProviderFailure(explained ?? statusMessage, {
            status: effectiveStatus,
            ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
            emitted: false,
            ...ofProfile,
            body: errText,
          })
          const localMutationDiagnostic =
            effectiveStatus === 400 && !typedFailure
              ? diagnoseLocalMutation400(errText, locallyMutated, settings.key, currentSecrets)
              : null
          const message = explained?.message ?? localMutationDiagnostic ?? statusMessage
          attempt.failure = typedFailure
          const error = JSON.stringify({ error: { message } })
          hold?.settle({ kind: 'not_charged' })
          recordResponse?.(error)
          return new Response(error, {
            status: effectiveStatus,
            headers: { 'content-type': 'application/json' },
          })
        }
        if (wire.groupedReplay === 'unproven') {
          // in-stream `invalid_request_error` on a grouped tool replay -> one interleaved retry
          const peeked = await peekGroupedToolReplay(response, responseLimit)
          if (peeked.rejected) {
            clearFirstEventTimer()
            wire = withInterleavedToolReplay(settings, wire)
            noteGroupedToolReplayInterleaved()
            continue
          }
          response = peeked.response
        }

        const hookCooldown2xx = runProviderResponseCooldownHooks({
          endpoint: settings.endpoint,
          status: response.status,
          headers: response.headers,
        })
        if (hookCooldown2xx) attempt.burstCooldown = hookCooldown2xx
        if (!response.body || !contentType.toLowerCase().includes('text/event-stream')) {
          clearFirstEventTimer()
          await response.body?.cancel()
          const dropErr = new ProviderFailureError(KOVO_MSG.notStreaming, {
            kind: 'stream_drop',
            emitted: false,
            retryable: true,
            hard: false,
            ...ofProfile,
          })
          attempt.failure = dropErr
          throw dropErr
        }

        attempt.streamAccepted = true

        // Move O4: True pass-through TransformStream over sanitizeProviderStream.
        // Enforces per-chunk idleTimeoutMs + firstEventTimeoutMs while streaming chunks directly to the consumer before
        // EOF; finalize() flushes usage + transcript once, on normal EOF, timeout, error, or consumer cancel/abort.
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
        let sawDone = false
        let transformController: TransformStreamDefaultController<Uint8Array> | undefined

        const streamEnd = () =>
          classifyStreamEnd({ signals: responseSignals.snapshot(), sawDone, sawErrorFrame })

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
              try {
                recordResponse?.(recordedParts.join(''))
              } catch {
                /* recording must never throw */
              }
            }
          }
          if (options.onUsage || emitTelemetry || hold) {
            const failed = stalled !== null || streamAborted || errored || sawErrorFrame
            const settlement = settleAttemptUsage(settings, usageAccumulator, abortUsage, failed)
            const { usage, reported } = settlement
            const refusedUnserved = sawErrorFrame && !attempt.outputStarted
            if (!failed) noteCounted(settlement)
            hold?.settle(chargeOfStream(settlement, { failed, refusedUnserved }))
            if (reported) notifyUsageObserver(options.onUsage, { ...usage, ...ofProfile })
            if (emitTelemetry) {
              const isStalled = stalled !== null
              const isAborted = !isStalled && streamAborted
              const isErrored = !isStalled && !isAborted && (errored || sawErrorFrame)
              // A failed stream cut its tool JSON short itself: that is the drop, never a truncated model reply.
              const truncatedToolCalls = isErrored ? 0 : argTracker.allDiagnostics().length
              const end = streamEnd()
              const signals = end.kind === 'finished' ? end.signals : null
              const notable =
                isStalled ||
                truncatedToolCalls > 0 ||
                isAborted ||
                errored || // an unbilled error frame: the pool records it
                (signals !== null &&
                  (signals.refused || signals.empty || signals.finish === 'length'))
              if (reported || usage.reasoningTokens || notable) {
                const outcome: ProviderUsageTelemetryOutcome = isStalled
                  ? 'stalled'
                  : isErrored
                    ? 'error'
                    : truncatedToolCalls > 0
                      ? 'truncated'
                      : isAborted
                        ? 'aborted'
                        : 'ok'
                recordAttempt({
                  inputTokens: usage.inputTokens,
                  cachedInputTokens: usage.cachedInputTokens,
                  ...cacheWriteTelemetry(usageAccumulator.snapshot(settings.protocol)),
                  usageProvenance: usage.costEstimated ? 'estimated' : 'measured',
                  outputTokens: usage.outputTokens,
                  reasoningTokens: usage.reasoningTokens ?? 0,
                  ...costTelemetry(usage),
                  outcome,
                  stalled: isStalled,
                  ...(stalled ? { stallPhase: stalled } : {}),
                  ...(ttftMs !== undefined ? { ttftMs } : {}),
                  truncatedToolCalls,
                  ...signals,
                })
                const id = failed ? null : usageAccumulator.responseIdSnapshot()
                const lookup = [endpointOrigin, settings.key, id, wireFetch] as const
                void attributeOpenRouterUpstream(lookup, usage, event => {
                  recordAttempt(event)
                  hold?.servedBy(event.upstreamProvider)
                })
              }
            }
          }
        }

        const failStream = (err: Error) => {
          if (errored) return
          errored = true
          try {
            transformController?.error(err)
          } catch {
            /* stream already closed/errored */
          }
          finalize()
        }

        const armIdleTimer = () => {
          clearIdleTimer()
          if (finalized || errored || !Number.isFinite(idleTimeoutMs) || idleTimeoutMs <= 0) return
          idleTimer = runtime.schedule(
            idleTimeoutMs,
            () => {
              idleTimer = undefined
              const err = new ProviderFailureError(KOVO_MSG.idleTimeout, {
                kind: 'stall',
                emitted: attempt.outputStarted,
                retryable: true,
                hard: false,
                ...ofProfile,
              })
              attempt.failure = err
              stalled = 'idle'
              failStream(err)
              if (!streamAbortController.signal.aborted) {
                streamAbortController.abort(err)
              }
            },
            'unref',
          )
        }

        onFirstEventTimeout = err => {
          attempt.failure = err
          stalled = 'first_event'
          failStream(err)
        }
        onTotalAbortHook = () => {
          const reason = totalSignal.reason
          const err =
            reason instanceof Error
              ? reason
              : new Error(
                  typeof reason === 'string' && reason ? reason : 'The model stream was aborted.',
                )
          if (isStallAbortReason(reason ?? err)) {
            const stallErr =
              err instanceof ProviderFailureError
                ? withProviderFailureContext(err, { emitted: attempt.outputStarted, ...ofProfile })
                : new ProviderFailureError(err.message, {
                    kind: 'stall',
                    emitted: attempt.outputStarted,
                    retryable: true,
                    hard: false,
                    ...ofProfile,
                    cause: err,
                  })
            attempt.failure = stallErr
            stalled = 'deadline'
            failStream(stallErr)
            return
          }
          streamAborted = true
          failStream(err)
        }

        let fault: StreamFault | null = null
        const sanitized = sanitizeProviderStream(response.body, settings.key, settings.protocol, {
          secrets: getSecrets,
          responseLimit,
          onFault: refused => {
            fault = refused
          },
          onFrame: data => {
            sawDone ||= isDoneSentinel(data)
            const progress = sseFrameProgress(data)
            if (progress !== 'idle') {
              if (progress === 'output') attempt.outputStarted = true
              ttftMs ??= Math.round(runtime.monotonicNow() - attemptStartMs)
              clearFirstEventTimer()
              armIdleTimer()
              deadline.noteActiveStream()
              options.onStreamActivity?.()
            }
            usageAccumulator.feedData(data)
            responseSignals.feedData(data)
            argTracker.feedData(data)
            if (progress === 'error' && data !== '[DONE]') {
              sawErrorFrame = true
              attempt.failure ??= failureFromFrame(data, {
                emitted: attempt.outputStarted,
                ...ofProfile,
              })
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
              attempt.failure = typed
              stalled = 'first_event'
              failStream(typed)
              return
            }
            if (firstEventTimer === undefined) armIdleTimer() // else armed by the first non-idle frame
          },
          transform(chunk, controller) {
            armIdleTimer()
            if (options.record) {
              const decoded = streamDecoder.decode(chunk, { stream: true })
              if (decoded) recordedParts.push(decoded)
            }
            controller.enqueue(chunk)
          },
          flush() {
            const end = streamEnd()
            switch (end.kind) {
              case 'finished':
              case 'done_sentinel':
              case 'error_frame':
                finalize()
                return
              case 'eof_without_finish': {
                if (errored) return // a watchdog or abort already failed the stream
                const dropErr = new ProviderFailureError(KOVO_MSG.streamDropped, {
                  kind: 'stream_drop',
                  emitted: attempt.outputStarted,
                  retryable: true,
                  hard: false,
                  ...ofProfile,
                })
                attempt.failure = dropErr
                failStream(dropErr)
                return
              }
              default:
                assertNever(end, 'Unknown provider stream end')
            }
          },
          cancel() {
            streamAborted = true
            finalize()
            if (!streamAbortController.signal.aborted) {
              streamAbortController.abort(new Error('The model stream consumer canceled.'))
            }
          },
        }
        const monitor = new TransformStream<Uint8Array, Uint8Array>(
          monitorTransformer as Transformer<Uint8Array, Uint8Array>,
        )

        handoffToStream = true
        void sanitized
          .pipeTo(monitor.writable, { preventAbort: true }) // source errors become a typed drop via failStream
          .catch((pipeErr: unknown) => {
            if (!errored && !stalled && !streamAborted) {
              if (fault !== null) {
                // local refusal: no provider failure, so never re-sent
                recordedParts.push('') // the HTTP exchange happened: record its status, body withheld
                return failStream(new Error(fault.message))
              }
              const dropErr =
                pipeErr instanceof ProviderFailureError
                  ? withProviderFailureContext(pipeErr, {
                      emitted: attempt.outputStarted,
                      ...ofProfile,
                    })
                  : new ProviderFailureError(KOVO_MSG.streamDropped, {
                      kind: 'stream_drop',
                      emitted: attempt.outputStarted,
                      retryable: true,
                      hard: false,
                      ...ofProfile,
                      cause: pipeErr,
                    })
              attempt.failure = dropErr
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
        if (error instanceof EgressDeniedError)
          attempt.egressDenied = { code: error.code, reason: error.message }
        // Fetch stalled/aborted before any response: no stream finalize will run, so record the prompt spend once here.
        const isCutOff = firstEventController.signal.aborted || totalSignal.aborted
        const spent = awaitingResponse && isCutOff ? emitPreStreamAbortUsage() : { costUsd: 0 }
        const uncharged = answeredError || attempt.overBudget || neverConnected(error)
        hold?.settle(
          uncharged
            ? { kind: 'not_charged' }
            : { kind: 'unknown', usd: 0, tokens: 0, origin: estimatedOrigin(0) },
        )
        if (firstEventController.signal.aborted && !totalSignal.aborted) {
          const stallErr =
            firstEventController.signal.reason instanceof ProviderFailureError
              ? firstEventController.signal.reason
              : firstEventTimeoutError()
          attempt.failure = stallErr
          options.streamTelemetry?.recordStallAbort()
          recordAttempt({
            outcome: 'stalled',
            stalled: true,
            stallPhase: 'first_event',
            ...spent,
          })
          throw stallErr
        }
        if (emitTelemetry || options.streamTelemetry) {
          const isStall = isStallAbortReason(totalSignal.aborted ? totalSignal.reason : error)
          if (isStall) options.streamTelemetry?.recordStallAbort()
          if (isStall)
            recordAttempt({ outcome: 'stalled', stalled: true, stallPhase: 'deadline', ...spent })
          else if (totalSignal.aborted) recordAttempt({ outcome: 'aborted', ...spent })
        }
        if (!totalSignal.aborted) {
          const classified = classifyProviderFailure(error, { emitted: false, ...ofProfile })
          if (classified) {
            attempt.failure = classified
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
