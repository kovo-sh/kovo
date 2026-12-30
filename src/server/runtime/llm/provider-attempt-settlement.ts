/**
 * Settlement of one `openProfileStream` attempt, shared by both loops that drain one (the runtime `providerPool` and the
 * v9 turn driver): what the attempt failed with, what its AIMD governor learns, and its health / telemetry callbacks.
 * Routing, circuits and backoff stay with the caller.
 */
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { withProviderFailureContext, type ProviderFailureError } from './provider-core-errors.ts'
import {
  notifyProactiveBurstCooldown,
  type createTelemetryEmitter,
  type ProviderAttemptState,
  type ProviderOptions,
} from './provider-core-options.ts'
import type { OpenProfileStream } from './provider-core-stream.ts'
import { classifyProviderFailure } from './provider-failure-classifier.ts'

/**
 * The typed failure of an attempt that ended in `error`: the transport's own typing first, else the classified error
 * (`null` = not a provider failure). Provider back-pressure shrinks the profile's in-flight limit.
 */
export function settleFailedAttempt(
  { attempt, governor }: OpenProfileStream,
  error: unknown,
  context: { readonly emitted: boolean; readonly profileId: string },
): ProviderFailureError | null {
  const typed = attempt.failure
    ? withProviderFailureContext(attempt.failure, context)
    : classifyProviderFailure(error, context)
  if (typed?.status === 429 || typed?.kind === 'rate_limited') governor.noteThrottle('http_429')
  return typed
}

/**
 * Report a served attempt. One whose headers declared the burst exhausted cools its profile instead of closing it:
 * returns that wall-clock cooldown expiry, else `undefined`.
 */
export function settleServedAttempt(
  { attempt, governor }: OpenProfileStream,
  profileId: string,
  options: Pick<ProviderOptions, 'runtime' | 'onProfileSuccess' | 'onProfileFailure'>,
): number | undefined {
  if (!attempt.burstCooldown) {
    governor.noteSuccess()
    options.onProfileSuccess?.(profileId)
    return undefined
  }
  governor.noteThrottle('burst_cooldown')
  const nowMs = (options.runtime ?? liveHostRuntime).wallNow()
  return notifyProactiveBurstCooldown(
    profileId,
    200,
    attempt.burstCooldown,
    nowMs,
    options.onProfileFailure,
  )
}

/** Telemetry of a failed attempt (`waitMs` = the planned backoff before the next one, `null` when none). */
export function recordAttemptFailure(
  emitTelemetry: ReturnType<typeof createTelemetryEmitter>,
  candidate: { readonly id: string; readonly name: string; readonly model: string },
  attempt: ProviderAttemptState,
  typed: ProviderFailureError | null,
  continues: boolean,
  waitMs: number | null,
): void {
  if (!emitTelemetry) return
  const maxEventLoopDelayMs = attempt.loopDelay.maxMs()
  const event = {
    ...(attempt.telemetryRecorded ? {} : attempt.permit),
    profileId: candidate.id,
    providerName: candidate.name,
    model: candidate.model,
    costUsd: 0,
    http429: typed?.status === 429,
    retryWaitMs: waitMs ?? 0,
    ...(typed?.errorCauseCode === undefined ? {} : { errorCauseCode: typed.errorCauseCode }),
    ...(maxEventLoopDelayMs === null ? {} : { maxEventLoopDelayMs }),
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
