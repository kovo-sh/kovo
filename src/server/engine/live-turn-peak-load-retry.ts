/**
 * The v9 turn's one same-profile retry of a peak-load rejection (429 / 529) or of a retryable error frame.
 *
 * The rejected attempt is not recorded on the run-shared circuit, so it neither demotes the profile for the failback hold
 * nor moves the turn to a cold sibling; only the retry's own failure does. The plan is the one the runtime `providerPool`
 * uses (`planPeakLoadRetry`).
 */
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { planPeakLoadRetry } from '../runtime/llm/model-pool.ts'
import { hiddenText, hideSecrets, type RunEventWriter } from '../core/redact/hidden-text.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { ProviderFailureError } from '../runtime/llm/provider-core-errors.ts'
import type { Run } from '../store.ts'
import type { StallCreditedRunTimeHorizon } from './coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from './engine-contracts.ts'

export interface PeakLoadRetryInput {
  readonly storage: RunEventWriter
  readonly runtime: HostRuntime
  readonly run: Run
  readonly signal: AbortSignal
  readonly horizon: StallCreditedRunTimeHorizon
  readonly req: Option7TurnRequest
  readonly profileId: string
  readonly secrets: readonly NamedSecret[]
  /** The attempt's typed failure when it produced no output, else `null`. */
  readonly rejection: ProviderFailureError | null
  /** The provider answered with a stream before the attempt failed. */
  readonly streamAccepted: boolean
  /** Attempts this turn already sent to the profile before the rejected one. */
  readonly attempt: number
  /** Peak-load retries this turn already spent on any profile. */
  readonly spentRetries: number
  /** The caller's re-send budget; absent: one per turn, like a multi-profile `providerPool` call. */
  readonly maxTransportRetries?: number
}

/** The error codes of a failure, for run events: the provider's own `code` / `type`, and the socket's under `cause`. */
export function providerErrorFields(
  failure: ProviderFailureError | null | undefined,
  secrets: readonly NamedSecret[],
): {
  readonly providerErrorCode?: string
  readonly providerErrorType?: string
  readonly errorCauseCode?: string
} {
  const { errorFrame, errorCauseCode } = failure ?? {}
  const { code, type } = errorFrame ?? { code: null, type: null }
  return {
    ...(code === null ? {} : { providerErrorCode: redact(code, secrets) }),
    ...(type === null ? {} : { providerErrorType: redact(type, secrets) }),
    ...(errorCauseCode === undefined ? {} : { errorCauseCode: redact(errorCauseCode, secrets) }),
  }
}

/**
 * Wait for the retry and return the milliseconds waited, or `null` when the rejection earns none (the caller records the
 * failure and fails over). An abort ends the wait early: the caller re-checks its run limits before sending again.
 */
export async function awaitPeakLoadRetry(input: PeakLoadRetryInput): Promise<number | null> {
  const { rejection, req, profileId, runtime } = input
  if (rejection === null) return null
  const waitMs = planPeakLoadRetry(rejection, {
    streamAccepted: input.streamAccepted,
    attempt: input.attempt,
    transientAttempts: input.spentRetries,
    maxTransportRetries: input.maxTransportRetries ?? 1,
    random: defaultRuntimeEnv().random,
  })
  if (waitMs === null || waitMs >= input.horizon.remainingMs()) return null
  const profile = hideSecrets(profileId, [])
  const asset = hideSecrets(req.asset.assetId, [])
  try {
    input.storage.event(
      input.run.id,
      'v9.option7.provider_peak_load_retry',
      hiddenText`Option 7 v9 retrying ${profile} once in ${waitMs}ms on ${asset} turn ${req.turn}.`,
      {
        assetId: req.asset.assetId,
        turn: req.turn,
        profileId,
        failureKind: rejection.kind,
        status: rejection.status ?? null,
        ...providerErrorFields(rejection, input.secrets),
        retryAfterMs: rejection.retryAfterMs ?? null,
        waitMs,
      },
    )
  } catch {
    /* telemetry is additive */
  }
  const startedAtMs = runtime.monotonicNow()
  const signal = AbortSignal.any(req.signal ? [input.signal, req.signal] : [input.signal])
  try {
    await runtime.sleep(waitMs, signal)
  } catch (err) {
    if (!signal.aborted) throw err
  }
  return Math.round(runtime.monotonicNow() - startedAtMs)
}
