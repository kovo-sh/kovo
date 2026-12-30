/**
 * What stands beside a provider attempt of a v9 live turn (`live-turn-driver.ts`): the circuit's reading of its failure,
 * the backoff before a lone profile is sent the turn again, and the origins its cassette recorder may name.
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { isRetryableErrorFrame } from '../runtime/llm/failure-policy.ts'
import type { ProviderCircuitFailureKind } from '../runtime/llm/provider-circuit.ts'
import { defaultTransportRetryBaseMs } from '../runtime/llm/provider-core-options.ts'
import type { ProviderFailureError } from '../runtime/llm/provider.ts'
import { computeProviderRetryBackoffMs } from '../runtime/llm/retry-backoff.ts'
import type { Option7TurnRequest } from './engine-contracts.ts'
import type { V9TurnDriverDeps } from './live-turn-driver-deps.ts'

export function toCircuitFailureKind(
  typed: ProviderFailureError | null,
): ProviderCircuitFailureKind {
  if (!typed) return 'other'
  if (typed.kind === 'stall') return 'stall_timeout'
  return typed.kind
}

/**
 * Whether a failed attempt of a lone profile spends one of the caller's `maxTransportRetries`: a stall, or an accepted
 * stream that broke. A request refused before any output (429, 5xx, no connection, or the same as an error frame) cost no
 * provider window, so an outage of a few seconds never spends the re-sends; backoff, aborts and the horizon bound those.
 */
export function spendsTransportRetry(outcome: {
  readonly rejection?: ProviderFailureError | null
  readonly streamAccepted?: boolean
}): boolean {
  const { rejection, streamAccepted } = outcome
  if (rejection == null || rejection.kind === 'stall') return true
  return streamAccepted === true && !isRetryableErrorFrame(rejection)
}

/**
 * Single-profile re-send backoff: the shared transport backoff (`computeProviderRetryBackoffMs`, indexed by the retry
 * number) floored under the provider's clamped `Retry-After`, then clamped to the run horizon. Aborts end the wait
 * early; the loop head re-checks run limits. Returns the milliseconds waited.
 */
export async function waitSingleProfileRetry(
  deps: V9TurnDriverDeps,
  req: Option7TurnRequest,
  profileId: string,
  kind: ProviderCircuitFailureKind,
  retryAfterMs: number | null,
  retry: number,
): Promise<number> {
  const { random } = defaultRuntimeEnv()
  const backoffMs = computeProviderRetryBackoffMs({
    attempt: retry,
    baseMs: defaultTransportRetryBaseMs,
    random,
  })
  const hintedMs =
    retryAfterMs === null
      ? 0
      : computeProviderRetryBackoffMs({ retryAfterMs, attempt: retry, baseMs: 0, random })
  const waitMs = Math.max(0, Math.min(Math.max(backoffMs, hintedMs), deps.horizon.remainingMs()))
  if (retryAfterMs !== null) {
    try {
      const message = `Option 7 v9 honoring Retry-After ${waitMs}ms on ${req.asset.assetId} turn ${req.turn}.`
      deps.storage.event(deps.run.id, 'v9.option7.provider_retry_after', message, {
        assetId: req.asset.assetId,
        turn: req.turn,
        profileId,
        failureKind: kind,
        retryAfterMs,
        waitMs,
      })
    } catch {
      /* telemetry is additive */
    }
  }
  if (waitMs <= 0) return 0
  const signal = AbortSignal.any(req.signal ? [deps.signal, req.signal] : [deps.signal])
  try {
    await deps.runtime.sleep(waitMs, signal)
  } catch (err) {
    if (!signal.aborted) throw err
  }
  return waitMs
}

export function resolveCassetteOrigins(deps: V9TurnDriverDeps): string[] {
  const out: string[] = []
  const add = (raw: string): void => {
    try {
      const o = new URL(raw).origin.toLowerCase()
      if (!out.includes(o)) out.push(o)
    } catch {
      /* ignore */
    }
  }
  try {
    const project = (
      deps.storage as { project?: (id: string) => { seeds?: readonly string[] } | undefined }
    ).project?.(deps.run.projectId)
    for (const seed of project?.seeds ?? []) add(seed)
  } catch {
    /* minimal mock store */
  }
  const approved = new Set(deps.run.approved ?? [])
  const cands = (deps.run.candidates ?? []).filter(c => approved.size === 0 || approved.has(c.id))
  for (const origin of cands.map(c => c.origin).sort()) add(origin)
  return out
}
