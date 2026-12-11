/**
 * Anonymous origin recovery probe: the ONE "is this origin answering HTTP again?" primitive (lab health checks and the
 * coding-swarm origin-liveness restart grace both use it).
 *
 * It repeats an uncredentialed `GET <url>` (redirects never followed) until the origin gives any non-5xx answer
 * (2xx / 3xx / 4xx: the application process is up again) or the caller's window runs out. A 5xx answer (an edge proxy
 * whose upstream container is still restarting) or a transport failure (refused / reset / timeout) is not a recovery.
 * The per-attempt timeout and the poll interval are the registered `ORIGIN_RECOVERY_PROBE_BUDGETS`.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { ORIGIN_RECOVERY_PROBE_BUDGETS } from '../../run-safety-budgets.ts'

export type OriginRecoveryOutcome =
  | { readonly kind: 'recovered'; readonly status: number; readonly attempts: number }
  | { readonly kind: 'unrecovered'; readonly lastError: string; readonly attempts: number }
  | { readonly kind: 'aborted'; readonly attempts: number }

/** Probe `url` until it answers below 500, `windowMs` elapses, or `signal` aborts. */
export async function awaitOriginRecovery(
  url: string,
  windowMs: number,
  signal?: AbortSignal,
): Promise<OriginRecoveryOutcome> {
  const { attemptTimeoutMs, pollIntervalMs } = ORIGIN_RECOVERY_PROBE_BUDGETS
  const deadline = Date.now() + windowMs
  let lastError = 'No response received'
  let attempts = 0
  while (Date.now() < deadline) {
    if (signal?.aborted) return { kind: 'aborted', attempts }
    attempts += 1
    const remaining = Math.max(1, deadline - Date.now())
    const windowTruncated = remaining < attemptTimeoutMs
    const timeout = AbortSignal.timeout(Math.min(attemptTimeoutMs, remaining))
    try {
      const res = await fetch(url, {
        method: 'GET',
        redirect: 'manual',
        signal: signal ? AbortSignal.any([timeout, signal]) : timeout,
      })
      await res.body?.cancel().catch(() => undefined)
      if (res.status < 500) return { kind: 'recovered', status: res.status, attempts }
      lastError = `HTTP ${res.status}`
    } catch (err) {
      // A later attempt cut short by the caller's window observed nothing about the origin: keep the earlier real answer.
      const windowRanOut = windowTruncated && timeout.aborted && !signal?.aborted
      if (!(windowRanOut && attempts > 1)) lastError = describeProbeError(err)
    }
    const wait = Math.min(pollIntervalMs, deadline - Date.now())
    if (wait > 0) await delay(wait, undefined, signal ? { signal } : {}).catch(() => undefined)
  }
  return signal?.aborted
    ? { kind: 'aborted', attempts }
    : { kind: 'unrecovered', lastError, attempts }
}

/** `fetch failed` alone hides the transport cause (refused / reset / DNS): surface its code when there is one. */
function describeProbeError(err: unknown): string {
  if (!(err instanceof Error)) return String(err)
  const cause =
    err.cause instanceof Error ? (err.cause as Error & { code?: unknown }).code : undefined
  return typeof cause === 'string' ? `${err.message} (${cause})` : err.message
}
