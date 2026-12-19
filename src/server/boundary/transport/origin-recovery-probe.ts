/**
 * Anonymous origin recovery probe: the ONE "is this origin answering HTTP again?" primitive (lab health checks and the
 * coding-swarm origin-liveness restart grace both use it).
 *
 * It repeats an uncredentialed `GET <url>` (redirects never followed) until the origin gives any non-5xx answer
 * (2xx / 3xx / 4xx: the application process is up again) or the caller's window runs out. A 5xx answer (an edge proxy
 * whose upstream container is still restarting) or a transport failure (refused / reset / timeout) is not a recovery.
 * The per-attempt timeout and the poll interval are the registered `ORIGIN_RECOVERY_PROBE_BUDGETS`.
 *
 * The lab health check that first saw a target answer records its boot facts (declared health path + measured cold
 * boot) per origin; the run's restart grace and recovery probe read them back (`originBootFactsOf`).
 */
import { setTimeout as delay } from 'node:timers/promises'
import { type CanonicalOrigin, toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { ORIGIN_RECOVERY_PROBE_BUDGETS } from '../../run-safety-budgets.ts'

export type OriginRecoveryOutcome =
  | { readonly kind: 'recovered'; readonly status: number; readonly attempts: number }
  | { readonly kind: 'unrecovered'; readonly lastError: string; readonly attempts: number }
  | { readonly kind: 'aborted'; readonly attempts: number }

/** The probe's clock: wall time and the pause between attempts (tests inject a fake clock). */
export interface OriginProbeClock {
  readonly now: () => number
  /** Resolve after `ms`, or as soon as `signal` aborts (never rejects). */
  readonly sleep: (ms: number, signal: AbortSignal | undefined) => Promise<void>
}

export const REAL_ORIGIN_PROBE_CLOCK: OriginProbeClock = Object.freeze({
  now: Date.now,
  sleep: (ms: number, signal: AbortSignal | undefined) =>
    delay(ms, undefined, signal ? { signal } : {}).catch(() => undefined),
})

/** Probe `url` until it answers below 500, `windowMs` elapses, or `signal` aborts. */
export async function awaitOriginRecovery(
  url: string,
  windowMs: number,
  signal?: AbortSignal,
  clock: OriginProbeClock = REAL_ORIGIN_PROBE_CLOCK,
): Promise<OriginRecoveryOutcome> {
  const { attemptTimeoutMs, pollIntervalMs } = ORIGIN_RECOVERY_PROBE_BUDGETS
  const deadline = clock.now() + windowMs
  let lastError = 'No response received'
  let attempts = 0
  while (clock.now() < deadline) {
    if (signal?.aborted) return { kind: 'aborted', attempts }
    attempts += 1
    const remaining = Math.max(1, deadline - clock.now())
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
    const wait = Math.min(pollIntervalMs, deadline - clock.now())
    if (wait > 0) await clock.sleep(wait, signal)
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

/** What the lab health check learned about a target origin when it first answered. */
export interface OriginBootFacts {
  /** The declared health path the target answered on (origin-relative, leading `/`). */
  readonly healthPath: string
  /** Wall time from the first health probe to the first non-5xx answer. */
  readonly observedColdBootMs: number
}

/**
 * Process-wide, keyed by the branded `CanonicalOrigin`, bounded by `ORIGIN_RECOVERY_PROBE_BUDGETS.bootFactsMaxEntries`
 * (oldest evicted: default grace).
 */
const originBootFacts = new Map<CanonicalOrigin, OriginBootFacts>()

/**
 * The boot-facts key of any URL on a target origin. Throws on a malformed URL or an opaque-origin scheme (whose
 * serialized origin is the shared `"null"`, so two distinct targets would alias one row).
 */
function bootFactsKey(targetUrl: string): CanonicalOrigin {
  const key = toCanonicalOrigin(targetUrl)
  if (key === null)
    throw new TypeError('Origin boot facts need an http(s) / ws(s) URL with a tuple origin.')
  return key
}

/** Record (or refresh) the boot facts of `targetUrl`'s origin from a health check that saw it answer. */
export function recordOriginBootFacts(targetUrl: string, facts: OriginBootFacts): void {
  const key = bootFactsKey(targetUrl)
  originBootFacts.delete(key)
  originBootFacts.set(key, facts)
  while (originBootFacts.size > ORIGIN_RECOVERY_PROBE_BUDGETS.bootFactsMaxEntries) {
    const oldest = originBootFacts.keys().next().value
    if (oldest === undefined) break
    originBootFacts.delete(oldest)
  }
}

/** The recorded boot facts of `targetUrl`'s origin, `null` when no lab health check measured it (or it was evicted). */
export function originBootFactsOf(targetUrl: string): OriginBootFacts | null {
  return originBootFacts.get(bootFactsKey(targetUrl)) ?? null
}
