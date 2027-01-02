/**
 * Server-declared rate-limit facts from response headers: `Retry-After` (delta seconds or HTTP-date), `X-Retry-After` (the
 * same, as some sign-in libraries name it), the IETF `RateLimit` field (`reset=`/`t=` dictionary or list-item params), `RateLimit-Reset` / `X-RateLimit-Reset`
 * (delta seconds, epoch seconds, or epoch milliseconds), and the windowed quota policy of `RateLimit-Limit` /
 * `RateLimit-Policy` (`q;w=`). The broker treats a declared reset as the authoritative cooldown and caps AIMD recovery
 * at the declared `quota / window` rate.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'

/** A windowed quota policy: `quota` requests per `windowSec` seconds. */
export interface DeclaredQuotaPolicy {
  readonly quota: number
  readonly windowSec: number
}

export interface DeclaredRateLimit {
  /** Seconds until the server says the throttled quota resets (Retry-After first); `null` when undeclared. */
  readonly resetSec: number | null
  /** The declared reset exceeded `maxRetryAfterSeconds` and was clamped (surfaced in throttle telemetry). */
  readonly resetClamped: boolean
  /** Most restrictive declared windowed quota policy; `null` when no policy carries a window. */
  readonly policy: DeclaredQuotaPolicy | null
}

/** Reset values at or above these magnitudes are absolute epoch timestamps, never delta seconds (>= 31 years). */
const EPOCH_MS_THRESHOLD = 1_000_000_000_000
const EPOCH_SEC_THRESHOLD = 1_000_000_000

interface FieldMember {
  /** Bare leading value of the member (`10` in `10;w=1`), when it is not itself a `key=value` pair. */
  readonly bare: string | null
  readonly params: ReadonlyMap<string, string>
}

function headerText(headers: IncomingHttpHeaders | undefined, name: string): string | null {
  const raw = headers?.[name]
  const value = Array.isArray(raw) ? raw.join(', ') : raw
  const trimmed = value?.trim()
  return trimmed ? trimmed : null
}

/** Split a structured-field-like list (`a;k=v, b;k=v` or `k=v, k=v`) into members with lower-cased params. */
function fieldMembers(text: string): FieldMember[] {
  return text.split(',').map(member => {
    const params = new Map<string, string>()
    let bare: string | null = null
    for (const [i, segment] of member.split(';').entries()) {
      const eq = segment.indexOf('=')
      if (eq < 0) {
        if (i === 0 && segment.trim()) bare = segment.trim()
        continue
      }
      const key = segment.slice(0, eq).trim().toLowerCase()
      if (key)
        params.set(
          key,
          segment
            .slice(eq + 1)
            .trim()
            .replace(/^"|"$/g, ''),
        )
    }
    return { bare, params }
  })
}

function nonNegativeNumber(raw: string | null | undefined): number | null {
  if (raw === null || raw === undefined || raw === '') return null
  const n = Number(raw)
  return Number.isFinite(n) && n >= 0 ? n : null
}

/** Normalize a reset value (delta seconds, epoch seconds, or epoch ms) to non-negative seconds from `nowMs`. */
function resetDeltaSec(value: number, nowMs: number): number {
  if (value >= EPOCH_MS_THRESHOLD) return Math.max(0, (value - nowMs) / 1000)
  if (value >= EPOCH_SEC_THRESHOLD) return Math.max(0, (value * 1000 - nowMs) / 1000)
  return value
}

function retryAfterSec(
  headers: IncomingHttpHeaders | undefined,
  name: 'retry-after' | 'x-retry-after',
  nowMs: number,
): number | null {
  const text = headerText(headers, name)
  if (text === null) return null
  const asNumber = nonNegativeNumber(text)
  if (asNumber !== null) return asNumber
  const asDate = Date.parse(text)
  return Number.isFinite(asDate) ? Math.max(0, Math.ceil((asDate - nowMs) / 1000)) : null
}

/**
 * `RateLimit` field reset: every member that declares one (`t=` list-item param or `reset=` dictionary member).
 * Exhausted members (`r=0` / `remaining=0`) all have to reset before a send can land, so their latest reset wins;
 * otherwise the earliest declared reset (never overshoot a quota that is not the binding one).
 */
function structuredResetSec(
  headers: IncomingHttpHeaders | undefined,
  nowMs: number,
): number | null {
  const text = headerText(headers, 'ratelimit')
  if (text === null) return null
  const members = fieldMembers(text)
  // List form (`"default";r=0;t=30`): one policy per member. Dictionary form (`limit=10, remaining=0, reset=5`):
  // one policy spread across members.
  const items = members
    .filter(m => m.params.has('t'))
    .map(m => ({
      reset: nonNegativeNumber(m.params.get('t')),
      remaining: nonNegativeNumber(m.params.get('r')),
    }))
  const dict = new Map<string, string>()
  for (const m of members)
    for (const [k, v] of m.params) if (k === 'reset' || k === 'remaining') dict.set(k, v)
  if (dict.has('reset'))
    items.push({
      reset: nonNegativeNumber(dict.get('reset')),
      remaining: nonNegativeNumber(dict.get('remaining')),
    })
  const all: number[] = []
  const exhausted: number[] = []
  for (const item of items) {
    if (item.reset === null) continue
    const sec = resetDeltaSec(item.reset, nowMs)
    all.push(sec)
    if (item.remaining === 0) exhausted.push(sec)
  }
  if (exhausted.length > 0) return Math.max(...exhausted)
  return all.length > 0 ? Math.min(...all) : null
}

function plainResetSec(
  headers: IncomingHttpHeaders | undefined,
  name: string,
  nowMs: number,
): number | null {
  const value = nonNegativeNumber(headerText(headers, name))
  return value === null ? null : resetDeltaSec(value, nowMs)
}

/** Most restrictive (`quota / window`) windowed policy across `RateLimit-Policy` and `RateLimit-Limit`. */
function quotaPolicy(headers: IncomingHttpHeaders | undefined): DeclaredQuotaPolicy | null {
  let best: DeclaredQuotaPolicy | null = null
  for (const name of ['ratelimit-policy', 'ratelimit-limit']) {
    const text = headerText(headers, name)
    if (text === null) continue
    for (const m of fieldMembers(text)) {
      const quota = nonNegativeNumber(m.params.get('q') ?? m.bare)
      const windowSec = nonNegativeNumber(m.params.get('w'))
      if (quota === null || windowSec === null || windowSec <= 0) continue
      if (best === null || quota / windowSec < best.quota / best.windowSec)
        best = { quota, windowSec }
    }
  }
  return best
}

/**
 * Seconds until the server says the throttled quota resets, exactly as declared (never clamped); null when undeclared.
 * Precedence: `Retry-After` (the explicit retry directive), then `X-Retry-After`, then the `RateLimit` field, then
 * `RateLimit-Reset`, then `X-RateLimit-Reset`.
 */
export function declaredResetSec(
  headers: IncomingHttpHeaders | undefined,
  nowMs: number,
): number | null {
  return (
    retryAfterSec(headers, 'retry-after', nowMs) ??
    retryAfterSec(headers, 'x-retry-after', nowMs) ??
    structuredResetSec(headers, nowMs) ??
    plainResetSec(headers, 'ratelimit-reset', nowMs) ??
    plainResetSec(headers, 'x-ratelimit-reset', nowMs)
  )
}

/**
 * Parse the server-declared rate-limit facts of one response. A declared reset ({@link declaredResetSec}) is clamped to the registered `maxRetryAfterSeconds` ceiling (reported via `resetClamped`).
 */
export function parseRateLimitHeaders(
  headers: IncomingHttpHeaders | undefined,
  nowMs: number,
): DeclaredRateLimit {
  const raw = declaredResetSec(headers, nowMs)
  const maxSec = TARGET_LOAD_POLICY_DEFAULTS.maxRetryAfterSeconds
  return {
    resetSec: raw === null ? null : Math.min(raw, maxSec),
    resetClamped: raw !== null && raw > maxSec,
    policy: quotaPolicy(headers),
  }
}
