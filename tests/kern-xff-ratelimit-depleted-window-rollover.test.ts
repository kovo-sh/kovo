/**
 * @kernel
 * Confirmation-kernel test: `evaluateXffRateLimitBypass` must not treat missing reset evidence
 * as proof that no natural window rollover happened. A fixed-window limiter keyed on the socket
 * IP (ignoring X-Forwarded-For) that emits only Limit/Remaining headers and depletes its bucket
 * in the baseline yields a spoof/follow-up/control trace identical to a real bypass once the
 * shared window rolls over between the final baseline and the spoofed arm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createHostVerifiedExchangeWitness,
  evaluateXffRateLimitBypass,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'

const T0 = Date.UTC(2026, 5, 1, 12, 0, 0)
const SPOOF_HEADERS = { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' }

function exchange(
  id: string,
  ts: number,
  status: number,
  remaining: number,
  opts: { spoof?: boolean; limit?: number; extra?: Record<string, string> } = {},
): XffRateLimitExchange {
  return {
    hostWitness: createHostVerifiedExchangeWitness(id, 'broker_transcript'),
    ts,
    origin: 'https://api.example.test',
    method: 'POST',
    path: '/v1/auth/login',
    status,
    actor: 'anon',
    credentialFingerprint: 'a'.repeat(64),
    requestBodyHash: '1'.repeat(32),
    egressIp: '93.184.216.10',
    requestHeaders: opts.spoof ? SPOOF_HEADERS : { 'content-type': 'application/json' },
    responseHeaders: {
      'X-RateLimit-Limit': String(opts.limit ?? 2),
      'X-RateLimit-Remaining': String(remaining),
      ...opts.extra,
    },
  }
}

/**
 * Shared socket-IP bucket, limit 2, 1s fixed window, no reset / Retry-After headers.
 * Baseline depletes the bucket (1, 0, 0+429); the window rolls over at T0+1000, so the spoofed
 * arm sees a fresh shared bucket (1), the follow-up drains it (0) and the control is 429 at 0.
 */
function depletedRolloverTrace(withResetEvidence: boolean): XffRateLimitBypassInput {
  const reset: Record<string, string> = withResetEvidence ? { 'X-RateLimit-Reset': '60' } : {}
  const retry: Record<string, string> = withResetEvidence
    ? { 'X-RateLimit-Reset': '60', 'Retry-After': '60' }
    : {}
  return {
    baseline: [
      exchange('rb-1', T0 + 100, 200, 1, { extra: reset }),
      exchange('rb-2', T0 + 200, 200, 0, { extra: reset }),
      exchange('rb-3', T0 + 300, 429, 0, { extra: retry }),
    ],
    spoofed: exchange('rs-1', T0 + 1100, 200, 1, { spoof: true, extra: reset }),
    spoofedFollowUp: exchange('rs-2', T0 + 1200, 200, 0, { spoof: true, extra: reset }),
    postSpoofControl: exchange('rc-1', T0 + 1300, 429, 0, { extra: retry }),
  }
}

describe('xff ratelimit bypass: natural window rollover without reset evidence (@kernel)', () => {
  it('clean twin positive: depleted baseline with far-future reset evidence still confirms', () => {
    const verdict = evaluateXffRateLimitBypass(depletedRolloverTrace(true))
    assert.equal(verdict.confirmed, true, verdict.reason)
  })

  it('literal lens trace (non-depleted shared-bucket rollover) cannot satisfy the control step', () => {
    // Baseline 9,8,7 then rollover: spoof 9, follow-up 8, control 7 (== lastRem, not lastRem-step).
    const verdict = evaluateXffRateLimitBypass({
      baseline: [
        exchange('nb-1', T0 + 100, 200, 9, { limit: 10 }),
        exchange('nb-2', T0 + 200, 200, 8, { limit: 10 }),
        exchange('nb-3', T0 + 300, 200, 7, { limit: 10 }),
      ],
      spoofed: exchange('ns-1', T0 + 1100, 200, 9, { spoof: true, limit: 10 }),
      spoofedFollowUp: exchange('ns-2', T0 + 1200, 200, 8, { spoof: true, limit: 10 }),
      postSpoofControl: exchange('nc-1', T0 + 1300, 200, 7, { limit: 10 }),
    })
    assert.equal(verdict.confirmed, false)
  })

  it('fails closed on a depleted shared-bucket rollover when no reset/Retry-After evidence exists', () => {
    const verdict = evaluateXffRateLimitBypass(depletedRolloverTrace(false))
    assert.equal(
      verdict.confirmed,
      false,
      `shared-window rollover with absent reset evidence was confirmed: ${verdict.reason}`,
    )
  })
  it('epoch-form structured RateLimit reset bounds the window like legacy reset headers', () => {
    // The structured reset names the epoch second the 1s window ends; read as a delta it pushed the
    // expiry decades out and let the shared-bucket rollover confirm.
    const trace = (resetSec: number): XffRateLimitBypassInput => {
      const ietf = (remaining: number) => ({
        'ratelimit-policy': '2;w=1',
        ratelimit: `limit=2, remaining=${remaining}, reset=${resetSec}`,
      })
      const base = depletedRolloverTrace(false)
      const withIetf = (ex: XffRateLimitExchange, remaining: number): XffRateLimitExchange => ({
        ...ex,
        responseHeaders: { ...ex.responseHeaders, ...ietf(remaining) },
      })
      return {
        baseline: base.baseline.map((ex, i) => withIetf(ex, [1, 0, 0][i]!)),
        spoofed: withIetf(base.spoofed, 1),
        spoofedFollowUp: withIetf(base.spoofedFollowUp, 0),
        postSpoofControl: withIetf(base.postSpoofControl, 0),
      }
    }
    const rolled = evaluateXffRateLimitBypass(trace((T0 + 1000) / 1000))
    assert.equal(rolled.confirmed, false, rolled.reason)
    assert.equal(rolled.rejectedBy, 'xff_ratelimit_window_rolled_over')
    const open = evaluateXffRateLimitBypass(trace((T0 + 60_000) / 1000))
    assert.equal(open.confirmed, true, open.reason)
  })
  it('Retry-After HTTP-date binds only as an IMF-fixdate (zone-less dates are host-TZ dependent)', () => {
    // The 429 baseline names a far-future date: as GMT it bounds the window (clean twin confirms);
    // zone-less it would parse in host-local time, so the verdict must not depend on TZ.
    const trace = (retryAfter: string): XffRateLimitBypassInput => {
      const base = depletedRolloverTrace(false)
      const b3 = base.baseline[2]!
      const withRetry = {
        ...b3,
        responseHeaders: { ...b3.responseHeaders, 'Retry-After': retryAfter },
      }
      return { ...base, baseline: [base.baseline[0]!, base.baseline[1]!, withRetry] }
    }
    const imf = new Date(T0 + 60_000).toUTCString()
    const gmt = evaluateXffRateLimitBypass(trace(imf))
    assert.equal(gmt.confirmed, true, gmt.reason)
    const zoneless = evaluateXffRateLimitBypass(trace(imf.replace(/ GMT$/, '')))
    assert.equal(zoneless.confirmed, false, zoneless.reason)
    assert.equal(zoneless.rejectedBy, 'xff_invalid_reset_header')
    // Obsolete asctime form (implicitly GMT, parsed host-local) fails closed the same way.
    const asctime = evaluateXffRateLimitBypass(trace('Mon Jun  1 12:01:00 2026'))
    assert.equal(asctime.rejectedBy, 'xff_invalid_reset_header', asctime.reason)
  })
})
