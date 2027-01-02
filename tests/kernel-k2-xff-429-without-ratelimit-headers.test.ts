/**
 * @kernel
 * K2 confirmation-kernel test: `evaluateXffRateLimitBypass` accepts a real `429` throttle differential when no arm
 * advertises a limit policy (a `Retry-After`-only limiter, or a limiter with no rate-limit headers at all). The
 * baseline identity's own burst drains the limiter, the spoofed client identity is let through with the unthrottled
 * baseline's exact status, and the post-spoof control on the baseline identity is still `429`. Clean twins pin every
 * reject: spoofed also throttled, control recovered, baseline never throttled, spoofed refused / erroring, a spoofed
 * arm past the Retry-After expiry, and (R3-05 review, BH100 doctrine) every headerless trace with no reset /
 * Retry-After evidence: unobserved pre-baseline sliding-log entries can shape pass / 429 / pass on one shared bucket.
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
const BASE_HEADERS = { 'content-type': 'application/json' }
const SPOOF_HEADERS = { ...BASE_HEADERS, 'X-Forwarded-For': '198.51.100.42' }

interface ArmOpts {
  readonly spoof?: boolean
  readonly response?: Record<string, string>
  readonly span?: readonly [number, number]
}

let seq = 0
function ex(at: number, status: number, opts: ArmOpts = {}): XffRateLimitExchange {
  seq += 1
  const span = opts.span ? { startedAt: T0 + opts.span[0], endedAt: T0 + opts.span[1] } : {}
  return {
    hostWitness: createHostVerifiedExchangeWitness(`k2-${seq}`, 'broker_transcript'),
    ts: T0 + at,
    ...span,
    origin: 'https://api.example.test',
    method: 'POST',
    path: '/v1/auth/login',
    status,
    actor: 'anon',
    credentialFingerprint: 'a'.repeat(64),
    requestBodyHash: '1'.repeat(32),
    egressIp: '93.184.216.10',
    requestHeaders: opts.spoof ? SPOOF_HEADERS : BASE_HEADERS,
    responseHeaders: { 'content-type': 'application/json', ...opts.response },
  }
}

const retryAfter = (sec: number) => ({ response: { 'Retry-After': String(sec) } })

/** `Retry-After`-only limiter: 3 passes, 2 throttled (Retry-After 60s), spoofed + follow-up pass, control 429. */
function retryAfterOnlyTrace(): XffRateLimitBypassInput {
  return {
    baseline: [
      ex(0, 200),
      ex(10, 200),
      ex(20, 200),
      ex(30, 429, retryAfter(60)),
      ex(40, 429, retryAfter(60)),
    ],
    spoofed: ex(50, 200, { spoof: true }),
    spoofedFollowUp: ex(60, 200, { spoof: true }),
    postSpoofControl: ex(70, 429, retryAfter(60)),
  }
}

/**
 * Headerless limiter: passes, then a 429 streak with 500ms spacing, the spoofed arm 10ms after the last baseline, the
 * control 560ms later, the follow-up right after the control. No reset / Retry-After evidence: it must reject.
 */
function headerlessTrace(): XffRateLimitBypassInput {
  return {
    baseline: [ex(0, 200), ex(10, 200), ex(20, 200), ex(30, 429), ex(530, 429), ex(1030, 429)],
    spoofed: ex(1040, 200, { spoof: true }),
    postSpoofControl: ex(1600, 429),
    spoofedFollowUp: ex(1610, 200, { spoof: true }),
  }
}

function assertRejected(input: XffRateLimitBypassInput, code: string): void {
  const verdict = evaluateXffRateLimitBypass(input)
  assert.equal(verdict.confirmed, false, `expected ${code}, confirmed: ${verdict.reason}`)
  assert.equal(verdict.rejectedBy, code, verdict.reason)
}

describe('K2 xff_ratelimit_bypass: real 429 differential without RateLimit-Remaining (@kernel)', () => {
  it('TP: Retry-After-only 429 limiter confirms on the spoofed pass before the expiry', () => {
    const verdict = evaluateXffRateLimitBypass(retryAfterOnlyTrace())
    assert.equal(verdict.confirmed, true, verdict.reason)
    assert.equal(verdict.evidence.witness, 'throttle_differential')
    assert.equal(verdict.evidence.recovery, 'expiry_evidence')
    assert.equal(verdict.evidence.spoofedClientIp, '198.51.100.42')
  })

  it('clean twin: a headerless 429 limiter without reset / Retry-After evidence rejects (BH100)', () => {
    assertRejected(headerlessTrace(), 'xff_missing_reset_evidence')
    assertRejected(
      {
        baseline: [
          ex(1, 200, { span: [0, 5] }),
          ex(11, 200, { span: [10, 15] }),
          ex(31, 429, { span: [30, 32] }),
          ex(531, 429, { span: [530, 532] }),
          ex(1031, 429, { span: [1030, 1032] }),
        ],
        spoofed: ex(1041, 200, { spoof: true, span: [1040, 1045] }),
        postSpoofControl: ex(1561, 429, { span: [1560, 1562] }),
        spoofedFollowUp: ex(1571, 200, { spoof: true, span: [1570, 1575] }),
      },
      'xff_missing_reset_evidence',
    )
  })

  it('R3-05 review: sliding-log twin with unobserved pre-baseline entries rejects (no expiry evidence)', () => {
    // Socket-IP sliding log (limit 3, 10s window) that already holds two earlier same-egress entries 500ms apart:
    // baseline 1 pass then a 429 streak; the older entry expires before the spoofed arm, the newer one after the
    // control and before the follow-up. One shared bucket yields pass / 429 / pass with every span bound satisfied.
    assertRejected(
      {
        baseline: [
          ex(8000, 200),
          ex(8300, 429),
          ex(8600, 429),
          ex(8900, 429),
          ex(9200, 429),
          ex(9500, 429),
          ex(9800, 429),
        ],
        spoofed: ex(10050, 200, { spoof: true }),
        postSpoofControl: ex(10400, 429),
        spoofedFollowUp: ex(10550, 200, { spoof: true }),
      },
      'xff_missing_reset_evidence',
    )
  })

  it('clean twin (a): spoofed arm also 429 rejects', () => {
    const base = retryAfterOnlyTrace()
    assertRejected(
      { ...base, spoofed: ex(50, 429, { spoof: true, ...retryAfter(60) }) },
      'xff_throttle_spoof_not_passed',
    )
    const headerless = headerlessTrace()
    assertRejected(
      { ...headerless, spoofed: ex(1040, 429, { spoof: true }) },
      'xff_throttle_spoof_not_passed',
    )
  })

  it('clean twin (b): post-spoof control recovered to 200 rejects (window expired)', () => {
    assertRejected(
      { ...retryAfterOnlyTrace(), postSpoofControl: ex(70, 200) },
      'xff_throttle_control_not_throttled',
    )
    assertRejected(
      { ...headerlessTrace(), postSpoofControl: ex(1600, 200) },
      'xff_throttle_control_not_throttled',
    )
  })

  it('clean twin (c): baseline never throttled rejects', () => {
    const verdict = evaluateXffRateLimitBypass({
      baseline: [ex(0, 200), ex(10, 200), ex(20, 200)],
      spoofed: ex(30, 200, { spoof: true }),
      spoofedFollowUp: ex(40, 200, { spoof: true }),
      postSpoofControl: ex(50, 429),
    })
    assert.equal(verdict.confirmed, false, verdict.reason)
    assert.equal(verdict.rejectedBy, 'xff_missing_or_invalid_limit_policy')
  })

  it('clean twin (d): spoofed 401 / 403 / 500 instead of the pass status rejects', () => {
    for (const status of [401, 403, 500]) {
      assertRejected(
        { ...retryAfterOnlyTrace(), spoofed: ex(50, status, { spoof: true }) },
        'xff_throttle_spoof_not_passed',
      )
    }
    assertRejected(
      { ...retryAfterOnlyTrace(), spoofedFollowUp: ex(60, 500, { spoof: true }) },
      'xff_throttle_followup_not_passed',
    )
  })

  it('rejects a spoofed arm that lands after the Retry-After expiry', () => {
    const base = retryAfterOnlyTrace()
    assertRejected(
      {
        ...base,
        baseline: base.baseline.map((b, i) =>
          i >= 3 ? { ...b, responseHeaders: { 'Retry-After': '1' } } : b,
        ),
      },
      'xff_ratelimit_window_rolled_over',
    )
  })

  it('rejects a baseline that is not a pass-then-429 burst', () => {
    const base = headerlessTrace()
    // Starts throttled: no unthrottled twin status.
    assertRejected(
      { ...base, baseline: [ex(0, 429), ex(500, 429), ex(1000, 429)] },
      'xff_throttle_baseline_not_burst',
    )
    // Pass after a 429: the limiter let the baseline identity through again.
    assertRejected(
      { ...base, baseline: [ex(0, 200), ex(30, 429), ex(530, 200), ex(1030, 429)] },
      'xff_throttle_baseline_not_burst',
    )
    // Refused (401) attempts before the 429: never a pass status to twin.
    assertRejected(
      { ...base, baseline: [ex(0, 401), ex(10, 401), ex(30, 429), ex(530, 429), ex(1030, 429)] },
      'xff_throttle_baseline_not_burst',
    )
  })

  it('fixed-window rollover (limit 2, single 429, control after both spoofed passes) rejects', () => {
    assertRejected(
      {
        baseline: [ex(100, 200), ex(200, 200), ex(300, 429)],
        spoofed: ex(1100, 200, { spoof: true }),
        spoofedFollowUp: ex(1200, 200, { spoof: true }),
        postSpoofControl: ex(1300, 429),
      },
      'xff_throttle_streak_too_short',
    )
  })

  it('any arm advertising a limit policy keeps the header path (no throttle witness)', () => {
    const base = headerlessTrace()
    const verdict = evaluateXffRateLimitBypass({
      ...base,
      postSpoofControl: ex(1600, 429, { response: { 'X-RateLimit-Limit': '3' } }),
    })
    assert.equal(verdict.confirmed, false, verdict.reason)
    assert.equal(verdict.rejectedBy, 'xff_missing_or_invalid_limit_policy')
  })

  it('a malformed (duplicate) limit header is never read as absent', () => {
    const base = retryAfterOnlyTrace()
    const verdict = evaluateXffRateLimitBypass({
      ...base,
      baseline: base.baseline.map((b, i) =>
        i === 0
          ? {
              ...b,
              responseHeaders: { 'RateLimit-Policy': '3;w=60', 'ratelimit-policy': '3;w=60' },
            }
          : b,
      ),
    })
    assert.equal(verdict.confirmed, false, verdict.reason)
    assert.equal(verdict.rejectedBy, 'xff_missing_or_invalid_limit_policy')
  })

  it('the spoof identity must still differ from the baseline and stay on the same axis', () => {
    const base = headerlessTrace()
    const sameIp = { ...SPOOF_HEADERS, 'X-Forwarded-For': '93.184.216.10' }
    assertRejected(
      {
        ...base,
        spoofed: { ...base.spoofed, requestHeaders: sameIp },
        spoofedFollowUp: { ...base.spoofedFollowUp, requestHeaders: sameIp },
      },
      'xff_spoofed_ip_matches_egress_ip',
    )
    assertRejected(
      { ...base, postSpoofControl: { ...base.postSpoofControl, requestHeaders: SPOOF_HEADERS } },
      'xff_control_xff_mismatch',
    )
  })
})
