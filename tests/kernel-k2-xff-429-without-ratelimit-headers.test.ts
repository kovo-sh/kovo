/**
 * @kernel
 * `429` throttle traces with no limit-policy header. Workers that each hold their own in-memory limiter answer pass / 429
 * / pass the same way, so the deleted `xff_ratelimit_bypass` oracle was unsound here: neither the `Retry-After` trace it
 * confirmed nor the headerless one it rejected reaches a kernel verdict.
 */
import { describe, it } from 'node:test'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

const T0 = Date.UTC(2026, 5, 1, 12, 0, 0)
const BASE_HEADERS = { 'content-type': 'application/json' }
const SPOOF_HEADERS = { ...BASE_HEADERS, 'X-Forwarded-For': '198.51.100.42' }

interface ArmOpts {
  readonly spoof?: boolean
  readonly response?: Record<string, string>
}

let seq = 0
function ex(at: number, status: number, opts: ArmOpts = {}) {
  seq += 1
  return {
    hostWitness: createHostVerifiedExchangeWitness(`k2-${seq}`, 'broker_transcript'),
    ts: T0 + at,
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
function retryAfterOnlyTrace() {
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
 * control 560ms later, the follow-up right after the control.
 */
function headerlessTrace() {
  return {
    baseline: [ex(0, 200), ex(10, 200), ex(20, 200), ex(30, 429), ex(530, 429), ex(1030, 429)],
    spoofed: ex(1040, 200, { spoof: true }),
    postSpoofControl: ex(1600, 429),
    spoofedFollowUp: ex(1610, 200, { spoof: true }),
  }
}

describe('429 differential without RateLimit-Remaining has no Tier-1 evaluator (@kernel)', () => {
  it('Retry-After-only limiter', () => assertXffCaseUnconfirmable(retryAfterOnlyTrace()))
  it('headerless limiter', () => assertXffCaseUnconfirmable(headerlessTrace()))
})
