/**
 * @kernel
 * A fixed-window limiter keyed on the socket IP that drains in the baseline yields the same spoof / follow-up / control
 * trace as a real bypass once its window rolls over. The deleted `xff_ratelimit_bypass` oracle confirmed the twin that
 * carries reset evidence; now neither trace reaches a kernel verdict.
 */
import { describe, it } from 'node:test'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

const T0 = Date.UTC(2026, 5, 1, 12, 0, 0)
const SPOOF_HEADERS = { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' }

function exchange(
  id: string,
  ts: number,
  status: number,
  remaining: number,
  opts: { spoof?: boolean; limit?: number; extra?: Record<string, string> } = {},
) {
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
function depletedRolloverTrace(withResetEvidence: boolean) {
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

describe('xff ratelimit bypass: depleted window with and without reset evidence (@kernel)', () => {
  for (const withResetEvidence of [true, false])
    it(`reset evidence ${withResetEvidence}: no verdict`, () =>
      assertXffCaseUnconfirmable(depletedRolloverTrace(withResetEvidence)))
})
