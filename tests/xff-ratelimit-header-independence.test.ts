/**
 * @kernel
 * The deleted `xff_ratelimit_bypass` oracle confirmed on ANY single rotated client-identity header. No header name
 * reaches a kernel verdict now: not `X-Forwarded-For`, RFC 7239 `Forwarded`, `True-Client-IP` or a custom one.
 */
import { describe, it } from 'node:test'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

const T0 = Date.UTC(2026, 5, 1, 12, 0, 0)
const COMMON = { 'content-type': 'application/json', cookie: 'sid=session-a' }

interface Arm {
  readonly headers: Record<string, string>
}

function exchange(
  id: string,
  ts: number,
  status: number,
  remaining: number,
  arm: Arm,
) {
  return {
    hostWitness: createHostVerifiedExchangeWitness(id, 'broker_transcript'),
    ts,
    origin: 'https://api.example.test',
    method: 'POST',
    path: '/v1/auth/login',
    status,
    actor: 'alice',
    credentialFingerprint: 'a'.repeat(64),
    requestBodyHash: '1'.repeat(32),
    egressIp: '93.184.216.10',
    requestHeaders: { ...COMMON, ...arm.headers },
    responseHeaders: {
      'RateLimit-Limit': '3',
      'RateLimit-Remaining': String(remaining),
      'RateLimit-Reset': '60',
    },
  }
}

/**
 * Limit 3: the fixed-header baseline exhausts the bucket (2, 1, 0+429), the rotated spoofed pair sees a fresh bucket
 * (2, 1 at 200), and the fixed-header control stays rate-limited (0+429).
 */
function trace(fixed: Arm, rotated: Arm) {
  return {
    baseline: [
      exchange('b1', T0, 200, 2, fixed),
      exchange('b2', T0 + 500, 200, 1, fixed),
      exchange('b3', T0 + 1000, 429, 0, fixed),
    ],
    spoofed: exchange('s1', T0 + 1500, 200, 2, rotated),
    spoofedFollowUp: exchange('s2', T0 + 2000, 200, 1, rotated),
    postSpoofControl: exchange('c1', T0 + 2500, 429, 0, fixed),
  }
}

describe('rate-limit header rotation has no Tier-1 evaluator, whatever the header (@kernel)', () => {
  for (const [name, fixed, rotated] of [
    ['x-forwarded-for', '203.0.113.10', '198.51.100.42'],
    ['forwarded', 'for=203.0.113.10;proto=https', 'for=198.51.100.42;proto=https'],
    ['true-client-ip', '203.0.113.10', '198.51.100.42'],
    ['x-edge-client', '203.0.113.10', '198.51.100.42'],
  ] as const)
    it(name, () =>
      assertXffCaseUnconfirmable(
        trace({ headers: { [name]: fixed } }, { headers: { [name]: rotated } }),
      ))
})
