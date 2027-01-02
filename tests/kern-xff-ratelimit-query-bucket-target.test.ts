/**
 * @kernel
 * Confirmation-kernel test: `evaluateXffRateLimitBypass` target identity must bind the query
 * string. A limiter keyed on (client IP, query param) that ignores X-Forwarded-For hands out a
 * fresh bucket whenever the spoofed arm switches query values, which is not an XFF bypass.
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
const XFF = { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' }

function exchange(
  id: string,
  ts: number,
  path: string,
  remaining: number,
  spoof = false,
): XffRateLimitExchange {
  return {
    hostWitness: createHostVerifiedExchangeWitness(id, 'broker_transcript'),
    ts,
    origin: 'https://api.example.test',
    method: 'POST',
    path,
    status: 200,
    actor: 'anon',
    credentialFingerprint: 'a'.repeat(64),
    requestBodyHash: '1'.repeat(32),
    egressIp: '93.184.216.10',
    requestHeaders: spoof ? XFF : { 'content-type': 'application/json' },
    responseHeaders: { RateLimit: `limit=10, remaining=${remaining}, reset=60` },
  }
}

function sequence(
  baselinePath: string,
  spoofPath: string,
  controlPath: string,
): XffRateLimitBypassInput {
  return {
    baseline: [
      exchange('qb-b1', T0, baselinePath, 9),
      exchange('qb-b2', T0 + 500, baselinePath, 8),
      exchange('qb-b3', T0 + 1000, baselinePath, 7),
    ],
    spoofed: exchange('qb-s1', T0 + 1500, spoofPath, 9, true),
    spoofedFollowUp: exchange('qb-s2', T0 + 2000, spoofPath, 8, true),
    postSpoofControl: exchange('qb-c1', T0 + 2500, controlPath, 6),
  }
}

describe('XFF rate-limit target identity binds the query string (@kernel)', () => {
  it('clean twin: identical /otp?user=a across every arm still confirms', () => {
    const res = evaluateXffRateLimitBypass(sequence('/otp?user=a', '/otp?user=a', '/otp?user=a'))
    assert.equal(res.confirmed, true)
    assert.equal(res.rejectedBy, null)
  })

  it('rejects spoofed arms on a different query-keyed bucket (/otp?user=b) as target_mismatch', () => {
    const res = evaluateXffRateLimitBypass(sequence('/otp?user=a', '/otp?user=b', '/otp?user=a'))
    assert.equal(
      res.confirmed,
      false,
      `query-keyed fresh bucket credited as XFF bypass: ${res.reason}`,
    )
    assert.equal(res.rejectedBy, 'xff_target_mismatch')
  })
})
