/**
 * @kernel
 * A limiter keyed on (client IP, query param) hands out a fresh bucket whenever the spoofed arm switches query values.
 * The Tier-1 `xff_ratelimit_bypass` oracle is deleted: neither that trace nor its same-query twin reaches a verdict.
 */
import { describe, it } from 'node:test'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

const T0 = Date.UTC(2026, 5, 1, 12, 0, 0)
const XFF = { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' }

function exchange(
  id: string,
  ts: number,
  path: string,
  remaining: number,
  spoof = false,
) {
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
) {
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

describe('XFF rate-limit query buckets have no Tier-1 evaluator (@kernel)', () => {
  for (const spoofPath of ['/otp?user=a', '/otp?user=b'])
    it(`spoofed arms on ${spoofPath}: no verdict`, () =>
      assertXffCaseUnconfirmable(sequence('/otp?user=a', spoofPath, '/otp?user=a')))
})
