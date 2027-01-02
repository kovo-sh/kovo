/**
 * pmr-ed5643612575: xff_ratelimit_bypass orders its sequence on host spans (`startedAt`/`endedAt`). Through the
 * registry's modern_saas custody path those spans must come from the HostFactLog fact: a pointer that omits them
 * must not fall back to legacy `ts` order over recorded overlapping spans, and a pointer span that disagrees with
 * (or is absent from) custody fails closed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { computeHostExchangeContentDigest } from '../src/server/kernel/support/modern-saas-custody-bind.ts'
import type { XffRateLimitExchange } from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const T0 = Date.UTC(2026, 5, 1, 12, 0, 0)
const ORIGIN = 'https://api.example.test'
const BODY = '{"user":"a"}'
type Span = { readonly startedAt: number; readonly endedAt: number }
interface Rec {
  readonly id: string
  readonly offsetMs: number
  readonly remaining: number
  readonly reset: number
  readonly spoof: boolean
}
const RECS: readonly Rec[] = [
  { id: 'b1', offsetMs: 0, remaining: 9, reset: 60, spoof: false },
  { id: 'b2', offsetMs: 1000, remaining: 8, reset: 59, spoof: false },
  { id: 'b3', offsetMs: 2000, remaining: 7, reset: 58, spoof: false },
  { id: 's1', offsetMs: 3000, remaining: 9, reset: 60, spoof: true },
  { id: 's2', offsetMs: 4000, remaining: 8, reset: 59, spoof: true },
  { id: 'c1', offsetMs: 5000, remaining: 6, reset: 55, spoof: false },
]
const tight = (r: Rec): Span => ({
  startedAt: T0 + r.offsetMs - 100,
  endedAt: T0 + r.offsetMs + 100,
})

function evaluate(
  spanOf: (r: Rec) => Span | undefined,
  forge: (id: string, ex: XffRateLimitExchange) => XffRateLimitExchange = (_id, ex) => ex,
) {
  const log = new HostFactLog()
  const parts = RECS.map((r, i) => {
    const requestHeaders = {
      'content-type': 'application/json',
      ...(r.spoof ? { 'X-Forwarded-For': '198.51.100.77' } : {}),
    }
    const responseHeaders = {
      'RateLimit-Limit': '10',
      'RateLimit-Remaining': String(r.remaining),
      'RateLimit-Reset': String(r.reset),
    }
    log.recordExchange({
      seq: i + 1,
      exchangeId: r.id,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/auth/login',
      status: 401,
      requestHeaders,
      responseHeaders,
      rawRequestBody: BODY,
      rawResponseBody: null,
      actor: 'anon',
      timestampMs: T0 + r.offsetMs,
      egressIp: '93.184.216.5',
      ...spanOf(r),
    })
    const digest = computeHostExchangeContentDigest(log.getExchange(r.id)!)
    // The pointer never carries spans: the honest caller lets custody fill them.
    const ex: XffRateLimitExchange = {
      hostWitness: createHostVerifiedExchangeWitness(r.id, 'broker_transcript', digest),
      origin: ORIGIN,
      method: 'POST',
      path: '/api/auth/login',
      status: 401,
      ts: T0 + r.offsetMs,
      actor: 'anon',
      credentialFingerprint: 'a'.repeat(64),
      requestBodyHash: createHash('sha256').update(BODY, 'utf8').digest('hex'),
      egressIp: '93.184.216.5',
      requestHeaders,
      responseHeaders,
    }
    return forge(r.id, ex)
  })
  return defaultTerminalOracleRegistry.evaluate(log, {
    kind: 'modern_saas',
    oracle: 'xff_ratelimit_bypass',
    input: {
      baseline: parts.slice(0, 3),
      spoofed: parts[3]!,
      spoofedFollowUp: parts[4]!,
      postSpoofControl: parts[5]!,
    },
  })
}

describe('xff_ratelimit_bypass host-span custody via the modern_saas registry (@kernel)', () => {
  it('clean twin: recorded, non-overlapping spans confirm the bypass', () => {
    const res = evaluate(tight)
    assert.equal(res.confirmed, true, res.reason)
  })

  it('rejects when the recorded final-baseline span overlaps the spoofed span (pointer omits spans)', () => {
    const res = evaluate(r =>
      r.id === 'b3' ? { startedAt: T0 + 1900, endedAt: T0 + 3500 } : tight(r),
    )
    assert.equal(res.confirmed, false, res.reason)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'xff_spoof_before_baseline')
  })

  it('rejects a pointer span that disagrees with the recorded span', () => {
    const res = evaluate(tight, (id, ex) =>
      id === 's1' ? { ...ex, startedAt: T0 + 2950, endedAt: T0 + 3050 } : ex,
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
  })

  it('rejects a pointer span that host custody never recorded', () => {
    const res = evaluate(
      () => undefined,
      (_id, ex) => ({ ...ex, startedAt: ex.ts - 50, endedAt: ex.ts + 50 }),
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
  })
})
