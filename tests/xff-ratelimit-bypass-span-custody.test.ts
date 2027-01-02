/**
 * Recorded host spans and the deleted `xff_ratelimit_bypass` oracle: no `modern_saas` pointer over them reaches a verdict,
 * whether the recorded spans are serial (the trace it confirmed), overlap, or were never recorded.
 */
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { computeHostExchangeContentDigest } from '../src/server/kernel/support/modern-saas-custody-bind.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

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

function assertRoundUnconfirmable(spanOf: (r: Rec) => Span | undefined): void {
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
    return {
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
  })
  const [b1, b2, b3, s1, s2, c1] = parts
  const input = { baseline: [b1, b2, b3], spoofed: s1, spoofedFollowUp: s2, postSpoofControl: c1 }
  assertXffCaseUnconfirmable(input, 'span custody', log)
}

describe('xff_ratelimit_bypass over recorded host spans has no Tier-1 evaluator (@kernel)', () => {
  it('recorded, non-overlapping spans', () => assertRoundUnconfirmable(tight))
  it('a final baseline still in flight when the spoofed request left', () =>
    assertRoundUnconfirmable(r =>
      r.id === 'b3' ? { startedAt: T0 + 1900, endedAt: T0 + 3500 } : tight(r),
    ))
  it('no recorded spans', () => assertRoundUnconfirmable(() => undefined))
})
