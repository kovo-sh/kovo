// @kernel
/**
 * `anti_abuse_parity` control chronology on host event order (<1s, $0). Completion `seq` is stamped when a response
 * lands, so `control.seq > every guess.seq` never proved the control was sent after the last guess reached the limiter.
 * A control handed off while a guess was still in flight (a straddle) rejects; a control sent after every guess landed
 * confirms; one-sided / partial stamps fail closed; wholly unstamped legacy inputs keep the seq-only order.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'

const ORIGIN = 'https://auth.fixture-a.test'
const PATH = '/api/v1/auth/login'
const BASE_TS = 1_796_300_000_000
const JSON_HDRS = { 'content-type': 'application/json' }

function custody() {
  return freezeObservedAuthCustodyFacts({
    attestedPrincipalValues: [attestPrincipalValue('member@fixture-a.test')],
    authLifecycleNamespaces: ['cookie:sid'],
    verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: PATH }],
    idpOrigins: [],
    publicRoutes: [],
  })
}

/** Guess `i`: sent at tick `2i+1`, landed at tick `2i+2` (sequential burst) unless overridden. */
function guess(i: number, o: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange {
  return {
    exchangeId: `burst-${i + 1}`,
    seq: i + 1,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: PATH,
    status: 401,
    timestampMs: BASE_TS + i * 100,
    sentOrder: 2 * i + 1,
    doneOrder: 2 * i + 2,
    requestHeaders: JSON_HDRS,
    requestBody: { email: 'member@fixture-a.test', password: `wrong-guess-${i + 1}` },
    responseHeaders: JSON_HDRS,
    responseBody: '{"ok":false,"error":"invalid_credentials"}',
    ...o,
  }
}

function control(o: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange {
  return {
    exchangeId: 'ctrl-valid',
    seq: 16,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: PATH,
    status: 200,
    timestampMs: BASE_TS + 15 * 100,
    sentOrder: 31,
    doneOrder: 32,
    requestHeaders: JSON_HDRS,
    requestBody: { email: 'member@fixture-a.test', password: 'fixture-seed-credential' },
    responseHeaders: { ...JSON_HDRS, 'set-cookie': 'sid=fresh-session; HttpOnly' },
    responseBody: '{"ok":true,"sessionId":"sess-001"}',
    ...o,
  }
}

const burst = (patch: (i: number) => Partial<AntiAbuseExchange> = () => ({})) =>
  Array.from({ length: 15 }, (_, i) => guess(i, patch(i)))
const evaluate = (invalidBurst: readonly AntiAbuseExchange[], validControl: AntiAbuseExchange) =>
  evaluateAntiAbuseParity({ invalidBurst, validControl, authCustody: custody() })

describe('anti_abuse_parity control chronology on host event order (@kernel)', () => {
  it('TP: a control handed off after every guess landed confirms', () => {
    const r = evaluate(burst(), control())
    assert.equal(r.confirmed, true, r.reason)
  })

  it('FP: the last guess lands after the control was sent (completion seq still ordered) -> rejects', () => {
    // Guess 15 sent at tick 29, control sent at tick 30, guess 15 lands at 31, control lands at 32: seq 15 < 16.
    const straddled = burst(i => (i === 14 ? { doneOrder: 31 } : {}))
    const r = evaluate(straddled, control({ sentOrder: 30, doneOrder: 32 }))
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'anti_abuse_control_not_after_burst', r.reason)
  })

  it('FP: a control sent concurrently with the whole burst (one tick) rejects', () => {
    const concurrent = burst(i => ({ sentOrder: i + 1, doneOrder: 40 + i }))
    const r = evaluate(concurrent, control({ sentOrder: 16, doneOrder: 60 }))
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'anti_abuse_control_not_after_burst', r.reason)
  })

  it('fail closed: an unstamped control or one unstamped / malformed guess beside stamped arms rejects', () => {
    const unstampedCtrl = evaluate(burst(), control({ sentOrder: null, doneOrder: null }))
    assert.equal(
      unstampedCtrl.rejectedBy,
      'anti_abuse_control_not_after_burst',
      unstampedCtrl.reason,
    )
    const oneUnstamped = evaluate(
      burst(i => (i === 3 ? { sentOrder: null, doneOrder: null } : {})),
      control(),
    )
    assert.equal(oneUnstamped.rejectedBy, 'anti_abuse_control_not_after_burst', oneUnstamped.reason)
    const inverted = evaluate(
      burst(i => (i === 7 ? { sentOrder: 16, doneOrder: 15 } : {})),
      control(),
    )
    assert.equal(inverted.rejectedBy, 'anti_abuse_control_not_after_burst', inverted.reason)
  })

  it('legacy: wholly unstamped arms keep the completion-seq order (no TP loss on unstamped transcripts)', () => {
    const bare = { sentOrder: undefined, doneOrder: undefined }
    const r = evaluate(
      burst(() => bare),
      control(bare),
    )
    assert.equal(r.confirmed, true, r.reason)
  })
})
