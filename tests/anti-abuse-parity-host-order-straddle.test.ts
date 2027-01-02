// @kernel
/**
 * `anti_abuse_parity` control chronology on host event order: a control handed off after every guess landed, one straddling
 * an in-flight guess, and partly stamped arms. No Tier-1 evaluator judges them any more; each sealed round is left open
 * for Tier 2. The prove host itself still refuses a straddle (`prove-anti-abuse-parity-settlement.test.ts`).
 */
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type { AntiAbuseExchange } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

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
const unconfirmable = (
  invalidBurst: readonly AntiAbuseExchange[],
  validControl: AntiAbuseExchange,
) => assertAntiAbuseUnconfirmable({ invalidBurst, validControl, authCustody: custody() })

describe('anti_abuse_parity control chronology is unconfirmable (@kernel)', () => {
  it('a control handed off after every guess landed, which used to confirm', () => {
    unconfirmable(burst(), control())
  })

  it('wholly unstamped arms in completion order, which used to confirm', () => {
    const bare = { sentOrder: undefined, doneOrder: undefined }
    unconfirmable(
      burst(() => bare),
      control(bare),
    )
  })

  it('a straddling, concurrent or unstamped control', () => {
    const straddled = burst(i => (i === 14 ? { doneOrder: 31 } : {}))
    unconfirmable(straddled, control({ sentOrder: 30, doneOrder: 32 }))
    const concurrent = burst(i => ({ sentOrder: i + 1, doneOrder: 40 + i }))
    unconfirmable(concurrent, control({ sentOrder: 16, doneOrder: 60 }))
    unconfirmable(burst(), control({ sentOrder: null, doneOrder: null }))
  })
})
