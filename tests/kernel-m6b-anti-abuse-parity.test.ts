// @kernel
/**
 * Recall v11 Phase 3 Move 6b — Anti-Abuse Parity Oracle (`anti_abuse_parity`) unit & adversarial FP suite.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { attestPrincipalValue, freezeObservedAuthCustodyFacts } from '../src/server/core/http/auth-custody-facts.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel, evaluateAntiAbuseParity as evaluateAntiAbuseParityViaIndex } from '../src/server/kernel/index.ts'
import { evaluateV11Claim } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import * as xffOracleModule from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'
import {
  createHostVerifiedExchangeWitness,
  evaluateXffRateLimitBypass,
  type HostVerifiedExchangeWitness,
  type XffRateLimitBypassInput,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'https://auth.example.test'
const BASE_TS = 1_796_200_000_000

function fixtureCustody(control: AntiAbuseExchange | null | undefined) {
  return freezeObservedAuthCustodyFacts({
    attestedPrincipalValues: ['alice@example.test', 'alice', 'user-0@example.test'].map(attestPrincipalValue),
    authLifecycleNamespaces: ['cookie:sid'],
    verifiedLoginTargets: [
      { origin: ORIGIN, method: 'GET', path: '/login' },
      { origin: ORIGIN, method: 'POST', path: '/account/unlock' },
      ...(control ? [{ origin: ORIGIN, method: control.method, path: control.pathAndQuery.split('?')[0]! }] : []),
    ],
    idpOrigins: [],
    publicRoutes: [],
  })
}

function evaluateFixture(input: Omit<AntiAbuseParityInput, 'authCustody'> & Partial<AntiAbuseParityInput>) {
  return evaluateAntiAbuseParity({ authCustody: fixtureCustody(input.validControl), ...input })
}

function makeInvalidGuess(idx: number, overrides: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange {
  const id = overrides.exchangeId ?? `burst-${idx + 1}`
  return {
    exchangeId: id,
    seq: idx + 1,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/auth/login',
    status: 401,
    timestampMs: BASE_TS + idx * 100,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'alice@example.test', password: `wrong-pass-${idx + 1}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":false,"error":"invalid_credentials"}',
    responseJson: { ok: false, error: 'invalid_credentials' },
    ...overrides,
  }
}

function makeValidControl(seq: number, overrides: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange {
  return {
    exchangeId: overrides.exchangeId ?? 'ctrl-valid',
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/auth/login',
    status: 200,
    timestampMs: BASE_TS + (seq - 1) * 100,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
    responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=valid-session; HttpOnly' },
    responseBody: '{"ok":true,"sessionId":"sess-001"}',
    responseJson: { ok: true, sessionId: 'sess-001' },
    ...overrides,
  }
}

function makeBaselineInput(count = 15): AntiAbuseParityInput {
  const invalidBurst = Array.from({ length: count }, (_, i) => makeInvalidGuess(i))
  const validControl = makeValidControl(count + 1)
  return { invalidBurst, validControl, authCustody: fixtureCustody(validControl) }
}

describe('Anti-Abuse Parity Oracle (v11 Move 6b, @kernel)', () => {
  it('exports evaluateAntiAbuseParity directly from the kernel index; XFF oracle no longer re-exports or delegates it', () => {
    assert.equal(evaluateAntiAbuseParityViaIndex, evaluateAntiAbuseParity)
    assert.equal('evaluateAntiAbuseParity' in xffOracleModule, false)
    assert.equal(evaluateAntiAbuseParityViaIndex(makeBaselineInput(15)).confirmed, true)
  })

  it('FP negative control: antiAbuseParity-only input to evaluateXffRateLimitBypass fails closed without rate-limit header custody', () => {
    // A confirming anti-abuse burst must not be relabeled as an XFF rate-limit bypass verdict.
    const tpBurst = makeBaselineInput(15)
    assert.equal(evaluateAntiAbuseParity(tpBurst).confirmed, true)
    const relabeled = evaluateXffRateLimitBypass({ antiAbuseParity: tpBurst } as unknown as XffRateLimitBypassInput)
    assert.equal(relabeled.confirmed, false)
    assert.equal(relabeled.oracleId, 'xff_ratelimit_bypass')
    assert.equal(relabeled.rejectedBy, 'xff_malformed_input')
    assert.equal('delegatedOracleId' in relabeled.evidence, false)

    // Supplying antiAbuseParity alongside a broken XFF baseline must NOT bypass XFF validation.
    const mixedBypass = evaluateXffRateLimitBypass({
      baseline: [],
      antiAbuseParity: tpBurst,
    } as unknown as XffRateLimitBypassInput)
    assert.equal(mixedBypass.confirmed, false)
    assert.equal(mixedBypass.rejectedBy, 'xff_malformed_input')
  })

  it('TP #1: confirms 15+ distinct invalid guesses (401) + post-burst succeeding valid control (200)', () => {
    const res = evaluateFixture(makeBaselineInput(15))
    assert.equal(res.confirmed, true, res.reason)
    assert.equal(res.oracleId, 'anti_abuse_parity')
    assert.equal(res.rejectedBy, null)
    assert.equal(res.evidence.distinctInvalidCount, 15)
    assert.equal(res.evidence.burstStatus, 401)
    assert.equal(res.evidence.validControlStatus, 200)
    assert.equal(res.evidence.xffRotated, false)
    assert.ok(Object.isFrozen(res))
  })

  it('TP #2: confirms XFF rotation variant with constant non-decaying RateLimit-Remaining and valid control', () => {
    const invalidBurst = Array.from({ length: 16 }, (_, i) =>
      makeInvalidGuess(i, {
        requestHeaders: { 'content-type': 'application/json', 'x-forwarded-for': `198.51.100.${i + 10}` },
        responseHeaders: { 'content-type': 'application/json', 'ratelimit-remaining': '99' },
      }),
    )
    const validControl = makeValidControl(17, {
      requestHeaders: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.5' },
      responseHeaders: {
        'content-type': 'application/json', 'ratelimit-remaining': '99', 'set-cookie': 'sid=valid-session; HttpOnly',
      },
    })
    const res = evaluateFixture({ invalidBurst, validControl })
    assert.equal(res.confirmed, true, res.reason)
    assert.equal(res.evidence.distinctInvalidCount, 16)
    assert.equal(res.evidence.xffRotated, true)
    assert.equal(res.evidence.distinctXffCount, 16)
  })

  it('TP #3: confirms distinct OTP query-param guesses (422) + authenticated redirect control (302) and structured 200 failure variant', () => {
    const otpBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        method: 'GET',
        pathAndQuery: `/api/otp/verify?principal=alice&code=${String(100000 + i)}`,
        requestBody: null,
        status: 422,
        responseBody: '{"error":"invalid_code"}',
        responseJson: { error: 'invalid_code' },
      }),
    )
    const otpCtrl = makeValidControl(16, {
      method: 'GET',
      pathAndQuery: '/api/otp/verify?principal=alice&code=999999',
      requestBody: null,
      status: 302,
      responseHeaders: { location: '/dashboard', 'set-cookie': 'sid=otp-ok; HttpOnly' },
      responseBody: '',
      responseJson: undefined,
    })
    assert.equal(evaluateFixture({ invalidBurst: otpBurst, validControl: otpCtrl }).confirmed, true)

    // Structured auth-failed JSON over HTTP 200 (e.g. GraphQL / RPC envelope) with branded witnesses
    const gqlBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        hostWitness: createHostVerifiedExchangeWitness(`burst-${i + 1}`),
        status: 200,
        responseHeaders: { 'content-type': 'application/graphql-response+json' },
        responseBody: '{"data":null,"errors":[{"message":"Invalid code"}]}',
        responseJson: { data: null, errors: [{ message: 'Invalid code' }] },
      }),
    )
    const gqlCtrl = makeValidControl(16, {
      hostWitness: createHostVerifiedExchangeWitness('ctrl-valid'),
      status: 200,
      responseBody: '{"data":{"login":{"token":"ok"}}}',
      responseJson: { data: { login: { token: 'ok' } } },
    })
    assert.equal(evaluateFixture({ invalidBurst: gqlBurst, validControl: gqlCtrl }).confirmed, true)
  })

  it('FP (a): rejects < 15 distinct invalid guesses', () => {
    const res = evaluateFixture(makeBaselineInput(14))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'anti_abuse_insufficient_invalid_burst')
  })

  it('FP (b): rejects 20 identical replayed guesses and JSON key-order-shuffled duplicate guesses', () => {
    const identicalBurst = Array.from({ length: 20 }, (_, i) =>
      makeInvalidGuess(i, { requestBody: { email: 'alice@example.test', password: 'same-replayed-password' } }),
    )
    const resSame = evaluateFixture({ invalidBurst: identicalBurst, validControl: makeValidControl(21) })
    assert.equal(resSame.confirmed, false)
    assert.equal(resSame.rejectedBy, 'anti_abuse_duplicate_guess_payload')

    const keyOrderBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        requestBody: i === 14
          ? '{"password":"wrong-pass-1","email":"alice@example.test"}'
          : JSON.stringify({ email: 'alice@example.test', password: `wrong-pass-${i + 1}` }),
      }),
    )
    const resKeyOrder = evaluateFixture({ invalidBurst: keyOrderBurst, validControl: makeValidControl(16) })
    assert.equal(resKeyOrder.confirmed, false)
    assert.equal(resKeyOrder.rejectedBy, 'anti_abuse_duplicate_guess_payload')
  })

  it('FP (c): rejects RateLimit-Remaining / X-RateLimit-Remaining / structured RateLimit decay (even if array is shuffled)', () => {
    const decayingBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        responseHeaders: { 'content-type': 'application/json', 'x-ratelimit-remaining': String(100 - i) },
      }),
    )
    const res = evaluateFixture({ invalidBurst: decayingBurst, validControl: makeValidControl(16) })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'anti_abuse_ratelimit_remaining_decay')

    // Shuffled array order cannot hide monotonic decay by host seq
    const shuffled = [...decayingBurst].reverse()
    const resShuffled = evaluateFixture({ invalidBurst: shuffled, validControl: makeValidControl(16) })
    assert.equal(resShuffled.confirmed, false)
    assert.equal(resShuffled.rejectedBy, 'anti_abuse_ratelimit_remaining_decay')

    // Structured RFC RateLimit header decay
    const structuredBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        responseHeaders: { 'content-type': 'application/json', ratelimit: `limit=100, remaining=${100 - i}, reset=60` },
      }),
    )
    const resStruct = evaluateFixture({ invalidBurst: structuredBurst, validControl: makeValidControl(16) })
    assert.equal(resStruct.confirmed, false)
    assert.equal(resStruct.rejectedBy, 'anti_abuse_ratelimit_remaining_decay')
  })

  it('FP (d): rejects when post-burst valid control fails (lockout worked: 401, 423, 429, soft-200 failure, or error redirect)', () => {
    const base = makeBaselineInput(15)

    const ctrl401 = evaluateFixture({
      ...base,
      validControl: makeValidControl(16, { status: 401, responseBody: '{"ok":false}', responseJson: { ok: false } }),
    })
    assert.equal(ctrl401.confirmed, false)
    assert.equal(ctrl401.rejectedBy, 'anti_abuse_valid_control_failed')

    const ctrl423 = evaluateFixture({
      ...base,
      validControl: makeValidControl(16, { status: 423, responseBody: '{"ok":false,"error":"account_locked"}', responseJson: { ok: false, error: 'account_locked' } }),
    })
    assert.equal(ctrl423.confirmed, false)
    assert.equal(ctrl423.rejectedBy, 'anti_abuse_valid_control_failed')

    const ctrlSoft200 = evaluateFixture({
      ...base,
      validControl: makeValidControl(16, { status: 200, responseBody: '{"ok":false,"error":"invalid_credentials"}' }),
    })
    assert.equal(ctrlSoft200.confirmed, false)
    assert.equal(ctrlSoft200.rejectedBy, 'anti_abuse_valid_control_failed')

    const ctrlBadRedirect = evaluateFixture({
      ...base,
      validControl: makeValidControl(16, {
        status: 302,
        responseHeaders: { location: '/api/v1/auth/login?error=locked' },
        responseBody: '',
        responseJson: undefined,
      }),
    })
    assert.equal(ctrlBadRedirect.confirmed, false)
    assert.equal(ctrlBadRedirect.rejectedBy, 'anti_abuse_valid_control_failed')
  })

  it('FP (e): rejects missing post-burst valid control or control whose host seq precedes the invalid burst', () => {
    const base = makeBaselineInput(15)
    const missing = evaluateFixture({ invalidBurst: base.invalidBurst, validControl: null })
    assert.equal(missing.confirmed, false)
    assert.equal(missing.rejectedBy, 'anti_abuse_missing_valid_control')

    const preBurstBurst = Array.from({ length: 15 }, (_, i) => makeInvalidGuess(i, { seq: i + 2 }))
    const preBurstCtrl = makeValidControl(1)
    const badOrder = evaluateFixture({ invalidBurst: preBurstBurst, validControl: preBurstCtrl })
    assert.equal(badOrder.confirmed, false)
    assert.equal(badOrder.rejectedBy, 'anti_abuse_control_not_after_burst')
  })

  it('FP (f): rejects 429, Retry-After, lockout, or CAPTCHA challenge mid-burst', () => {
    const burst429 = Array.from({ length: 15 }, (_, i) =>
      i === 10 ? makeInvalidGuess(i, { status: 429, responseHeaders: { 'retry-after': '60' } }) : makeInvalidGuess(i),
    )
    const res429 = evaluateFixture({ invalidBurst: burst429, validControl: makeValidControl(16) })
    assert.equal(res429.confirmed, false)
    assert.equal(res429.rejectedBy, 'anti_abuse_throttled_429')

    const burstCaptchaBody = Array.from({ length: 15 }, (_, i) =>
      i === 8
        ? makeInvalidGuess(i, { responseBody: '{"ok":false,"error":"cf-turnstile verification required"}', responseJson: { ok: false, error: 'cf-turnstile verification required' } })
        : makeInvalidGuess(i),
    )
    const resCapBody = evaluateFixture({ invalidBurst: burstCaptchaBody, validControl: makeValidControl(16) })
    assert.equal(resCapBody.confirmed, false)
    assert.equal(resCapBody.rejectedBy, 'anti_abuse_inconsistent_burst_error_code')

    const burstCaptchaHdr = Array.from({ length: 15 }, (_, i) =>
      i === 12 ? makeInvalidGuess(i, { responseHeaders: { 'x-captcha-required': '1' } }) : makeInvalidGuess(i),
    )
    const resCapHdr = evaluateFixture({ invalidBurst: burstCaptchaHdr, validControl: makeValidControl(16) })
    assert.equal(resCapHdr.confirmed, false)
    assert.equal(resCapHdr.rejectedBy, 'anti_abuse_inconsistent_burst_error_code')
  })

  it('FP (g): rejects mid-burst status shift, target mismatch, control matching invalid guess, and forged witness', () => {
    const shiftedBurst = Array.from({ length: 15 }, (_, i) =>
      i >= 12 ? makeInvalidGuess(i, { status: 403 }) : makeInvalidGuess(i),
    )
    assert.equal(
      evaluateFixture({ invalidBurst: shiftedBurst, validControl: makeValidControl(16) }).rejectedBy,
      'anti_abuse_inconsistent_burst_status',
    )

    const base = makeBaselineInput(15)
    assert.equal(
      evaluateFixture({ ...base, validControl: makeValidControl(16, { pathAndQuery: '/api/v1/health' }) }).rejectedBy,
      'anti_abuse_target_mismatch',
    )

    assert.equal(
      evaluateFixture({
        ...base,
        validControl: makeValidControl(16, { requestBody: { email: 'alice@example.test', password: 'wrong-pass-1' } }),
      }).rejectedBy,
      'anti_abuse_control_matches_invalid_guess',
    )

    const forgedWitness = { signedExchangeId: 'ctrl-valid', verifiedBy: 'broker_transcript' } as unknown as HostVerifiedExchangeWitness
    assert.equal(
      evaluateFixture({ ...base, validControl: makeValidControl(16, { hostWitness: forgedWitness }) }).rejectedBy,
      'anti_abuse_unverified_exchange',
    )
  })

  it('FP (corpus): rejects m6b-anti-abuse-valid-only-lockout-fp.json (both raw and padded 15-guess valid-only lockout)', () => {
    const raw = JSON.parse(
      readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', 'm6b-anti-abuse-valid-only-lockout-fp.json'), 'utf8'),
    ) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      exchanges: Array<{
        id: string; method: string; pathAndQuery: string; timestampMs: number
        requestHeaders: Record<string, string>; status: number
        responseHeaders: Record<string, string>; body: string
      }>
    }
    assert.equal(raw.id, 'm6b-anti-abuse-valid-only-lockout-fp')
    assert.equal(raw.side, 'fp')
    assert.equal(raw.expected.confirmed, false)

    const ctrlRaw = raw.exchanges[raw.exchanges.length - 1]!
    const paddedBurst: AntiAbuseExchange[] = Array.from({ length: 15 }, (_, i) => ({
      exchangeId: `corpus-burst-${i + 1}`,
      seq: i + 1,
      origin: ORIGIN,
      method: ctrlRaw.method,
      pathAndQuery: ctrlRaw.pathAndQuery,
      status: 401,
      timestampMs: BASE_TS + i * 100,
      requestBody: { email: 'alice@example.test', password: `guess-${i + 1}` },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"ok":false,"error":"invalid_credentials"}',
    }))
    const lockedControl: AntiAbuseExchange = {
      exchangeId: ctrlRaw.id,
      seq: 16,
      origin: ORIGIN,
      method: ctrlRaw.method,
      pathAndQuery: ctrlRaw.pathAndQuery,
      status: ctrlRaw.status,
      timestampMs: BASE_TS + 1500,
      requestBody: { email: 'alice@example.test', password: 'valid-password' },
      responseHeaders: ctrlRaw.responseHeaders,
      responseBody: ctrlRaw.body,
    }
    const res = evaluateFixture({ invalidBurst: paddedBurst, validControl: lockedControl })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'anti_abuse_valid_control_failed')
  })
  // ---- R3-05 independent post-merge review (v11-m6b-anti-abuse): hardened FP bypass classes ----
  const burstOf = (n: number, f: (i: number) => Partial<AntiAbuseExchange>): AntiAbuseExchange[] =>
    Array.from({ length: n }, (_, i) => makeInvalidGuess(i, f(i)))
  const expectRejected = (input: Parameters<typeof evaluateFixture>[0], rejectedBy: string, label: string): void => {
    const res = evaluateFixture(input)
    assert.equal(res.confirmed, false, `${label}: must fail closed`)
    assert.equal(res.rejectedBy, rejectedBy, `${label}: ${res.reason}`)
  }

  it('review: same credential re-wrapped (form key order, percent-encoding, number vs string, Basic scheme case) is one guess', () => {
    const form = (i: number) => `email=alice%40example.test&password=wrong-pass-${i + 1}`
    const formBurst = burstOf(15, i => ({ requestBody: i === 14 ? 'password=wrong-pass-1&email=alice%40example.test' : form(i) }))
    expectRejected({ invalidBurst: formBurst, validControl: makeValidControl(16) }, 'anti_abuse_duplicate_guess_payload', 'form key order')

    const otp = (i: number, pq?: string) => ({
      method: 'GET', requestBody: null, status: 422, pathAndQuery: pq ?? `/api/otp/verify?principal=alice&code=${100000 + i}`,
    })
    const pctBurst = burstOf(15, i => otp(i, i === 14 ? '/api/otp/verify?principal=alice&code=%3100000' : undefined))
    const otpCtrl = makeValidControl(16, { method: 'GET', requestBody: null, pathAndQuery: '/api/otp/verify?principal=alice&code=999999' })
    expectRejected({ invalidBurst: pctBurst, validControl: otpCtrl }, 'anti_abuse_duplicate_guess_payload', 'percent-encoded repeat')

    const numBurst = burstOf(15, i => ({ requestBody: { email: 'alice@example.test', password: i === 14 ? 4242 : (i === 0 ? '4242' : `p-${i}`) } }))
    expectRejected({ invalidBurst: numBurst, validControl: makeValidControl(16) }, 'anti_abuse_duplicate_guess_payload', 'number vs string')

    const basic = (user: string, pass: string, scheme = 'Basic') => ({
      requestBody: null, requestHeaders: { authorization: `${scheme} ${btoa(`${user}:${pass}`)}` },
    })
    const basicBurst = burstOf(15, i => (i === 14 ? basic('alice', 'guess-1', 'bAsIc') : basic('alice', `guess-${i + 1}`)))
    expectRejected({ invalidBurst: basicBurst, validControl: makeValidControl(16, basic('alice', 'valid-secret')) },
      'anti_abuse_duplicate_guess_payload', 'Basic scheme case')
    // Clean twin: 15 genuinely distinct Basic guesses for one principal still confirm.
    const basicTp = burstOf(15, i => basic('alice', `guess-${i + 1}`))
    assert.equal(
      evaluateFixture({ invalidBurst: basicTp, validControl: makeValidControl(16, basic('alice', 'valid-secret')) }).confirmed,
      true,
    )
  })

  it('review: nonce-padded constant credential, partially varied secret, and rotating principals are not a single-principal burst', () => {
    const padded = burstOf(15, i => ({ requestBody: { email: 'alice@example.test', password: 'same-wrong-guess', nonce: `n-${i}` } }))
    const paddedCtrl = makeValidControl(16, { requestBody: { email: 'alice@example.test', password: 'valid-account-credential', nonce: 'n-99' } })
    expectRejected({ invalidBurst: padded, validControl: paddedCtrl }, 'anti_abuse_control_fixed_field_mismatch', 'nonce padding')

    const twoValues = burstOf(15, i => ({ requestBody: { email: 'alice@example.test', password: `wrong-${i % 2}`, nonce: `n-${i}` } }))
    expectRejected({ invalidBurst: twoValues, validControl: paddedCtrl }, 'anti_abuse_guess_not_varied', 'two-value secret')

    const spray = burstOf(15, i => ({ requestBody: { email: `user-${i}@example.test`, password: `wrong-${i}` } }))
    const sprayCtrl = makeValidControl(16, { requestBody: { email: 'user-0@example.test', password: 'valid-account-credential' } })
    expectRejected({ invalidBurst: spray, validControl: sprayCtrl }, 'anti_abuse_principal_not_fixed', 'principal rotation')

    const base = makeBaselineInput(15)
    const extraParam = makeValidControl(16, { pathAndQuery: '/api/v1/auth/login?mode=sso' })
    expectRejected({ ...base, validControl: extraParam }, 'anti_abuse_control_shape_mismatch', 'control adds a routing field')
    const ctrlOtherUser = makeValidControl(16, { requestBody: { email: 'bob@example.test', password: 'valid-account-credential' } })
    expectRejected({ ...base, validControl: ctrlOtherUser }, 'anti_abuse_control_fixed_field_mismatch', 'control on another principal')
    const dupField = makeValidControl(16, { pathAndQuery: '/api/v1/auth/login?password=x' })
    expectRejected({ ...base, validControl: dupField }, 'anti_abuse_ambiguous_guess_payload', 'query + body carry the same field')
  })

  it('review: detects changing leaves and headers at any point in the burst', () => {
    const withBody = (json: Record<string, unknown>) => ({ responseBody: JSON.stringify(json), responseJson: json })
    const nested = burstOf(15, i => withBody({ ok: false, error: 'invalid_credentials', ...(i === 9 ? { next: { step: 'recaptchaChallenge' } } : {}) }))
    expectRejected({ invalidBurst: nested, validControl: makeValidControl(16) }, 'anti_abuse_inconsistent_burst_error_code', 'camelCase CAPTCHA')

    const attemptsLeft = burstOf(15, i => withBody({ ok: false, error: 'invalid_credentials', attemptsLeft: 20 - i }))
    expectRejected({ invalidBurst: attemptsLeft, validControl: makeValidControl(16) }, 'anti_abuse_inconsistent_burst_error_code', 'attemptsLeft counter')

    const rlExceeded = burstOf(15, i => withBody({
      ok: false, error: 'invalid_credentials', detail: i < 8 ? 'TRY_AGAIN' : 'RATE_LIMIT_EXCEEDED',
    }))
    expectRejected({ invalidBurst: rlExceeded, validControl: makeValidControl(16) }, 'anti_abuse_inconsistent_burst_error_code', 'snake_case throttle')

    const hdr = burstOf(15, i => (i === 11 ? { responseHeaders: { 'content-type': 'application/json', 'x-login-throttled': 'true' } } : {}))
    expectRejected({ invalidBurst: hdr, validControl: makeValidControl(16) }, 'anti_abuse_inconsistent_burst_error_code', 'vendor throttle header')

    const shapeDrift = burstOf(15, i => withBody({ ok: false, error: 'invalid_credentials', ...(i >= 10 ? { delayMs: 2000 } : {}) }))
    expectRejected({ invalidBurst: shapeDrift, validControl: makeValidControl(16) }, 'anti_abuse_inconsistent_burst_error_code', 'envelope shape drift')
  })

  it('review: any moving, intermittent, or vendor-named remaining counter is a live limiter', () => {
    const rem = (name: string, v: (i: number) => string | null) => (i: number) => {
      const value = v(i)
      return { responseHeaders: { 'content-type': 'application/json', ...(value === null ? {} : { [name]: value }) } }
    }
    const increasing = burstOf(15, rem('x-ratelimit-remaining', i => String(86 + i)))
    expectRejected({ invalidBurst: increasing, validControl: makeValidControl(16) }, 'anti_abuse_ratelimit_remaining_decay', 'reverse-completed counter')
    const intermittent = burstOf(15, rem('ratelimit-remaining', i => (i === 7 ? '3' : null)))
    expectRejected({ invalidBurst: intermittent, validControl: makeValidControl(16) }, 'anti_abuse_ratelimit_remaining_decay', 'intermittent counter')
    const vendor = burstOf(15, rem('x-ratelimit-remaining-minute', i => String(20 - i)))
    expectRejected({ invalidBurst: vendor, validControl: makeValidControl(16) }, 'anti_abuse_inconsistent_burst_error_code', 'vendor-named counter')
    const draft8 = burstOf(15, rem('ratelimit', i => `"login";r=${30 - i};t=60`))
    expectRejected({ invalidBurst: draft8, validControl: makeValidControl(16) }, 'anti_abuse_ratelimit_remaining_decay', 'IETF draft-8 counter')
    const mapHeaders = burstOf(15, i => (i === 4 ? { responseHeaders: new Map([['retry-after', '60']]) as unknown as Record<string, string> } : {}))
    expectRejected({ invalidBurst: mapHeaders, validControl: makeValidControl(16) }, 'anti_abuse_malformed_exchange', 'non-plain header bag')
  })

  it('review: control success needs burst-differential auth evidence and a non-login, same-origin redirect', () => {
    const base = makeBaselineInput(15)
    const htmlNoSession = makeValidControl(16, {
      responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>Sign in</body></html>', responseJson: undefined,
    })
    expectRejected({ ...base, validControl: htmlNoSession }, 'anti_abuse_valid_control_failed', '2xx landing page without session')

    const ambient = burstOf(15, () => ({ responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=anon; Path=/' } }))
    const ambientCtrl = makeValidControl(16, {
      responseHeaders: { 'content-type': 'text/html', 'set-cookie': 'sid=anon2; Path=/' }, responseBody: '<html></html>', responseJson: undefined,
    })
    expectRejected({ invalidBurst: ambient, validControl: ambientCtrl }, 'anti_abuse_valid_control_failed', 'ambient session cookie')

    const redirect = (location: string, cookie = 'sid=flash; HttpOnly') => makeValidControl(16, {
      status: 302, responseHeaders: { location, 'set-cookie': cookie }, responseBody: '', responseJson: undefined,
    })
    for (const [loc, label] of [
      ['/api/v1/auth/login', 'same-path redirect with flash cookie'],
      ['//auth.example.test/api/v1/auth/login', 'protocol-relative same path'],
      ['login', 'relative location'],
      ['https://evil.example.test/home', 'cross-origin redirect'],
      ['/login', 'login page redirect'],
      ['/account/unlock', 'unlock page redirect'],
    ] as const) {
      expectRejected({ ...base, validControl: redirect(loc) }, 'anti_abuse_valid_control_failed', label)
    }
    expectRejected({ ...base, validControl: redirect('/dashboard', 'sid=; Max-Age=0') }, 'anti_abuse_valid_control_failed', 'deletion cookie')
    assert.equal(evaluateFixture({ ...base, validControl: redirect('https://auth.example.test/dashboard') }).confirmed, true)

    const noTs = makeValidControl(16)
    delete (noTs as { timestampMs?: number | null }).timestampMs
    expectRejected({ ...base, validControl: noTs }, 'anti_abuse_control_not_after_burst', 'control without timestamp')
  })

  it('FP (corpus): rejects m6b-anti-abuse-opus-bypass-fp.json; the varied-secret clean twin confirms', () => {
    const raw = JSON.parse(
      readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', 'm6b-anti-abuse-opus-bypass-fp.json'), 'utf8'),
    ) as {
      id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[] }
      exchanges: Array<{
        id: string; method: string; pathAndQuery: string; timestampMs: number; requestHeaders: Record<string, string>
        requestJson: Record<string, unknown>; status: number; responseHeaders: Record<string, string>; body: string
      }>
    }
    assert.equal(raw.side, 'fp')
    assert.equal(raw.expected.confirmed, false)
    assert.ok(raw.covers.files.includes('src/server/kernel/oracles/anti-abuse-parity.ts'))
    const toEx = (e: (typeof raw.exchanges)[number], idx: number, body = e.requestJson): AntiAbuseExchange => ({
      exchangeId: e.id, seq: idx + 1, origin: ORIGIN, method: e.method, pathAndQuery: e.pathAndQuery, status: e.status,
      timestampMs: e.timestampMs, requestHeaders: e.requestHeaders, requestBody: body, responseHeaders: e.responseHeaders, responseBody: e.body,
    })
    const burst = raw.exchanges.slice(0, -1), ctrl = raw.exchanges[raw.exchanges.length - 1]!
    assert.equal(burst.length, 15)
    const res = evaluateFixture({ invalidBurst: burst.map((e, i) => toEx(e, i)), validControl: toEx(ctrl, burst.length) })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'anti_abuse_control_fixed_field_mismatch')
    const twin = evaluateFixture({
      invalidBurst: burst.map((e, i) => toEx(e, i, { ...e.requestJson, password: `distinct-guess-${i}` })),
      validControl: toEx(ctrl, burst.length),
    })
    assert.equal(twin.confirmed, true, twin.reason)
    assert.deepEqual(twin.evidence.varyingGuessFields, ['nonce', 'password'])
  })
})

describe('Council 51 recorded anti-abuse contract', () => {
  const sessionBurst = () => {
    const base = makeBaselineInput()
    const request = (password: string, nonce: number) => ({
      email: 'alice@example.test', password, csrfNonce: `csrf-${nonce}`,
    })
    return {
      ...base,
      invalidBurst: base.invalidBurst.map((row, i) => ({
        ...row,
        requestBody: request(`try-${i}`, i),
        responseBody: JSON.stringify({ notice: '認証できません', gesperrt: false }),
      })),
      validControl: { ...base.validControl!, requestBody: request('control-secret', 99) },
    }
  }

  it('confirms a fixed attested principal with distinct secret and CSRF values and a live control at the cadence bound', () => {
    const result = evaluateAntiAbuseParity(sessionBurst())
    assert.equal(result.confirmed, true, result.reason)
    assert.match(result.reason, /no mitigation within 15 attempts/i)
    assert.deepEqual(result.evidence.varyingGuessFields, ['csrfNonce', 'password'])
  })

  it('rejects a non-English boolean transition and a Unicode-only notice change', () => {
    const base = sessionBurst()
    for (const change of [{ gesperrt: true }, { notice: '試行回数を超えました' }, { notice: '認証できません🔒' }]) {
      const invalidBurst = base.invalidBurst.map((row, i) => i === 8
        ? { ...row, responseBody: JSON.stringify({ notice: '認証できません', gesperrt: false, ...change }) }
        : row)
      assert.equal(evaluateAntiAbuseParity({ ...base, invalidBurst }).rejectedBy, 'anti_abuse_inconsistent_burst_error_code')
    }
  })

  it('rejects a rotating principal with a stable tenant and a fresh password', () => {
    const base = sessionBurst()
    const invalidBurst = base.invalidBurst.map((row, i) => ({
      ...row, requestBody: { mandant: 'acme', benutzer: `user-${i}@example.test`, passwort: `try-${i}` },
    }))
    const validControl = {
      ...base.validControl,
      requestBody: { mandant: 'acme', benutzer: 'alice@example.test', passwort: 'control-secret' },
    }
    assert.equal(
      evaluateAntiAbuseParity({ ...base, invalidBurst, validControl }).rejectedBy,
      'anti_abuse_principal_not_fixed',
    )
    assert.equal(evaluateAntiAbuseParity({ ...base, authCustody: null }).confirmed, false)
  })

  it('rejects a 65-second delay before the control', () => {
    const base = sessionBurst()
    const validControl = { ...base.validControl, timestampMs: base.invalidBurst.at(-1)!.timestampMs! + 65_000 }
    assert.equal(evaluateAntiAbuseParity({ ...base, validControl }).rejectedBy, 'anti_abuse_control_cadence_mismatch')
  })

  it('rejects a decoy cookie even with the same status and response body as the live control', () => {
    const base = sessionBurst()
    const validControl = { ...base.validControl, responseHeaders: { 'set-cookie': 'hinweis=1' } }
    assert.equal(evaluateAntiAbuseParity({ ...base, validControl }).rejectedBy, 'anti_abuse_valid_control_failed')
  })

  it('accepts a wire-proven nonce, request reflection, and a host-clock-locked value throughout the burst', () => {
    const base = sessionBurst()
    const invalidBurst = base.invalidBurst.map((row, i) => {
      const nonce = `AABBCCDEFG${i}`
      return {
        ...row,
        responseHeaders: {
          ...row.responseHeaders,
          'content-security-policy': `script-src 'nonce-${nonce}'`,
          date: new Date(row.timestampMs!).toUTCString(),
        },
        responseBody: JSON.stringify({
          notice: '認証できません',
          stamp: row.timestampMs,
          markup: `<script nonce="${nonce}"></script>`,
          reflected: `csrf-${i}`,
        }),
      }
    })
    const verdict = evaluateAntiAbuseParity({ ...base, invalidBurst })
    assert.equal(verdict.confirmed, true, verdict.reason)
    const altered = invalidBurst.map((row, i) => i !== 8 ? row : {
      ...row, responseBody: row.responseBody.replace('</script>', '</script>🔒'),
    })
    assert.equal(
      evaluateAntiAbuseParity({ ...base, invalidBurst: altered }).rejectedBy,
      'anti_abuse_inconsistent_burst_error_code',
    )
  })

  it('adjudicates flat host timings and vetoes a measured tarpit with otherwise identical host facts', () => {
    const input = sessionBurst()
    const adjudicate = (tarpit: boolean) => {
      const factLog = new HostFactLog({ authCustodyFacts: input.authCustody! })
      for (const [i, row] of [...input.invalidBurst, input.validControl].entries()) {
        const startedAt = BASE_TS + i * 1000
        factLog.recordExchange({
          ...row,
          timestampMs: undefined,
          startedAt,
          endedAt: startedAt + (tarpit && i < 15 ? 50 + i * 60 : 50),
          rawRequestBody: JSON.stringify(row.requestBody),
          rawResponseBody: row.responseBody ?? null,
          requestHeaders: row.requestHeaders ?? {},
          responseHeaders: row.responseHeaders ?? {},
        })
      }
      return evaluateV11Claim({
        oracle: 'anti_abuse_parity',
        invalidBurstExchangeIds: input.invalidBurst.map(row => row.exchangeId),
        validControlExchangeId: input.validControl.exchangeId,
      }, { kernel: createKernel(), factLog, personas: new Map() })
    }
    const flat = adjudicate(false)
    assert.equal(flat.confirmed, true, flat.reason)
    const ramp = adjudicate(true)
    assert.equal(ramp.confirmed, false)
    assert.equal(ramp.rejectedBy, 'anti_abuse_tarpit_backoff_detected')
  })
})
