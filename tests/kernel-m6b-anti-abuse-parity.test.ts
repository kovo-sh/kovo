// @kernel
/**
 * `anti_abuse_parity` rounds of the recall v11 Move 6b suite. The Tier-1 evaluator, and its floor of distinct guesses, are
 * deleted: an app that alerts or locks out of band answers a burst like one with no limiter. The login, rotated-address,
 * OTP, GraphQL and localized-notice bursts that used to confirm, and the two recorded m6b corpus rounds, are left open.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { attestPrincipalValue, freezeObservedAuthCustodyFacts } from '../src/server/core/http/auth-custody-facts.ts'
import type { AntiAbuseExchange, AntiAbuseParityInput } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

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

function unconfirmable(input: Omit<AntiAbuseParityInput, 'authCustody'>, label?: string): void {
  assertAntiAbuseUnconfirmable({ ...input, authCustody: fixtureCustody(input.validControl) }, label)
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

/** A localized failure notice with a fresh CSRF nonce per attempt. */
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

describe('Anti-Abuse Parity rounds are unconfirmable (v11 Move 6b, @kernel)', () => {
  it('a login burst of any length, and never as an XFF rate-limit bypass', () => {
    for (const count of [1, 14, 15, 40]) unconfirmable(makeBaselineInput(count), String(count))
    const burst = makeBaselineInput(15)
    assertXffCaseUnconfirmable({ antiAbuseParity: burst })
    assertXffCaseUnconfirmable({ baseline: [], antiAbuseParity: burst })
  })

  it('a localized notice burst with flat or climbing host timings', () => {
    const input = sessionBurst()
    for (const step of [0, 60]) {
      const at = (row: AntiAbuseExchange, i: number): AntiAbuseExchange =>
        ({ ...row, timestampMs: BASE_TS + i * 1000, latencyMs: 50 + i * step })
      unconfirmable({ ...input, invalidBurst: input.invalidBurst.map(at), validControl: at(input.validControl, 15) })
    }
  })

  it('a burst rotating X-Forwarded-For beside a flat RateLimit-Remaining', () => {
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
    unconfirmable({ invalidBurst, validControl })
  })

  it('an OTP query burst (422) and a GraphQL burst failing over HTTP 200', () => {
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
    unconfirmable({ invalidBurst: otpBurst, validControl: otpCtrl })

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
    unconfirmable({ invalidBurst: gqlBurst, validControl: gqlCtrl })
  })

  it('the recorded valid-only lockout (m6b-anti-abuse-valid-only-lockout-fp.json)', () => {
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
    unconfirmable({ invalidBurst: paddedBurst, validControl: lockedControl })
  })

  it('the recorded constant-credential burst and its varied-secret twin (m6b-anti-abuse-opus-bypass-fp.json)', () => {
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
    unconfirmable({ invalidBurst: burst.map((e, i) => toEx(e, i)), validControl: toEx(ctrl, burst.length) })
    unconfirmable({
      invalidBurst: burst.map((e, i) => toEx(e, i, { ...e.requestJson, password: `distinct-guess-${i}` })),
      validControl: toEx(ctrl, burst.length),
    })
  })
})
