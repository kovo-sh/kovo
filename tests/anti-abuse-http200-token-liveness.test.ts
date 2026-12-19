// @kernel
/**
 * C107 W0 (R3-05) `anti_abuse_parity` transport-envelope plane (`kernel/support/anti-abuse-envelope.ts`): typed-code
 * HTTP-200 denial bursts (opaque numeric codes fail closed), self-churn variance masking with the zero-echoed-prior-value
 * veto, and JSON-body token liveness through a principal-owned readback. Replays the `c107Pins` of
 * `tests/parity/corpus/r305-c107-anti-abuse-*.json` (each FP beside a confirming clean twin) plus unit edge cases.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/index.ts'
import {
  readbackPair,
  withLivenessReplay,
  type ReadbackRoute,
} from './helpers/anti-abuse-negative-control.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const ORIGIN = 'https://auth.example.test'
const LOGIN = '/api/v1/auth/login'
const BASE_TS = 1_796_200_000_000
const custody = (publicRoutes: { origin: string; method: string; path: string }[] = []) =>
  freezeObservedAuthCustodyFacts({
    verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: LOGIN }],
    attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
    authLifecycleNamespaces: ['cookie:sid', 'header:authorization'],
    idpOrigins: [],
    publicRoutes,
  })
const authCustody = custody()

interface C107Pin {
  id: string
  side: 'fp' | 'tp'
  input: Omit<AntiAbuseParityInput, 'authCustody'>
  expected: { confirmed: boolean; rejectedBy: string | null }
}
const cases = readdirSync(CORPUS_DIR)
  .filter(f => /^r305-c107-anti-abuse-.*\.json$/.test(f))
  .sort()
  .map(
    f =>
      JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
        id: string
        side: string
        covers: { files: string[] }
        c107Pins: C107Pin[]
      },
  )

const hex = (tag: string) => createHash('sha256').update(tag).digest('hex').slice(0, 32)
const TOKEN = hex('minted-token')
const DENIED = '{"ok":false,"error":"invalid_credentials"}'
const guess = (i: number, over: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
  exchangeId: `g-${i}`,
  seq: i + 1,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: LOGIN,
  status: 401,
  timestampMs: BASE_TS + i * 1000,
  latencyMs: 50,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: { email: 'alice@example.test', password: `wrong-${i}` },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: DENIED,
  ...over,
})
const burst = (over: (i: number) => Partial<AntiAbuseExchange> = () => ({})) =>
  Array.from({ length: 15 }, (_, i) => guess(i, over(i)))
const tokenControl = (over: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
  exchangeId: 'ctrl',
  seq: 16,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: LOGIN,
  status: 200,
  timestampMs: BASE_TS + 15_000,
  latencyMs: 50,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: `{"access_token":"${TOKEN}","token_type":"Bearer","user":{"id":7}}`,
  ...over,
})
const readback = (over: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
  exchangeId: 'readback',
  seq: 17,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/v1/me',
  status: 200,
  timestampMs: BASE_TS + 16_000,
  latencyMs: 50,
  requestHeaders: { authorization: `Bearer ${TOKEN}` },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"id":7,"email":"alice@example.test"}',
  ...over,
})
/** The readback rides with its host negative control (`route`: how the readback route answers it). */
const run = (
  invalidBurst: AntiAbuseExchange[],
  validControl: AntiAbuseExchange,
  rb: AntiAbuseExchange | null,
  facts = authCustody,
  route: ReadbackRoute = 'token_bound',
) =>
  evaluateAntiAbuseParity({
    invalidBurst,
    validControl,
    authCustody: facts,
    tokenReadback: rb && readbackPair(rb, TOKEN, route),
  })
const FAILED = 'anti_abuse_valid_control_failed'

describe('anti_abuse_parity typed HTTP-200 denial, self-churn mask, body-token liveness (@kernel)', () => {
  it('ships rejecting FP corpus cases, each with FP variants and a confirming clean twin', () => {
    assert.ok(cases.length >= 4)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.ok(c.covers.files.includes('src/server/kernel/support/anti-abuse-envelope.ts'), c.id)
      assert.ok(
        c.c107Pins.some(p => p.side === 'fp'),
        c.id,
      )
      assert.ok(
        c.c107Pins.some(p => p.side === 'tp' && p.expected.confirmed),
        c.id,
      )
    }
  })
  for (const c of cases)
    for (const p of c.c107Pins)
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        const v = evaluateAntiAbuseParity({ ...withLivenessReplay(p.input), authCustody })
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
        assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      })

  it('a body token with an ordered principal readback confirms; without the readback it never does', () => {
    assert.equal(run(burst(), tokenControl(), readback()).confirmed, true)
    assert.equal(run(burst(), tokenControl(), null).rejectedBy, FAILED)
  })

  it('rejects a readback host-ordered before the control, or reusing a burst exchange id', () => {
    assert.equal(run(burst(), tokenControl(), readback({ seq: 16 })).rejectedBy, FAILED)
    const early = tokenControl({ seq: 18 })
    assert.equal(run(burst(), early, readback()).rejectedBy, FAILED)
    assert.equal(run(burst(), tokenControl(), readback({ exchangeId: 'g-3' })).rejectedBy, FAILED)
  })

  it('rejects a readback that also sends a cookie, a non-bearer scheme, or another token', () => {
    const headers = (h: Readonly<Record<string, string>>) => readback({ requestHeaders: h })
    const variants: Record<string, string>[] = [
      { authorization: `Bearer ${TOKEN}`, cookie: 'sid=other-session' },
      { authorization: `Basic ${TOKEN}` },
      { authorization: `Bearer ${TOKEN}-other` },
    ]
    for (const h of variants)
      assert.equal(run(burst(), tokenControl(), headers(h)).rejectedBy, FAILED, JSON.stringify(h))
  })

  it('rejects a token the burst already carried, a token echoed from a request, and a stale burst token path', () => {
    const leaked = burst(() => ({ responseBody: `{"ok":false,"hint":"${TOKEN}"}` }))
    assert.equal(run(leaked, tokenControl(), readback()).rejectedBy, FAILED)
    const echoed = tokenControl({
      requestBody: { email: 'alice@example.test', password: TOKEN },
    })
    assert.equal(run(burst(), echoed, readback()).confirmed, false) // the guess field also repeats
    const tokenPath = burst(i => ({
      responseBody: `{"ok":false,"access_token":"${hex(`anon-${i}`)}"}`,
    }))
    assert.equal(run(tokenPath, tokenControl(), readback()).confirmed, false)
  })

  it('rejects a readback on the login route, a custody public route, or another origin', () => {
    assert.equal(
      run(burst(), tokenControl(), readback({ method: 'POST', pathAndQuery: LOGIN })).rejectedBy,
      FAILED,
    )
    const pub = custody([{ origin: ORIGIN, method: 'GET', path: '/api/v1/me' }])
    assert.equal(run(burst(), tokenControl(), readback(), pub).rejectedBy, FAILED)
    assert.equal(
      run(burst(), tokenControl(), readback({ origin: 'https://other.example.test' })).rejectedBy,
      FAILED,
    )
  })

  it('rejects a token whose own claims carry the principal (a claims echo needs no session)', () => {
    const seg = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
    const jwt = `${seg({ alg: 'HS256' })}.${seg({ email: 'alice@example.test', mfa: 'pending' })}.${hex('sig')}`
    const control = tokenControl({ responseBody: `{"access_token":"${jwt}"}` })
    const rb = readback({ requestHeaders: { authorization: `Bearer ${jwt}` } })
    const pair = readbackPair(rb, jwt, 'token_bound')
    const v = evaluateAntiAbuseParity({
      invalidBurst: burst(),
      validControl: control,
      authCustody,
      tokenReadback: pair,
    })
    assert.equal(v.rejectedBy, FAILED)
  })

  it('rejects a readback naming the principal only because its request carried it', () => {
    const query = readback({ pathAndQuery: '/api/v1/lookup?email=alice%40example.test' })
    assert.equal(run(burst(), tokenControl(), query).rejectedBy, FAILED)
  })

  it('typed HTTP-200 burst: message-phrased or numeric codes never type a denial, a typed code does', () => {
    const ok = tokenControl({
      responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=v; HttpOnly' },
      responseBody: '{"ok":true,"sessionId":"s1"}',
    })
    const typed = (body: string) =>
      run(
        burst(() => ({ status: 200, responseBody: body })),
        ok,
        null,
      )
    assert.equal(typed('{"ok":false,"error":"UNAUTHORIZED"}').confirmed, true)
    assert.equal(typed('{"error":{"code":"ACCESS_DENIED"}}').confirmed, true)
    for (const body of [
      '{"code":40022,"message":"Unauthorized"}',
      '{"message":"You must be logged in"}',
      '{"code":40022}',
      '{"ok":false,"error":"invalid_credentials"}',
    ])
      assert.equal(typed(body).rejectedBy, 'anti_abuse_non_auth_failure_in_burst', body)
  })

  it('masks only leaves present on the control; a churning leaf on the burst alone stays shifted', () => {
    const rid = (i: number) => ({
      responseBody: `{"ok":false,"error":"invalid_credentials","rid":"${hex(`r-${i}`)}"}`,
    })
    const withRid = tokenControl({
      responseBody: `{"access_token":"${TOKEN}","rid":"${hex('r-ctrl')}"}`,
    })
    assert.equal(run(burst(rid), withRid, readback()).confirmed, true)
    assert.equal(
      run(burst(rid), tokenControl(), readback()).rejectedBy,
      'anti_abuse_inconsistent_burst_error_code',
    )
    // A control repeating a burst value at the masked path is not self-churn (values must be pairwise distinct).
    const repeat = tokenControl({
      responseBody: `{"access_token":"${TOKEN}","rid":"${hex('r-3')}"}`,
    })
    assert.equal(
      run(burst(rid), repeat, readback()).rejectedBy,
      'anti_abuse_inconsistent_burst_error_code',
    )
  })
})
