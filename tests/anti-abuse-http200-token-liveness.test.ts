// @kernel
/**
 * `anti_abuse_parity` transport-envelope rounds: typed-code HTTP-200 denial bursts, self-churning leaves and JSON-body
 * tokens read back on a principal-owned route. No Tier-1 evaluator judges them any more: each round that used to confirm,
 * and every `c107Pins` entry of `tests/parity/corpus/r305-c107-anti-abuse-*.json`, is left open for Tier 2.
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
import type {
  AntiAbuseExchange,
  AntiAbuseParityInput,
} from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  assertAntiAbuseUnconfirmable,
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
const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: LOGIN }],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  authLifecycleNamespaces: ['cookie:sid', 'header:authorization'],
  idpOrigins: [],
  publicRoutes: [],
})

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
const unconfirmable = (
  invalidBurst: AntiAbuseExchange[],
  validControl: AntiAbuseExchange,
  rb: AntiAbuseExchange | null,
  route: ReadbackRoute = 'token_bound',
) =>
  assertAntiAbuseUnconfirmable({
    invalidBurst,
    validControl,
    authCustody,
    tokenReadback: rb && readbackPair(rb, TOKEN, route),
  })

describe('typed HTTP-200 denial, self-churn and body-token rounds are unconfirmable (@kernel)', () => {
  it('replays the c107 corpus pins: no side confirms', () => {
    assert.ok(cases.length >= 4)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.deepEqual([...new Set(c.c107Pins.map(p => p.side))].sort(), ['fp', 'tp'], c.id)
      for (const p of c.c107Pins) {
        assert.equal(p.expected.confirmed, false, p.id)
        assertAntiAbuseUnconfirmable({ ...withLivenessReplay(p.input), authCustody }, p.id)
      }
    }
  })

  it('a body token with or without its principal readback', () => {
    for (const rb of [readback(), null]) unconfirmable(burst(), tokenControl(), rb)
    unconfirmable(burst(), tokenControl(), readback(), 'token_ignoring')
  })

  it('a typed HTTP-200 denial burst', () => {
    const ok = tokenControl({
      responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=v; HttpOnly' },
      responseBody: '{"ok":true,"sessionId":"s1"}',
    })
    for (const responseBody of [
      '{"ok":false,"error":"UNAUTHORIZED"}',
      '{"error":{"code":"ACCESS_DENIED"}}',
      '{"code":40022}',
    ])
      unconfirmable(
        burst(() => ({ status: 200, responseBody })),
        ok,
        null,
      )
  })

  it('a burst whose answers churn a request id the control churns too', () => {
    const rid = (i: number) => ({
      responseBody: `{"ok":false,"error":"invalid_credentials","rid":"${hex(`r-${i}`)}"}`,
    })
    const responseBody = `{"access_token":"${TOKEN}","rid":"${hex('r-ctrl')}"}`
    unconfirmable(burst(rid), tokenControl({ responseBody }), readback())
  })
})
