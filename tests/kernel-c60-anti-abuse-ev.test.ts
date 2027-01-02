// @kernel
/**
 * `anti_abuse_parity` rounds with raw, cut, repeated-key or out-of-order arms. No Tier-1 evaluator reads them any more: the
 * baseline that used to confirm, its variants and every `c60Pins` entry of `tests/parity/corpus/r305-c60-anti-abuse-*.json`
 * are left open for the Tier-2 policy review.
 */
import assert from 'node:assert/strict'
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
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const ORIGIN = 'https://auth.example.test'
const BASE_TS = 1_796_200_000_000
const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: '/api/v1/auth/login' }],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  authLifecycleNamespaces: ['cookie:sid'],
  idpOrigins: [],
  publicRoutes: [],
})

interface C60Pin {
  id: string
  side: 'fp' | 'tp'
  input: Omit<AntiAbuseParityInput, 'authCustody'>
  expected: { confirmed: boolean; rejectedBy: string | null }
}
const cases = readdirSync(CORPUS_DIR)
  .filter(f => /^r305-c60-anti-abuse-.*\.json$/.test(f))
  .sort()
  .map(
    f =>
      JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
        id: string
        side: string
        c60Pins: C60Pin[]
      },
  )

const guess = (i: number, over: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
  exchangeId: `g-${i}`,
  seq: i + 1,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/v1/auth/login',
  status: 401,
  timestampMs: BASE_TS + i * 1000,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: { email: 'alice@example.test', password: `wrong-${i}` },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"ok":false,"error":"invalid_credentials"}',
  ...over,
})
const control = (over: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
  exchangeId: 'ctrl',
  seq: 16,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/v1/auth/login',
  status: 200,
  timestampMs: BASE_TS + 15 * 1000,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
  responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=v; HttpOnly' },
  responseBody: '{"ok":true,"sessionId":"s1"}',
  ...over,
})
const burst = (over: (i: number) => Partial<AntiAbuseExchange> = () => ({})) =>
  Array.from({ length: 15 }, (_, i) => guess(i, over(i)))
const unconfirmable = (invalidBurst: AntiAbuseExchange[], validControl = control()) =>
  assertAntiAbuseUnconfirmable({ invalidBurst, validControl, authCustody })

describe('C60 anti_abuse_parity rounds are unconfirmable (@kernel)', () => {
  it('ships a corpus case with both sides', () => {
    assert.ok(cases.length >= 1)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.deepEqual([...new Set(c.c60Pins.map(p => p.side))].sort(), ['fp', 'tp'], c.id)
    }
  })
  for (const c of cases)
    for (const p of c.c60Pins)
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        assert.equal(p.expected.confirmed, false)
        assertAntiAbuseUnconfirmable({ ...p.input, authCustody }, p.id)
      })

  it('the baseline that used to confirm, its raw wire body and its reversed array', () => {
    unconfirmable(burst())
    const requestBody = (i: number) =>
      JSON.stringify({ email: 'alice@example.test', password: `wrong-${i}` })
    unconfirmable(burst(i => ({ requestBody: requestBody(i) })))
    unconfirmable([...burst()].reverse())
  })

  it('a cut or repeated-key response envelope on the control', () => {
    const cut = { 'content-type': 'application/json', 'content-length': '9999' }
    unconfirmable(burst(), control({ responseHeaders: cut }))
    unconfirmable(burst(), control({ responseBody: '{"ok":true,"ok":false}' }))
  })
})
