// @kernel
/**
 * C60-1FILE-ANTI-ABUSE-PARITY: `anti_abuse_parity` reads every arm through one sealed EvidenceView. Host order comes
 * only from `view.order` (seq stays inside the seal), bodies only from the seal (cut, lossy or repeated-key bodies are
 * unseen), and the control must be sent after every burst response landed (no straddle of an in-flight request).
 * Replays the `c60Pins` of `tests/parity/corpus/r305-c60-anti-abuse-*.json` plus edge cases.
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
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/index.ts'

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
const run = (invalidBurst: AntiAbuseExchange[], validControl = control()) =>
  evaluateAntiAbuseParity({ invalidBurst, validControl, authCustody })

describe('C60 anti_abuse_parity on the sealed EvidenceView (@kernel)', () => {
  it('ships a rejecting FP corpus case with FP variants and a confirming clean twin', () => {
    assert.ok(cases.length >= 1)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.ok(c.c60Pins.some(p => p.side === 'fp') && c.c60Pins.some(p => p.side === 'tp'), c.id)
    }
  })
  for (const c of cases)
    for (const p of c.c60Pins)
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        const v = evaluateAntiAbuseParity({ ...p.input, authCustody })
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
        assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      })

  it('baseline confirms, and a raw wire body reads exactly like its pre-parsed record', () => {
    assert.equal(run(burst()).confirmed, true)
    const wire = burst(i => ({
      requestBody: JSON.stringify({ email: 'alice@example.test', password: `wrong-${i}` }),
    }))
    assert.equal(run(wire).confirmed, true)
  })

  it('orders arms only by sealed host order: array order is irrelevant', () => {
    assert.equal(run([...burst()].reverse()).confirmed, true)
  })

  it('fails closed on unsealable, non-positive or duplicate host seq', () => {
    for (const seq of [0, -3, 1.5, Number.NaN]) {
      const v = run(burst(i => (i === 4 ? { seq } : {})))
      assert.equal(v.rejectedBy, 'anti_abuse_invalid_sequence', String(seq))
    }
    assert.equal(
      run(burst(i => (i === 4 ? { seq: 3 } : {}))).rejectedBy,
      'anti_abuse_invalid_sequence',
    )
    assert.equal(run(burst(), control({ seq: 7 })).rejectedBy, 'anti_abuse_invalid_sequence')
  })

  it('rejects a control that completed before a burst arm (host order, not array position)', () => {
    const v = run(
      burst(i => (i === 14 ? { seq: 40 } : {})),
      control({ seq: 20 }),
    )
    assert.equal(v.rejectedBy, 'anti_abuse_control_not_after_burst')
  })

  it('rejects a control sent while any burst request was in flight; a landed burst confirms', () => {
    const lat = (slow: number) => burst(i => ({ latencyMs: i === 9 ? slow : 40 }))
    // burst arm 9 lands at +9000 + slow; the control is sent at +15000.
    assert.equal(run(lat(6001)).rejectedBy, 'anti_abuse_control_not_after_burst')
    assert.equal(run(lat(6000)).confirmed, true)
    // Untimed transcripts (no latency on any arm) keep the send-start order rule.
    assert.equal(run(burst()).confirmed, true)
  })

  it('an unseen request body never yields guess fields (C-BIND-1 keeps precedence on a repeated key)', () => {
    const dup =
      '{"email":"alice@example.test","password":"x","password":"valid-account-credential"}'
    assert.equal(
      run(burst(), control({ requestBody: dup })).rejectedBy,
      'anti_abuse_operation_unobserved',
    )
    const lossy = run(burst(i => (i === 3 ? { requestBody: { n: BigInt(1) } } : {})))
    assert.equal(lossy.rejectedBy, 'anti_abuse_ambiguous_guess_payload')
  })

  it('a cut or repeated-key response envelope is unseen (burst: not homogeneous; control: not live)', () => {
    const cut = { 'content-type': 'application/json', 'content-length': '9999' }
    assert.equal(
      run(burst(i => (i === 6 ? { responseHeaders: cut } : {}))).rejectedBy,
      'anti_abuse_inconsistent_burst_error_code',
    )
    const dup = '{"ok":false,"error":"invalid_credentials","error":"x"}'
    assert.equal(
      run(burst(i => (i === 6 ? { responseBody: dup } : {}))).rejectedBy,
      'anti_abuse_inconsistent_burst_error_code',
    )
    const ctrlCut = control({ responseHeaders: { ...cut, 'set-cookie': 'sid=v; HttpOnly' } })
    assert.equal(run(burst(), ctrlCut).rejectedBy, 'anti_abuse_valid_control_failed')
  })
})
