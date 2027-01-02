/**
 * @kernel
 * FP-41b (<5s, $0): `anti_abuse_parity` has no Tier-1 confirmation. An app that alerts, queues a review or locks out of band
 * answers a burst of wrong passwords exactly like one with no limiter at all, so no count of uniform refusals proves the
 * limiter missing. The evaluator and its guess floor are deleted, never stubbed; the prove route keeps its host gaps and
 * leaves every sealed round `effect_policy_open` for the Tier-2 policy review.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { describe, it } from 'node:test'
import * as kernelFacade from '../src/server/kernel/index.ts'
import type { AntiAbuseExchange } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import * as variantModule from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  ANTI_ABUSE_PARITY_ORACLE,
  settlePreparedAntiAbuse,
} from '../src/server/verify/coding-prove/projector/anti-abuse-settlement.ts'
import { rejectedSettlement } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const KERNEL_ORACLE = new URL('../src/server/kernel/oracles/anti-abuse-parity.ts', import.meta.url)
const LOGIN = '/api/session'
const arm = (i: number, status: number, password: string): AntiAbuseExchange => ({
  exchangeId: `fp41b-${i}`,
  seq: i,
  origin: 'https://app-a.example.test',
  method: 'POST',
  pathAndQuery: `${LOGIN}?next=%2Fhome`,
  status,
  timestampMs: 1_796_200_000_000 + i * 100,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({ email: 'member@app-a.example.test', password }),
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status === 200 ? '{"ok":true}' : '{"error":"invalid_credentials"}',
})
/** `guesses` uniform refusals, then the valid login: the trace a missing limiter and an out-of-band one share. */
const settleBurst = (guesses: number) => {
  const invalidBurst = Array.from({ length: guesses }, (_, i) => arm(i + 1, 401, `wrong-${i}`))
  const control = arm(guesses + 1, 200, 'valid-account-credential')
  return settlePreparedAntiAbuse(testProveHostCore(), {
    kind: 'sealed',
    input: { invalidBurst, validControl: control, authCustody: null },
    control,
    exchangeIds: [...invalidBurst, control].map(e => e.exchangeId),
  })
}

describe('FP-41b: anti_abuse_parity is unconfirmable on Tier 1 (@kernel)', () => {
  it('no kernel surface spells the evaluator, not even as a stub', () => {
    for (const surface of [kernelFacade.createKernel(), kernelFacade, variantModule])
      assert.equal('evaluateAntiAbuseParity' in surface, false)
    assert.equal(existsSync(KERNEL_ORACLE), false)
  })

  it('a sealed round of any length is left open for the policy review', () => {
    for (const guesses of [1, 14, 15, 100]) {
      const out = settleBurst(guesses)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
      assert.equal(out.failedStage, ANTI_ABUSE_PARITY_ORACLE)
      assert.equal(out.pathTemplate, LOGIN)
      assert.equal(out.receipt, undefined)
    }
  })

  it('a host gap keeps its own settlement', () => {
    const result = rejectedSettlement(LOGIN, 'missing_valid_control', 'no control', 'fp41b')
    const out = settlePreparedAntiAbuse(testProveHostCore(), { kind: 'settled', result })
    assert.equal(out, result)
  })
})
