// @kernel
/**
 * recall-3a5777b548: a liveness read of a healthy collection whose rows carry an `error` / `success: false` member beside
 * their own data is a served read, not a failed batch. One observed non-batch read is read under the `single_read`
 * envelope scope (`forced_session_invalidation` bystander / principal_b reads, `credential_rotation` new-session readback).
 *
 * Clean twins still reject: a slot that is nothing but its failure, a top-level failure (case variants included), an
 * array of failures only, any failure item of a tRPC batch `GET`, and every write arm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import {
  evaluateCredentialRotation,
  evaluateForcedSessionInvalidation,
  type CredentialRotationInput,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'

interface Pin<I> {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: I
}
const CASE_ID = 'r305-recall-3a5777b548-single-read-row-error'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly publicDataPins: readonly Pin<ForcedSessionInvalidationInput>[]
  readonly rotationReadbackPins: readonly Pin<CredentialRotationInput>[]
}

test('the corpus case is a rejecting FP pin with confirming row-error twins for both oracles', () => {
  assert.equal(corpus.id, CASE_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  const sides = (pins: readonly Pin<unknown>[]) =>
    (['tp', 'fp'] as const).map(s => pins.filter(p => p.side === s).length)
  assert.deepEqual(sides(corpus.publicDataPins), [3, 9])
  assert.deepEqual(sides(corpus.rotationReadbackPins), [1, 3])
})

test('TP twin: a live bystander read whose rows carry error / success:false members confirms', () => {
  for (const p of corpus.publicDataPins.filter(x => x.side === 'tp'))
    assert.equal(evaluateForcedSessionInvalidation(structuredClone(p.input)).confirmed, true, p.id)
})

describe('forced_session_invalidation liveness reads (@kernel)', () => {
  for (const p of corpus.publicDataPins)
    test(`${p.side === 'tp' ? 'TP twin' : 'FP'}: ${p.id} ${p.expectedRejectedBy ?? 'confirms'}`, () => {
      for (const v of [
        evaluateForcedSessionInvalidation(structuredClone(p.input)),
        evaluateProtocolStateOracle({
          oracle: 'forced_session_invalidation',
          input: structuredClone(p.input),
        }),
      ]) {
        assert.equal(v.confirmed, p.side === 'tp', v.reason)
        assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
      }
    })
})

describe('credential_rotation new-session readback (@kernel)', () => {
  for (const p of corpus.rotationReadbackPins)
    test(`${p.side === 'tp' ? 'TP twin' : 'FP'}: ${p.id} ${p.expectedRejectedBy ?? 'confirms'}`, () => {
      const v = evaluateCredentialRotation(structuredClone(p.input))
      assert.equal(v.confirmed, p.side === 'tp', v.reason)
      assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
    })
})
