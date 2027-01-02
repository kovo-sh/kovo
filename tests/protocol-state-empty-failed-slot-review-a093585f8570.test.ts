// @kernel @fixes kernel-r305-qa-recall-3a5777-25bd00bab1e5-p0-49268e2b2d
/**
 * R3-05 review: a failed part holding no data beside its failure never proves a live session, also one array inside a row,
 * marked by `success: false`, or holding only a type name or nested empties. The same list whose failed row keeps its data
 * confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  evaluateCredentialRotation,
  evaluateForcedSessionInvalidation,
  type CredentialRotationInput,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

interface Pin<I> {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: I
}
const CASE_ID = 'r305-fsi-empty-failed-slot-inside-row-review-a093585f8570-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly publicDataPins: readonly Pin<ForcedSessionInvalidationInput>[]
  readonly rotationReadbackPins: readonly Pin<CredentialRotationInput>[]
}

test('TP twin: both oracles confirm when the failed row keeps its data', () => {
  const live = <I>(pins: readonly Pin<I>[]) => pins.filter(p => p.side === 'tp').map(p => p.input)
  const [fsi, rotation] = [live(corpus.publicDataPins), live(corpus.rotationReadbackPins)]
  assert.deepEqual([fsi.length, rotation.length], [1, 1])
  for (const i of fsi) assert.equal(evaluateForcedSessionInvalidation(i).confirmed, true)
  for (const i of rotation) assert.equal(evaluateCredentialRotation(i).confirmed, true)
})
for (const p of corpus.publicDataPins)
  test(`forced_session_invalidation (${p.side}): ${p.id}`, () => {
    const v = evaluateForcedSessionInvalidation(structuredClone(p.input))
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
  })
for (const p of corpus.rotationReadbackPins)
  test(`credential_rotation (${p.side}): ${p.id}`, () => {
    const v = evaluateCredentialRotation(structuredClone(p.input))
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
  })
