// @kernel @fixes pmr-94f11c24bb37
/**
 * R3-05 review of pmr-94f11c24bb37: a coded failure one record inside a list row
 * (`{"parts":[{"id":"me","payload":{"code":401,"error":..}}]}`) never proves a live session, even when a bystander dead
 * before the probe repeats it after. The same list with every part served still confirms.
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
import { readEnvelope } from '../src/server/kernel/support/protocol-state-arms-view.ts'

interface Pin<I> {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: I
}
const CASE_ID = 'r305-fsi-failure-inside-row-both-reads-review-94f11c24bb37-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly publicDataPins: readonly Pin<ForcedSessionInvalidationInput>[]
  readonly rotationReadbackPins: readonly Pin<CredentialRotationInput>[]
}

test('TP twin: both oracles confirm when every row part is served', () => {
  const live = <I>(pins: readonly Pin<I>[]) => pins.filter(p => p.side === 'tp').map(p => p.input)
  const [fsi, rotation] = [live(corpus.publicDataPins), live(corpus.rotationReadbackPins)]
  assert.deepEqual([fsi.length, rotation.length], [1, 1])
  for (const i of fsi) {
    const body: unknown = JSON.parse(i.controlAfter?.responseBody ?? 'null')
    assert.equal(readEnvelope(body, 'single_read'), 'clean')
    assert.equal(evaluateForcedSessionInvalidation(i).confirmed, true)
  }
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
