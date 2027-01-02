// @kernel @fixes pmr-93b4ff1408fe kernel-r305-qa-recall-3a5777-25bd00bab1e5-p0-2af9d2d7f8
/**
 * R3-05 closed loop: a global expiry the bystander's list read reports as a failure slot inside an object-wrapped array
 * (`{"results":[{"code":401,"error":..}]}`) never confirms as an actor-caused logout. Family
 * `r305_cg_wrapped_failure_slot` builds that clean twin from a confirming round; a list whose failed rows share every
 * member of a healthy row still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { forcedLogoutSeedsOf } from '../scripts/lib/clean-twin-corpus-forced-logout-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CG_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cg-wrapped-failure-slot-93b4ff1408fe.mts'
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
const CASE_ID = 'r305-fsi-wrapped-coded-failure-slot-93b4ff1408fe-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly publicDataPins: readonly Pin<ForcedSessionInvalidationInput>[]
  readonly rotationReadbackPins: readonly Pin<CredentialRotationInput>[]
}

test('both oracles pin both sides of the boundary', () => {
  for (const pins of [corpus.publicDataPins, corpus.rotationReadbackPins])
    assert.deepEqual([...new Set(pins.map(p => p.side))].sort(), ['fp', 'tp'])
})
test('TP twin: a live wrapped list whose failed rows share every member of a healthy row confirms', () => {
  const tps = corpus.publicDataPins.filter(p => p.side === 'tp')
  assert.equal(tps.length, 2)
  for (const p of tps) {
    const body: unknown = JSON.parse(p.input.controlAfter?.responseBody ?? 'null')
    assert.equal(readEnvelope(body, 'single_read'), 'clean', p.id)
    assert.equal(evaluateForcedSessionInvalidation(structuredClone(p.input)).confirmed, true, p.id)
  }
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

test('family r305_cg_wrapped_failure_slot: every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cg_wrapped_failure_slot',
  )
  assert.equal(points.length, R305_CG_VARIANTS.expireBystanderInWrappedSlot.length)
  const seeds = forcedLogoutSeedsOf(`${CASE_ID}.json`, corpus)
  assert.equal(seeds.length, 2)
  for (const { subject } of seeds)
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', String(p.variant))
      const v = evaluateForcedSessionInvalidation(r.mutated.input as ForcedSessionInvalidationInput)
      // `same_skeleton` is still a served page, with other values; every other mutant reports a failure in a slot.
      assert.equal(
        v.rejectedBy,
        p.variant === 'same_skeleton'
          ? 'forced_session_invalidation_control_response_changed'
          : 'forced_session_invalidation_control_session_ended',
        `${p.variant}`,
      )
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
})
