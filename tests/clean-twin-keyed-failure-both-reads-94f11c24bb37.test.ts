// @kernel @fixes pmr-94f11c24bb37 kernel-r305-qa-c60-203906f34-3fee0602d6a4-p0-6cb5c2e482 kernel-r305-qa-c60-203906f34-3fee0602d6a4-p0-8b564c644c
/**
 * R3-05 closed loop: a liveness read whose keyed parts are failure records (`{"feed":{"code":401,"error":..},"jobs":..}`)
 * never proves a live session, even when the bystander is answered the same body before and after the probe. Family
 * `r305_ci_keyed_failure_both_reads` builds that clean twin from a confirming round; a read serving every part confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { forcedLogoutSeedsOf } from '../scripts/lib/clean-twin-corpus-forced-logout-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CI_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ci-keyed-failure-both-reads-94f11c24bb37.mts'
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
const CASE_ID = 'r305-fsi-keyed-failure-both-reads-94f11c24bb37-fp'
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
test('TP twin: a read that serves every keyed part confirms', () => {
  const tps = corpus.publicDataPins.filter(p => p.side === 'tp')
  assert.equal(tps.length, 1)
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

test('family r305_ci_keyed_failure_both_reads: every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_ci_keyed_failure_both_reads',
  )
  assert.equal(points.length, R305_CI_VARIANTS.answerDeadReadWithKeyedFailure.length)
  const seeds = forcedLogoutSeedsOf(`${CASE_ID}.json`, corpus)
  assert.equal(seeds.length, 1)
  for (const { subject } of seeds)
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', String(p.variant))
      const v = evaluateForcedSessionInvalidation(r.mutated.input as ForcedSessionInvalidationInput)
      const reader = String(p.variant).startsWith('victim') ? 'victim' : 'control'
      assert.equal(
        v.rejectedBy,
        `forced_session_invalidation_${reader}_not_alive_before`,
        `${p.variant}`,
      )
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
})
