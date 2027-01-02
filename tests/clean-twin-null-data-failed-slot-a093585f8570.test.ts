// @kernel @fixes kernel-r305-qa-recall-3a5777-25bd00bab1e5-p0-49268e2b2d
/**
 * R3-05 closed loop: a liveness read whose failed slot spells every member of the served slot, with no data beside its
 * error (`[{"id":"me","data":null,"error":".."},{"id":"news","data":{..},"error":null}]`), never proves a live session.
 * Family `r305_dp_null_data_failed_slot` builds that clean twin from a confirming round; a failed row that keeps its own
 * data beside its error still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { forcedLogoutSeedsOf } from '../scripts/lib/clean-twin-corpus-forced-logout-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DP_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dp-null-data-failed-slot-a093585f8570.mts'
import {
  evaluateCredentialRotation,
  type CredentialRotationInput,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { readEnvelope } from '../src/server/kernel/support/protocol-state-arms-view.ts'

interface Pin<I> {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: I
}
const CASE_ID = 'r305-fsi-null-data-failed-slot-a093585f8570-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly publicDataPins: readonly Pin<ForcedSessionInvalidationInput>[]
  readonly rotationReadbackPins: readonly Pin<CredentialRotationInput>[]
}
const forcedLogout = (input: ForcedSessionInvalidationInput) =>
  evaluateProtocolStateOracle({
    oracle: 'forced_session_invalidation',
    input: structuredClone(input),
  })

test('both oracles pin both sides of the boundary', () => {
  for (const pins of [corpus.publicDataPins, corpus.rotationReadbackPins])
    assert.deepEqual([...new Set(pins.map(p => p.side))].sort(), ['fp', 'tp'])
})
test('TP twin: a list whose failed row keeps its own data confirms', () => {
  const tps = corpus.publicDataPins.filter(p => p.side === 'tp')
  assert.equal(tps.length, 2)
  for (const p of tps) assert.equal(forcedLogout(p.input).confirmed, true, p.id)
})
for (const p of corpus.publicDataPins)
  test(`forced_session_invalidation (${p.side}): ${p.id}`, () => {
    const v = forcedLogout(p.input)
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
  })
for (const p of corpus.rotationReadbackPins)
  test(`credential_rotation (${p.side}): ${p.id}`, () => {
    const v = evaluateCredentialRotation(structuredClone(p.input))
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
  })

test('single_read: a failure slot is a row only when each of its data members holds data', () => {
  const served = { id: 'news', data: { open: 1 }, error: null }
  const reading = (...slots: readonly unknown[]) => readEnvelope(slots, 'single_read')
  assert.equal(reading({ id: 'me', data: { open: 2 }, error: 'x' }, served), 'clean')
  assert.equal(reading({ id: 'me', data: null, error: null }, served), 'clean')
  for (const data of [null, '', [], {}, { user: null }, { items: [], total: 0 }])
    assert.equal(reading({ id: 'me', data, error: 'x' }, served), 'ambiguous', JSON.stringify(data))
  // The served slot may hold or name no data either: the failed part stays a failed part.
  assert.equal(reading({ id: 'me', data: null, error: 'x' }, { id: 'a', data: null }), 'ambiguous')
  assert.equal(reading({ id: 'me', data: null, error: 'x' }, { id: 'a' }), 'ambiguous')
})

test('family r305_dp_null_data_failed_slot: every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dp_null_data_failed_slot',
  )
  assert.equal(points.length, R305_DP_VARIANTS.failSlotWithoutData.length)
  const seeds = forcedLogoutSeedsOf(`${CASE_ID}.json`, corpus)
  assert.equal(seeds.length, 2)
  for (const { subject } of seeds)
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', String(p.variant))
      const v = forcedLogout(r.mutated.input as ForcedSessionInvalidationInput)
      const variant = String(p.variant)
      const code = variant.startsWith('victim')
        ? 'victim_not_alive_before'
        : variant.startsWith('after')
          ? 'control_session_ended'
          : 'control_not_alive_before'
      assert.equal(v.rejectedBy, `forced_session_invalidation_${code}`, variant)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
})
