// @kernel @fixes kernel-r305-qa-recall-2221ec-c35180a8a604-p0-6ac9f9bc97
/**
 * R3-05 closed loop: a bystander session that ended after the probe never reads as alive because the value that shows it also
 * moves on every read (a per-caller quota, a status line naming the viewer). Family `r305_ck_noise_masked_session_end`
 * builds that clean twin from a confirming round; a live page that repeats every value confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { forcedLogoutSeedsOf } from '../scripts/lib/clean-twin-corpus-forced-logout-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CK_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ck-noise-masked-session-end-e6cb51bf5ea9.mts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import { wireResponseContinuedFrom } from '../src/server/kernel/support/wire-continuity.ts'

const CASE_ID = 'r305-fsi-noise-masked-session-end-e6cb51bf5ea9-fp'
const CHANGED = 'forced_session_invalidation_control_response_changed'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly publicDataPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expectedRejectedBy: string | null
    readonly input: ForcedSessionInvalidationInput
  }[]
}

test('the case pins both sides of the boundary', () => {
  assert.deepEqual([...new Set(corpus.publicDataPins.map(p => p.side))].sort(), ['fp', 'tp'])
})
for (const p of corpus.publicDataPins)
  test(`forced_session_invalidation (${p.side}): ${p.id}`, () => {
    const v = evaluateForcedSessionInvalidation(structuredClone(p.input))
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
  })

test('TP twin: a live page read twice that repeats every value, or whose feed only grew, confirms', () => {
  const tp = corpus.publicDataPins.find(p => p.side === 'tp')
  assert.ok(tp)
  assert.equal(evaluateForcedSessionInvalidation(structuredClone(tp.input)).confirmed, true)
  const [a, b, c] = [1, 2, 3].map(id => ({ id, title: `post ${id}` }))
  const { controlAliveBefore, controlAliveBeforeSecond, controlAfter } = tp.input
  const served = new Map(
    [
      [controlAliveBefore, [a]],
      [controlAliveBeforeSecond, [b, a]],
      [controlAfter, [c, b, a]],
    ].map(([arm, feed]) => [
      (arm as { exchangeId: string }).exchangeId,
      JSON.stringify({ viewer: { id: 7, name: 'Ada' }, feed }),
    ]),
  )
  const grown = JSON.parse(JSON.stringify(tp.input), (_k, v) =>
    served.has(v?.exchangeId) ? { ...v, responseBody: served.get(v.exchangeId) } : v,
  ) as ForcedSessionInvalidationInput
  const v = evaluateForcedSessionInvalidation(grown)
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

test('TP twin: the replay continues two reads that repeat beside a growing feed, not beside a moving value', () => {
  const read = (response: unknown) => ({ response, responseText: JSON.stringify(response) })
  const page = (seen: number, ...ids: number[]) =>
    read({ viewer: 'Ada', seen, feed: ids.map(id => ({ id })) })
  const [first, second] = [page(1, 1), page(1, 2, 1)]
  const baseline = { kind: 'repeated', first, second } as const
  assert.equal(wireResponseContinuedFrom(baseline, page(1, 3, 2, 1)), true)
  assert.equal(wireResponseContinuedFrom(baseline, page(2, 3, 2, 1)), false)
})

test('family r305_ck_noise_masked_session_end: every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_ck_noise_masked_session_end',
  )
  assert.equal(points.length, R305_CK_VARIANTS.hideSessionEndInMovingValue.length)
  const seeds = forcedLogoutSeedsOf(`${CASE_ID}.json`, corpus)
  assert.equal(seeds.length, 1)
  for (const { subject } of seeds)
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', String(p.variant))
      const v = evaluateForcedSessionInvalidation(r.mutated.input as ForcedSessionInvalidationInput)
      assert.equal(v.rejectedBy, CHANGED, String(p.variant))
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
})
