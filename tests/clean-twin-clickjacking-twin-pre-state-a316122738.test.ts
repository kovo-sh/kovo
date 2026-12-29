/**
 * @kernel P0 c60-a316122738: a signed-out clickjacking control that started on another state than the owner never vouches
 * for the owner's change. The corpus case replays both sides; Family DT
 * (`clean-twin-mutators-r305-dt-clickjacking-twin-pre-state-a316122738.mts`) replays the class over every confirming
 * clickjacking pin, in the scoped lane the pre-review fuzz check runs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DT_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dt-clickjacking-twin-pre-state-a316122738.mts'
import {
  evaluateBrowserClickjacking,
  type BrowserClickjackingInput,
} from '../src/server/kernel/oracles/browser-clickjacking.ts'

interface Pin {
  readonly id: string
  readonly input: BrowserClickjackingInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const file = new URL('./parity/corpus/r305-cj-twin-pre-state-a316122738-fp.json', import.meta.url)
const { browserClickjackingPins: pins } = JSON.parse(readFileSync(file, 'utf8')) as {
  readonly browserClickjackingPins: readonly Pin[]
}
const corpus = loadAllCorpusSeeds()
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_dt_clickjacking_twin_pre_state',
)

for (const { id, input, expected } of pins)
  test(`@kernel ${id}`, () => {
    const { confirmed, reasonCode, reason } = evaluateBrowserClickjacking(input)
    assert.deepEqual({ confirmed, reasonCode }, expected, reason)
  })

test('TP twin: a clicked and a refused control on the owner pre-state both confirm (@kernel)', () => {
  const clicked = pins.filter(p => p.expected.confirmed)
  assert.equal(clicked.length, 1)
  const refused = pins.find(p => p.input.unauthFramedTwin?.kind === 'document_refused')!.input
  const twin = refused.unauthFramedTwin!
  const { stateDigest } = refused.beforeReadback
  const onOwnerPreState: BrowserClickjackingInput = {
    ...refused,
    unauthFramedTwin: {
      ...twin,
      beforeReadback: { ...twin.beforeReadback, stateDigest },
      afterReadback: { ...twin.afterReadback, stateDigest },
    },
  }
  for (const input of [clicked[0]!.input, onOwnerPreState]) {
    const verdict = evaluateBrowserClickjacking(input)
    assert.equal(verdict.confirmed, true, verdict.reason)
  }
})

test('@kernel every Family DT variant applies to every confirming round and rejects as an invalid control', () => {
  assert.equal(FAMILY.length, R305_DT_VARIANTS.moveControlPreState.length)
  assert.ok(corpus.clickjacking.length > 0)
  for (const m of FAMILY)
    for (const { fixture, subject } of corpus.clickjacking) {
      assert.equal(evaluateFuzzSubject(subject).confirmed, true, fixture)
      const r = m.mutate(subject)
      assert.ok(r.applied, `${m.variant} applied to ${fixture}`)
      assert.deepEqual(
        evaluateFuzzSubject(r.mutated),
        { confirmed: false, rejectedBy: 'clickjacking_unauth_twin_invalid' },
        fixture,
      )
    }
})

test('@kernel a control that changed the state still reads as a public change, on any pre-state', () => {
  const { input } = pins.find(p => p.expected.confirmed)!
  const twin = input.unauthFramedTwin!
  const verdict = evaluateBrowserClickjacking({
    ...input,
    unauthFramedTwin: {
      ...twin,
      beforeReadback: { ...twin.beforeReadback, stateDigest: 'sha256:share-team' },
    },
  })
  assert.equal(verdict.reasonCode, 'clickjacking_unauth_twin_changed_state')
})

test('@kernel a subject that is no clickjacking round is skipped', () => {
  for (const m of FAMILY) assert.equal(m.mutate(corpus.causal[0]!.subject).applied, false)
})
