/**
 * @kernel P0 kernel-r305-fn6-k4-browser-c-a43cb90cc1d8-p0-ca945da412: a redirect from the root path never proves the
 * target refused the framed document to a signed-out visitor (a locale or mount bounce re-serves the same public page).
 * So does a redirect
 * that only drops or swaps a path prefix, or lands on the root path. The corpus cases replay both sides; Family BK (`clean-twin-mutators-r305-bk-root-path-bounce.mts`) replays the class
 * over every confirming clickjacking pin, in the scoped lane the pre-review fuzz check runs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BK_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bk-root-path-bounce.mts'
import {
  evaluateBrowserClickjacking,
  type BrowserClickjackingInput,
} from '../src/server/kernel/oracles/browser-clickjacking.ts'

interface Pin {
  readonly id: string
  readonly input: BrowserClickjackingInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const CASES = [
  'cj-root-path-canonical-redirect-11dc94ebf591-fp',
  'r305-cj-prefix-drop-swap-root-landing-ca945da412-fp',
]
const pins = CASES.flatMap(id => {
  const file = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  const parsed = JSON.parse(readFileSync(file, 'utf8')) as {
    readonly browserClickjackingPins: readonly Pin[]
  }
  return parsed.browserClickjackingPins
})
const corpus = loadAllCorpusSeeds()
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_bk_root_path_bounce',
)

for (const { id, input, expected } of pins)
  test(`@kernel ${id}`, () => {
    const { confirmed, reasonCode, reason } = evaluateBrowserClickjacking(input)
    assert.deepEqual({ confirmed, reasonCode }, expected, reason)
  })

test('TP twin: a refused root page, a deeper page and a prefixed page sent to sign-in all confirm (@kernel)', () => {
  const twins = pins.filter(p => p.expected.confirmed)
  assert.equal(twins.length, 3)
  for (const { id, input } of twins)
    assert.equal(evaluateBrowserClickjacking(input).confirmed, true, id)
})

test('@kernel every Family BK variant applies to a confirming round and rejects as an invalid control', () => {
  assert.equal(FAMILY.length, R305_BK_VARIANTS.bounceRootDocument.length)
  for (const m of FAMILY) {
    const mutants = corpus.clickjacking.flatMap(({ subject }) => {
      const r = m.mutate(subject)
      return r.applied ? [evaluateFuzzSubject(r.mutated)] : []
    })
    assert.ok(mutants.length > 0, `${m.variant} applied`)
    for (const v of mutants)
      assert.deepEqual(v, { confirmed: false, rejectedBy: 'clickjacking_unauth_twin_invalid' })
  }
})

test('@kernel a subject that is no clickjacking round is skipped', () => {
  for (const m of FAMILY) assert.equal(m.mutate(corpus.causal[0]!.subject).applied, false)
})
