/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-write-held-re-038cdb468115-p0-63f4c9774c: an owner write to a
 * sibling that only the query selects ended the write-held window, so a dropped write confirmed. Clean-twin Family BW
 * rebuilds that wire from the confirming causal seeds, and the reviewer's second one, where the owner writes another
 * item that only refers to the target; the same later write under the round's own query still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  dropAfterLaterWrite,
  R305_BW_QUERY,
  R305_BW_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bw-sibling-query-write-040435bc96da.mts'
import type { CausalSealerPin } from '../scripts/lib/clean-twin-noise-lane.mts'
import { createKernel } from '../src/server/kernel/index.ts'

const familyOf = (category: string) =>
  CLEAN_TWIN_MUTATORS.filter(m => mutatorCategoryOf(m.name) === category)
const SIBLING_QUERY = familyOf('r305_bw_sibling_query_write')
const OTHER_ITEM = familyOf('r305_bw_other_item_reference')
const SIBLING_HEADER = familyOf('r305_bw_sibling_header_write')
const FAMILY = [...SIBLING_QUERY, ...OTHER_ITEM, ...SIBLING_HEADER]
const SAME_TARGET = { kind: 'same_path', query: R305_BW_QUERY, headers: {} } as const
/** The first seed of each causal family the mutator applies to. */
const SEEDS = new Map(
  loadAllCorpusSeeds()
    .causal.filter(({ subject }) => dropAfterLaterWrite(subject, SAME_TARGET).applied)
    .map(seed => {
      const { snapshot } = seed.subject as { snapshot: { causal: { family: string } } }
      return [snapshot.causal.family, seed.subject] as const
    })
    .reverse(),
)

test('@kernel Family BW applies to a cross-tenant and an intra-tenant round', () => {
  assert.equal(SIBLING_QUERY.length, R305_BW_VARIANTS.excuseDropBySiblingQueryWrite.length)
  assert.equal(OTHER_ITEM.length, R305_BW_VARIANTS.excuseDropByOtherItemReference.length)
  assert.equal(SIBLING_HEADER.length, R305_BW_VARIANTS.excuseDropBySiblingHeaderWrite.length)
  for (const family of ['tenancy_canary', 'intra_tenant_rbac'])
    assert.ok(SEEDS.has(family), `${family}: ${[...SEEDS.keys()].join()}`)
})

for (const [family, subject] of SEEDS) {
  test(`@kernel clean twin (${family}): a write that names another object explains no dropped value`, () => {
    for (const m of FAMILY) {
      const r = m.mutate(subject)
      assert.ok(r.applied, String(m.variant))
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, String(m.variant))
      assert.match(String(v.rejectedBy), /^causal_effect_unwitnessed\b/, String(m.variant))
    }
  })
  test(`@kernel TP twin (${family}): the same write under the round's own query confirms`, () => {
    const r = dropAfterLaterWrite(subject, SAME_TARGET)
    assert.ok(r.applied)
    assert.deepEqual(evaluateFuzzSubject(r.mutated), { confirmed: true, rejectedBy: null })
  })
}

test('@kernel both sealer pins of the recorded P0 reach their verdict', () => {
  const file = './parity/corpus/r305-write-held-sibling-query-write-040435bc96da-fp.json'
  const { causalSealerPins } = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
    readonly causalSealerPins: readonly CausalSealerPin[]
  }
  assert.deepEqual(
    causalSealerPins.map(p => p.side),
    ['tp', 'fp'],
  )
  for (const pin of causalSealerPins) {
    const r = createKernel().evaluateCausalProof(pin.request)
    assert.equal(r.ok, pin.side === 'tp', JSON.stringify(r))
    if (!r.ok) assert.match(JSON.stringify(r.unsat), /"readback_unstable"/)
  }
})
