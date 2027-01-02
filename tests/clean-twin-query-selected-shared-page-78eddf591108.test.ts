// @kernel @fixes kernel-r305-sa-k1-kernel-prg-ce5b40e5e5bd-p0-72fec6038d kernel-r305-sa-k1-kernel-prg-ce5b40e5e5bd-p0-ff19ae23da
/**
 * R3-05 closed loop: a fresh query value in a create's `Location` never proves that it selects the created object. The
 * object-binding kernel that read it so is deleted, and these tests hold its successors to the same rule. Family
 * `r305_dr_query_selected_shared_page` lands the create on a shared page that ignores the value, or that lists a sibling
 * at the same query slot.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DR_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dr-query-selected-shared-page-78eddf591108.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import { pinnedCase, pinnedLiveSignature, pinSignature } from './helpers/pinned-case-variant.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const OPEN = 'authz_effect/effect_policy_open'
/** The recorded round both P0 shapes are built from: one opaque query id, no sibling, no bare read. */
const QUERY_ROUND = 'r305-sa-k1-prg-query-id-minted-token-read-tp'
const FAMILY = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dr_query_selected_shared_page',
)

for (const shape of ['non-selecting-token', 'sibling-listing'])
  test(`FP pin: a create that redirects to a shared page never confirms its reader (${shape})`, () => {
    const id = `r305-sa-k1-prg-query-${shape}-78eddf591108-fp`
    assert.equal(judgeRecordedTenancy(corpusTenancyInput(pinnedCase(id))).confirmed, false)
    assert.equal(pinnedLiveSignature(pinnedCase(id)), OPEN)
    assert.equal(pinSignature(id).signature, OPEN)
  })

test('FP: every mutant of a confirming read round, and of the recorded query round, rejects', () => {
  assert.equal(FAMILY.length, R305_DR_VARIANTS.landOnQuerySelectedPage.length)
  const reached: string[] = []
  for (const c of loadInlineTenancyCorpus().filter(x => x.side === 'tp' || x.id === QUERY_ROUND)) {
    const input = corpusTenancyInput(c)
    if (c.id !== QUERY_ROUND)
      assert.equal(judgeRecordedTenancy(input).confirmed, true, `TP seed: ${c.id}`)
    for (const p of FAMILY) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
      if (!r.applied) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const verdict = judgeRecordedTenancy(r.mutated.input as TenancyCanaryInput)
      assert.equal(verdict.confirmed, false, `${c.id} ${String(p.variant)}`)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
      reached.push(`${c.id} ${String(p.variant)}`)
    }
  }
  for (const id of [QUERY_ROUND, 'r305-wru-gap1-missing-auth-read-private-note-tp'])
    for (const variant of R305_DR_VARIANTS.landOnQuerySelectedPage)
      assert.ok(reached.includes(`${id} ${variant}`), `${id} ${variant} reached no judge`)
})
