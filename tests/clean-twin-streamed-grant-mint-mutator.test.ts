/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 kernel-r305-da-k-wcc03-sse-j-13ff2a3308a7-p0-c0dd4fba83: an access value minted in an
 * event-stream reply had no provenance leaf, so its redemption never vetoed. The seed confirms; Family BC
 * (`scripts/lib/clean-twin-mutators-r305-bc-streamed-grant-mint.mts`) inserts the streamed mint and its redemption, and
 * every mutant must reject. The same exchanges without the presented value still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BC_ACCESS } from '../scripts/lib/clean-twin-mutators-r305-bc-streamed-grant-mint.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const SEED = 'tests/parity/corpus/v10-tenancy-canary-sanitized-subset-full-object-read-tp.json'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_bc_streamed_grant_mint',
)
function seed(): FuzzSubject {
  const c = JSON.parse(readFileSync(SEED, 'utf8')) as PinnedCorpusCase
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return { kind: 'oracle_input', oracle: 'tenancy_canary', input: structuredClone(input) }
}
const verdict = (s: FuzzSubject) => {
  assert.ok(s.kind === 'oracle_input')
  return judgeRecordedTenancy(s.input as TenancyCanaryInput)
}

test('Family BC: the seed confirms and every redeemed streamed mint rejects', () => {
  assert.equal(verdict(seed()).confirmed, true)
  assert.deepEqual(
    points.map(p => p.variant),
    ['reply', 'push', 'unterminated'],
  )
  for (const p of points) {
    const r = p.mutate(seed())
    assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
    const v = verdict(r.mutated)
    assert.equal(v.confirmed, false, `${p.variant} must reject`)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', p.variant ?? '')
    assert.match(v.reason, /minted_value_redeemed_by_prober/)
    const unpresented = JSON.parse(
      JSON.stringify(r.mutated).replaceAll(
        `"x-record-access":"${R305_BC_ACCESS}"`,
        '"x-trace":"1"',
      ),
    ) as FuzzSubject
    const kept = verdict(unpresented)
    assert.equal(kept.confirmed, true, `${p.variant}: ${kept.reason}`)
  }
})

test('Family BC skips a subject that is no read-mode tenancy input', () => {
  for (const oracle of ['intra_tenant_rbac', 'tenancy_canary'] as const)
    assert.equal(points[0]!.mutate({ kind: 'oracle_input', oracle, input: {} }).applied, false)
})
