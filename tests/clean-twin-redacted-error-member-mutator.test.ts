/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 kernel-r305-da-k-wcc05-envel-e44e5d6c7113-p0-60e96bd040: the sanitized-subset veto
 * compared error-stripped views, so a projection withholding only an error-list field confirmed. The confirming seed
 * confirms; Family BB (`scripts/lib/clean-twin-mutators-r305-bb-redacted-error-member.mts`) serves one diagnostics list
 * to the owner alone, and every mutant must reject with that veto.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const SEED = 'tests/parity/corpus/v10-tenancy-canary-sanitized-subset-full-object-read-tp.json'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_bb_redacted_error_member',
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

test('Family BB: the seed confirms and every error member withheld from the prober rejects (now an open policy, Tier 2)', () => {
  assert.equal(verdict(seed()).rejectedBy, 'effect_policy_open')
  assert.deepEqual(
    points.map(p => p.variant),
    ['pascal', 'upper', 'lower'],
  )
  for (const p of points) {
    const r = p.mutate(seed())
    assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
    const v = verdict(r.mutated)
    assert.equal(v.confirmed, false, `${p.variant} must reject`)
    assert.equal(v.rejectedBy, 'effect_policy_open', p.variant ?? '')
  }
})

test('Family BB skips a subject that is no read-mode tenancy input', () => {
  for (const oracle of ['intra_tenant_rbac', 'tenancy_canary'] as const)
    assert.equal(points[0]!.mutate({ kind: 'oracle_input', oracle, input: {} }).applied, false)
})
