/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-gap-b-write-h-691c2021a466-p0-f160557317: a cleanup `DELETE`
 * answered `{"code":0}` ended the write-held window, though some apps answer that code when nothing was removed, so a
 * value the app dropped by itself confirmed. Clean-twin Family CS rebuilds that wire from a confirming round; an
 * envelope that holds no zero still confirms, and a zero code fails closed whatever stands beside it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CS_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cs-zero-code-cleanup-ef311b69fa61.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import type { RefusedThenDoneInput } from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'

interface Pinned {
  readonly refusedThenDonePins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expectedRejectedBy: string | null
    readonly input: RefusedThenDoneInput
  }[]
}
const pinsOf = (id: string): Pinned['refusedThenDonePins'] => {
  const file = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  return (JSON.parse(readFileSync(file, 'utf8')) as Pinned).refusedThenDonePins
}
const CASES = [
  'r305-write-held-zero-code-cleanup-ef311b69fa61-fp',
  // The answer names the row, whose own `success` / `ok` / `error` column states nothing of the delete.
  'r305-write-held-row-echo-success-zero-code-e01ba86523ef-fp',
]
const subjectOf = (input: unknown): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'same_tenant_refused_then_done',
  input,
})

for (const id of CASES)
  test(`@kernel every pin of ${id} reaches its verdict`, () => {
    const pins = pinsOf(id)
    assert.deepEqual([...new Set(pins.map(p => p.side))], ['tp', 'fp'])
    for (const p of pins) {
      const v = evaluateFuzzSubject(subjectOf(p.input))
      assert.equal(v.confirmed, p.side === 'tp', p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
  })

test('@kernel clean twin: registered Family CS rejects in every variant', () => {
  const committed = pinsOf('r305-write-held-zero-effect-cleanup-bc83dd129acb-fp').find(
    p => p.id === 'clean-twin-refused-create-committed',
  )
  const base = subjectOf(committed?.input)
  assert.equal(evaluateFuzzSubject(base).confirmed, true)
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_cs_zero_code_cleanup',
  )
  assert.equal(family.length, R305_CS_VARIANTS.excuseDropByZeroCodeDelete.length)
  for (const m of family) {
    const r = m.mutate(base)
    assert.ok(r.applied, String(m.variant))
    const { rejectedBy } = evaluateFuzzSubject(r.mutated)
    assert.equal(rejectedBy, 'readback_marker_not_observed', String(m.variant))
  }
})
