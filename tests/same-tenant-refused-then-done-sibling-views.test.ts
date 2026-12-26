/**
 * `removal_readback` view-limit control (<5s, $0) (@kernel). An app may serve each reader a bounded number of opens, so a
 * live object answers that reader's last open `404`. Only the after-reader's own identical reads of the older sibling
 * show that its budget covers the reads of the target: the creator's reads, or reads under another header or query, never
 * do, and a placeholder at the sibling's address or an uncounted alias open of the target shows nothing. The corpus pins and mutator Family BK replay here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  R305_BK_FACTORIES,
  R305_BK_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bk-lent-sibling-views.mts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly input: RefusedThenDoneInput
}
const pinsOf = (id: string): readonly Pin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      readonly refusedThenDonePins: readonly Pin[]
    }
  ).refusedThenDonePins
const PINS = [
  ...pinsOf('r305-rtd-removal-lent-sibling-views-01d8535fd414-fp'),
  ...pinsOf('r305-rtd-removal-unopened-sibling-alias-target-fp'),
]

describe('refused, then deleted: sibling views count only for their own reader (@kernel)', () => {
  test('the case keeps both sides of the boundary', () => {
    assert.deepEqual([...new Set(PINS.map(p => p.side))].sort(), ['fp', 'tp'])
  })
  for (const p of PINS.filter(x => x.side === 'tp'))
    test(`TP twin: ${p.id} confirms`, () => {
      const v = evaluateSameTenantRefusedThenDone(p.input)
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.rejectedBy, null)
    })
  for (const p of PINS.filter(x => x.side === 'fp'))
    test(`clean twin: ${p.id} rejects`, () => {
      const v = evaluateSameTenantRefusedThenDone(p.input)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, p.expectedRejectedBy)
    })
  for (const variant of R305_BK_VARIANTS.lendSiblingViews)
    for (const p of PINS.filter(x => x.side === 'tp'))
      test(`FP guard: Family BK lendSiblingViews(${variant}) over ${p.id} rejects`, () => {
        const twin = R305_BK_FACTORIES.lendSiblingViews(variant)({
          kind: 'oracle_input',
          oracle: 'same_tenant_refused_then_done',
          input: p.input,
        })
        assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
        const v = evaluateSameTenantRefusedThenDone(twin.mutated.input as RefusedThenDoneInput)
        assert.equal(v.rejectedBy, 'removal_sibling_underread')
      })
})
