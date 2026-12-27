/**
 * Lossy-body recurrence (3rd site, `boundary-witness`): the conservation audience leak sweep reads every anon / third
 * tenant answer through the round's `FactCustodyView`. A response kept only pre-parsed (`pre_parsed_lossy`: a
 * `responseJson` record, no raw wire text) cannot show a repeated JSON key's shadowed value, so it is unobservable and
 * REFUTES conservation (fail closed); it never reads as an empty, canary-free body. Clean twins: the same answer as
 * complete raw wire text conserves when canary-free and refutes when any key (shadowed included) carries the canary.
 * Residual (pinned): a pre-parsed-only refusal (denied / not-found) is scanned through its parsed record, the reading
 * E1 already gives the same control.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { it } from 'node:test'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const REVIEW_CASE = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-bw-custody-view-lossy-anon-alias-5xx-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

it('R3-05 corpus c21Pins: a pre-parsed-only 5xx anon first-wins alias refutes via the sweep; wire twin confirms (now an open policy, Tier 2)', () => {
  assert.equal(REVIEW_CASE.side, 'fp')
  assert.deepEqual(REVIEW_CASE.c21Pins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const p of REVIEW_CASE.c21Pins) {
    const v = judgeRecordedTenancy(p.input)
    if (p.side === 'tp') {
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
      continue
    }
    assert.equal(v.confirmed, false, `${p.id} confirmed`)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
    // Load-bearing: only the conservation audience sweep (not an earlier anon / public-access veto) refutes.
  }
})
