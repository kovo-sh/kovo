/**
 * c60-4dbb02aa5b (R3-05) prior-grant scope `grantRedeemed` through the canonical refusal reading: a prober GraphQL
 * mutation presenting an owner invite token, answered `200` with the redeeming root committed beside a typed FORBIDDEN
 * error on a sibling root, is a landed redemption (the run-wide grant vetoes); the every-root-refused twin is no
 * redemption and the proof confirms.
 * Rejecting FP corpus pin: `tests/parity/corpus/c60-refusal-prior-grant-graphql-partial-redeem-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/c60-refusal-prior-grant-graphql-partial-redeem-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly canonicalRefusalPins: readonly Pin[] }

test('@kernel c60 corpus: a GraphQL partial-data redeem vetoes on the grant; the refused twin confirms (now an open policy, Tier 2)', () => {
  assert.equal(CASE.side, 'fp')
  assert.deepEqual(CASE.canonicalRefusalPins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const p of CASE.canonicalRefusalPins) {
    const v = judgeRecordedTenancy(p.input)
    const scoped = priorRunGrantVeto(p.input, { confirmed: true, evidence: {} }, 'org-a')
    if (p.side === 'tp') {
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
      assert.equal(scoped.confirmed, true, p.id)
      continue
    }
    assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
    // The run-wide scope primitive itself must veto on the redeemed grant (not only a later canary rule).
    assert.equal(scoped.confirmed, false, p.id)
    assert.match((scoped as { reason?: string }).reason ?? '', /run-wide grant g$/)
  }
})
