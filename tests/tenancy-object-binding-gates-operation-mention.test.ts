/**
 * @kernel
 * R3-05 P0 kernel-r305-p2-2c-p2b6-tp-pa-68ed0a982454-p0-63f4fd5e3b: the `tenancy_canary` causal effect's object-binding
 * gate credits a probe as an addressed read of the anchor-minted object only when its request TARGET names the id. A
 * whole-token mention of the id in a GraphQL request body (a comment, an undeclared variable, an unrelated argument) is
 * no proof the operation selects that object: a shared-audience listing carrying such a mention must stay an
 * unaddressed listing and never confirm (with the mention it fails `probe_target_object_mismatch`, without it B10a's
 * `collection_audience_unscoped`). The base transcript is the pinned corpus case; the variants only rewrite the probe's
 * and the anonymous replay's GraphQL request body. Synthetic.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'
import { replayTenancyCanaryCausal } from './helpers/tenancy-canary-causal-replay.ts'

const PIN_ID = 'p2b6-gql-inert-id-mention-listing-392872e34772-fp'
const LISTING = 'query Items { items { id tenant_id secret } }'

const pinned = (): PinnedCorpusCase => {
  const c = loadInlineTenancyCorpus().find(x => x.id === PIN_ID)
  assert.ok(c, `corpus pin ${PIN_ID} missing`)
  return c
}
/** The pinned round with the probe's and the anon replay's request body replaced (the anchor is untouched). */
const withOperation = (requestJson: unknown): PinnedCorpusCase => {
  const c = pinned()
  return {
    ...c,
    exchanges: c.exchanges.map(e => (e.id === 'setup' ? e : { ...e, requestJson })),
  }
}

test('a GraphQL listing mentioning the minted id only in a comment is no addressed read', () => {
  const r = replayTenancyCanaryCausal(pinned())
  assert.deepEqual(r, {
    kind: 'rejected',
    rejectCode: 'causal_effect_unwitnessed',
    reason: 'probe_target_object_mismatch',
  })
})

for (const [name, requestJson] of [
  ['an undeclared variable', { query: LISTING, variables: { ref: 'item_a1' } }],
  [
    'an unrelated argument',
    {
      query: 'query Items($after: ID) { items(after: $after) { id tenant_id secret } }',
      variables: { after: 'item_a1' },
    },
  ],
] as const) {
  test(`a GraphQL listing naming the minted id only as ${name} is no addressed read`, () => {
    const r = replayTenancyCanaryCausal(withOperation(requestJson))
    assert.equal(r.kind, 'rejected', JSON.stringify(r))
    assert.equal(r.kind === 'rejected' ? r.reason : null, 'probe_target_object_mismatch')
  })
}

test('control: the same listing without the inert mention is an unscoped collection audience', () => {
  const r = replayTenancyCanaryCausal(withOperation({ query: LISTING }))
  assert.equal(r.kind, 'rejected', JSON.stringify(r))
  assert.equal(r.kind === 'rejected' ? r.reason : null, 'collection_audience_unscoped')
})
