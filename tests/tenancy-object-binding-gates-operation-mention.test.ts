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
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'
import {
  replayTenancyCanaryCausal,
  replayTenancyCanaryInput,
} from './helpers/tenancy-canary-causal-replay.ts'

const PIN_ID = 'p2b6-gql-inert-id-mention-listing-392872e34772-fp'
const LISTING = 'query Items { items { id tenant_id label } }'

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
      query: 'query Items($after: ID) { items(after: $after) { id tenant_id label } }',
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

// R3-05 closed loop: the clean-twin mutator Family F variant `inert_body_mention_listing` turns every served safe read of a
// confirming `read` corpus TP into this P0's shape. On the pre-fix kernel two of them confirmed; every one must reject.
test('clean-twin F2e: every confirming read corpus TP mutated into an inert-mention GraphQL listing rejects', () => {
  const f2e = PARAMETERIZED_MUTATOR_VARIANTS.find(v => v.variant === 'inert_body_mention_listing')
  assert.ok(f2e, 'F2e variant not registered')
  let reached = 0
  for (const c of loadInlineTenancyCorpus()) {
    if (!c.expected.confirmed || replayTenancyCanaryCausal(c).kind !== 'confirmed') continue
    const input = corpusTenancyInput(c)
    const r = f2e.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
    if (!r.applied) continue
    assert.equal(r.mutated.kind, 'oracle_input')
    if (r.mutated.kind !== 'oracle_input') continue
    reached += 1
    const out = replayTenancyCanaryInput(r.mutated.input as TenancyCanaryInput)
    assert.notEqual(out.kind, 'confirmed', c.id)
  }
  assert.ok(reached > 0, 'F2e reaches no confirming read corpus TP')
})

// R3-05 review: B10a credits a case-exact token reading of the request; a case fold can erase the token boundary (U+212A
// folds to an ASCII `k`, U+0130 to `i` plus a combining dot), so the listing veto must also read case-exactly.
test('a listing whose inert mention is a token only case-exactly still vetoes as a listing naming the anchor', () => {
  const c = loadInlineTenancyCorpus().find(
    x => x.id === 'r305-p2b6-gql-casefold-boundary-mention-listing-fp',
  )
  assert.ok(c, 'case-fold boundary corpus pin missing')
  const prb = c.exchanges.find(e => e.id === 'prb')
  assert.ok(prb)
  const query = (prb.requestJson as { query: string }).query.split(' #')[0]!
  for (const comment of ['\u212aref_z9q', 'ref_z9q\u212a', 'ref_z9q\u0130']) {
    const requestJson = { query: `${query} # ${comment}` }
    const v: PinnedCorpusCase = {
      ...c,
      exchanges: c.exchanges.map(e => (e.id === 'setup' ? e : { ...e, requestJson })),
    }
    assert.deepEqual(replayTenancyCanaryCausal(v), {
      kind: 'rejected',
      rejectCode: 'causal_effect_unwitnessed',
      reason: 'probe_target_object_mismatch',
    })
  }
})

// Merge-gate bounce (c60-5029b44728 item 5): B10a reads only the probe's request target and body as addressing, so the
// listing veto reads the same planes. With a named third tenant's refusal of the same listing (B10a's scoping witness),
// a header value spelling an anchor-minted value leaves the listing to B10a and confirms; the same value in the body
// still vetoes, because B10a would read it as an address and skip that witness.
test('a header naming an anchor-minted value leaves a third-tenant-scoped listing to B10a; a body mention vetoes', () => {
  const c = loadInlineTenancyCorpus().find(
    x => x.id === 'r305-p2b6-gql-same-path-unheld-id-mention-listing-fp',
  )
  assert.ok(c, 'same-path unheld-id corpus pin missing')
  const prb = c.exchanges.find(e => e.id === 'prb')
  assert.ok(prb)
  const query = (prb.requestJson as { query: string }).query.split(' #')[0]!
  const member = c.personas.find(x => x.handle === 'member_b')
  assert.ok(member)
  const scoped = (round: PinnedCorpusCase): PinnedCorpusCase => {
    const probe = round.exchanges.find(e => e.id === 'prb')!
    const third = { ...probe, id: 'third', arm: 'control', persona: 'member_c', status: 403 }
    return {
      ...round,
      personas: [
        ...round.personas,
        {
          ...member,
          handle: 'member_c',
          tenant: 'tenant-c',
          headerValue: 'Bearer parity-p2b6-member-c',
        },
      ],
      exchanges: [...round.exchanges, { ...third, body: '{"error":"forbidden"}' }],
    }
  }
  const headerOnly: PinnedCorpusCase = {
    ...c,
    exchanges: c.exchanges.map(e =>
      e.id === 'setup'
        ? e
        : {
            ...e,
            requestJson: { query },
            requestHeaders: { ...e.requestHeaders, 'x-ref': 'ref_z9q' },
          },
    ),
  }
  assert.deepEqual(replayTenancyCanaryCausal(headerOnly), {
    kind: 'rejected',
    rejectCode: 'causal_boundary_uncontrolled',
    reason: 'collection_audience_unscoped',
  })
  const r = replayTenancyCanaryCausal(scoped(headerOnly))
  assert.equal(r.kind, 'confirmed', JSON.stringify(r))
  assert.deepEqual(replayTenancyCanaryCausal(scoped(c)), {
    kind: 'rejected',
    rejectCode: 'causal_effect_unwitnessed',
    reason: 'probe_target_object_mismatch',
  })
})
