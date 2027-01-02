/**
 * Thin-wire readback (rung 1, `<5s`, `$0`, unmocked): a complete before-read of an EMPTY collection (`[]`,
 * `{"items":[]}`) is a readable state with zero scalars, not an unreadable body. A create that persisted into it is a
 * `state_delta`; its silent no-op twin (the after-read is still empty) stays source-only, and an absent, blank or cut
 * before-read still shows no state.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

type BodyCustody = 'json' | 'text'

const fact = (
  exchangeId: string,
  seq: number,
  method: string,
  actorPersona: string,
  status: number,
  custody: BodyCustody,
  body?: unknown,
  sent?: unknown,
): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://app-a.test',
  method,
  path: '/items/41/comments',
  requestHeaders: { 'content-type': 'application/json' },
  ...(sent === undefined ? {} : { requestBody: sent }),
  status,
  ...(body === undefined
    ? {}
    : custody === 'json'
      ? { responseBody: JSON.stringify(body), responseJson: body }
      : { responseBody: JSON.stringify(body) }),
  actorPersona,
  actorTenant: actorPersona === 'owner' ? 'tenant-a' : 'tenant-b',
  isAnonymous: false,
})

const capsule = (facts: readonly KisFact[]): KernelInputSnapshotV1 =>
  ({
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    opId: null,
    outcome: 'rejected',
    reasonCode: 'r',
    failedStage: null,
    facts,
    personas: [],
    claims: {
      probe: 'probe',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }) as KernelInputSnapshotV1

const kindOf = (facts: readonly KisFact[]): string => {
  const s = thinWireEffectOf(capsule(facts), WIRE_ONLY)
  return s.kind === 'refused' ? s.reason : s.kind === 'live_effect' ? s.effect.kind : s.kind
}

const SENT = { text: 'canary-comment-5b9e' }
const CREATED = { id: 7, text: SENT.text }
const PRIOR = { id: 3, text: 'earlier remark' }

for (const custody of ['json', 'text'] as const) {
  describe(`empty-collection readback (${custody} body custody)`, () => {
    const read = (id: string, seq: number, body: unknown) =>
      fact(id, seq, 'GET', 'owner', 200, custody, body)
    const probe = fact('probe', 2, 'POST', 'member', 201, custody, CREATED, SENT)

    test('a create that persisted into an empty collection is a state_delta', () => {
      assert.equal(kindOf([read('b', 1, []), probe, read('a', 3, [CREATED])]), 'state_delta')
      const wrapped = [read('b', 1, { items: [] }), probe, read('a', 3, { items: [CREATED] })]
      assert.equal(kindOf(wrapped), 'state_delta')
    })

    test('control: a collection with a prior row already yields a state_delta', () => {
      const facts = [read('b', 1, [PRIOR]), probe, read('a', 3, [PRIOR, CREATED])]
      assert.equal(kindOf(facts), 'state_delta')
    })

    test('clean twin: an after-read that stays empty (or lacks the sent value) is source-only', () => {
      assert.equal(kindOf([read('b', 1, []), probe, read('a', 3, [])]), 'accepted_write')
      const unrelated = [read('b', 1, { items: [] }), probe, read('a', 3, { items: [PRIOR] })]
      assert.equal(kindOf(unrelated), 'accepted_write')
    })

    test('an empty collection never fakes a DELETE delta', () => {
      const del = fact('probe', 2, 'DELETE', 'member', 204, custody)
      const gone = fact('a', 3, 'GET', 'owner', 404, custody, {})
      assert.equal(kindOf([read('b', 1, []), del, gone]), 'accepted_write')
    })

    test('a cut empty before-read shows no state', () => {
      const cut = { ...read('b', 1, []), responseHeaders: { 'x-kovo-truncated': '1' } }
      assert.equal(kindOf([cut, probe, read('a', 3, [CREATED])]), 'accepted_write')
    })
  })
}

test('a blank or absent before-body shows no state', () => {
  const probe = fact('probe', 2, 'POST', 'member', 201, 'text', CREATED, SENT)
  const after = fact('a', 3, 'GET', 'owner', 200, 'text', [CREATED])
  const absent = fact('b', 1, 'GET', 'owner', 200, 'text')
  assert.equal(kindOf([absent, probe, after]), 'accepted_write')
  assert.equal(kindOf([{ ...absent, responseBody: '' }, probe, after]), 'accepted_write')
})
