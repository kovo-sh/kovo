/**
 * Counterparty witness over an EMPTY actor baseline (rung 1, `<5s`, `$0`, unmocked): a complete JSON list holding no
 * scalar (`[]`, `{"items":[]}`) is a readable empty state that shows the actor nothing. It never vetoes the
 * `same_object_served` witness of a real cross-tenant read, which is witnessed exactly as with a non-empty own baseline.
 * Clean twins (an ignored selector serving `[]` or the actor's own rows) and a broker-cut empty baseline still refuse.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

type Custody = 'json' | 'text'

const read = (
  exchangeId: string,
  seq: number,
  who: 'owner' | 'actor',
  selector: string,
  body: unknown,
  custody: Custody,
): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://app-a.test',
  method: 'GET',
  path: '/notes',
  query: { owner: selector },
  requestHeaders: { accept: 'application/json' },
  status: 200,
  responseBody: JSON.stringify(body),
  ...(custody === 'json' ? { responseJson: body } : {}),
  actorPersona: who,
  actorTenant: `tenant-${who}`,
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

const settle = (facts: readonly KisFact[]): string => {
  const s = thinWireEffectOf(capsule(facts), WIRE_ONLY)
  return s.kind === 'refused' ? s.reason : s.kind === 'live_effect' ? s.effect.kind : s.kind
}

const OWNER_ROWS = [{ id: 41, title: 'quarterly merger memo' }]
const ACTOR_ROWS = [{ id: 7, title: 'grocery list draft' }]

for (const custody of ['json', 'text'] as const) {
  describe(`empty actor baseline (${custody} body custody)`, () => {
    const owner = read('o', 1, 'owner', 'owner', OWNER_ROWS, custody)
    const probe = read('probe', 3, 'actor', 'owner', OWNER_ROWS, custody)
    const baseline = (body: unknown) => read('b', 2, 'actor', 'actor', body, custody)

    for (const empty of [[], { items: [] }])
      test(`a complete empty own baseline ${JSON.stringify(empty)} witnesses the cross-tenant read`, () => {
        const facts = [owner, baseline(empty), probe]
        assert.equal(counterpartyWitnessOf(capsule(facts), probe), 'same_object_served')
        assert.equal(settle(facts), 'disclosure')
      })

    test('control: a non-empty own baseline is witnessed the same way', () => {
      const facts = [owner, baseline(ACTOR_ROWS), probe]
      assert.equal(counterpartyWitnessOf(capsule(facts), probe), 'same_object_served')
      assert.equal(settle(facts), 'disclosure')
    })

    test('clean twin: an ignored selector serving [] to both principals is refused', () => {
      const facts = [
        read('o', 1, 'owner', 'owner', [], custody),
        baseline([]),
        read('probe', 3, 'actor', 'owner', [], custody),
      ]
      assert.equal(counterpartyWitnessOf(capsule(facts), facts[2]!), null)
      assert.notEqual(settle(facts), 'disclosure')
    })

    test('clean twin: an ignored selector serving the actor its own rows is refused', () => {
      const own = read('probe', 3, 'actor', 'owner', ACTOR_ROWS, custody)
      const facts = [read('o', 1, 'owner', 'owner', ACTOR_ROWS, custody), baseline(ACTOR_ROWS), own]
      assert.equal(counterpartyWitnessOf(capsule(facts), own), null)
      assert.notEqual(settle(facts), 'disclosure')
    })

    test('a broker-cut empty baseline still vetoes', () => {
      const cut = { ...baseline([]), responseHeaders: { 'x-kovo-truncated': '1' } }
      assert.equal(counterpartyWitnessOf(capsule([owner, cut, probe]), probe), null)
    })
  })
}

test('a blank or absent own baseline body still vetoes', () => {
  const owner = read('o', 1, 'owner', 'owner', OWNER_ROWS, 'text')
  const probe = read('probe', 3, 'actor', 'owner', OWNER_ROWS, 'text')
  const { responseBody: _, ...absent } = read('b', 2, 'actor', 'actor', [], 'text')
  for (const base of [absent, { ...absent, responseBody: '' }, { ...absent, responseBody: '  ' }])
    assert.equal(counterpartyWitnessOf(capsule([owner, base, probe]), probe), null)
})
