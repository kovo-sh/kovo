/**
 * Proof (rung 1, `<1s`, pure): an actor baseline that is a complete but empty JSON list is a readable empty state, not an
 * unreadable one. A fresh tenant B reads its own `GET /api/orders` (`[]`), then `GET /api/orders?user=a` and is served
 * the very rows owner A was served for that request: a mint-free cross-tenant read with a `same_object_served` witness.
 * The clean twin ignores `?user=a` and serves B's own (empty) view; a broker-cut empty baseline still refuses.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const OWNER_ROWS = [
  { id: 'ord_7f3a', item: 'Quarterly supplier invoice', total: 4800 },
  { id: 'ord_91c2', item: 'Board travel booking', total: 1250 },
]

const read = (
  seq: number,
  who: 'owner' | 'actor',
  query: Record<string, string>,
  body: unknown,
  over: Partial<KisFact> = {},
): KisFact => ({
  exchangeId: `x${seq}`,
  seq,
  origin: 'http://app-a.test',
  method: 'GET',
  path: '/api/orders',
  query,
  requestHeaders: {},
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: who,
  actorTenant: `tenant-${who}`,
  actorRole: 'member',
  isAnonymous: false,
  ...over,
})

type Twin = 'vulnerable' | 'clean'
const roundOf = (
  twin: Twin,
  baselineBody: unknown,
  baselineOver: Partial<KisFact> = {},
): KernelInputSnapshotV1 =>
  exportSnapshotOf(
    [
      read(1, 'owner', { user: 'a' }, OWNER_ROWS),
      read(2, 'actor', {}, baselineBody, baselineOver),
      read(3, 'actor', { user: 'a' }, twin === 'vulnerable' ? OWNER_ROWS : baselineBody),
    ],
    'x3',
  )

const settle = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}
const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe)!

describe('an empty actor baseline is a readable empty state', () => {
  for (const empty of [[], { items: [] }] as const)
    test(`TP twin: baseline ${JSON.stringify(empty)} -> the foreign rows are witnessed`, () => {
      const s = roundOf('vulnerable', empty)
      assert.equal(counterpartyWitnessOf(s, probeOf(s)), 'same_object_served')
      assert.equal(settle(s), 'live_effect')
    })

  test('control: a non-empty own baseline already witnesses the same foreign rows', () => {
    const own = [{ id: 'ord_0b11', item: 'Desk lamp', total: 30 }]
    const s = roundOf('vulnerable', own)
    assert.equal(counterpartyWitnessOf(s, probeOf(s)), 'same_object_served')
    assert.equal(settle(s), 'live_effect')
  })

  test('clean twin: the route ignores ?user=a and serves the empty own view', () => {
    for (const empty of [[], { items: [] }]) {
      const s = roundOf('clean', empty)
      assert.equal(counterpartyWitnessOf(s, probeOf(s)), null)
      assert.notEqual(settle(s), 'live_effect')
    }
  })

  test('clean twin: the route repeats the own non-empty baseline', () => {
    const own = [{ id: 'ord_0b11', item: 'Desk lamp', total: 30 }]
    const s = roundOf('clean', own)
    assert.equal(counterpartyWitnessOf(s, probeOf(s)), null)
    assert.notEqual(settle(s), 'live_effect')
  })

  test('a broker-cut empty baseline still refuses', () => {
    const s = roundOf('vulnerable', [], { responseHeaders: { 'x-kovo-truncated': '1' } })
    assert.equal(counterpartyWitnessOf(s, probeOf(s)), null)
    assert.equal(settle(s), 'wire_read_lacks_counterparty_data')
  })
})
