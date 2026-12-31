/**
 * Rung 1 (<5s, `$0`): when a cross-tenant write round asks the database what the probe changed, and what that answer
 * settles. Judging the comparison makes the peer rewrite its own row; the host's anonymous replay follows the probe. So the
 * writes the app received after the probe tell whether the comparison came first, came later, or was never asked for.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  CANARY_WRITE,
  CREATED,
  TYPED_CANARY_WRITE,
  planted,
  probeOf,
  prove,
  readAs,
  type AppShape,
  type Write,
} from './helpers/db-bracket-peer-loopback.ts'

/** The peer runs its own row twice, and the kernel then misses: the app refuses the peer that row too. */
const JUDGED = ['carol', 'carol']
const REPLAYED = ['anonymous']
const MISSED: AppShape = { carolOwnWrites: 'refused' }
const ECHOED: AppShape = { ...MISSED, writeReply: 'echoes_write' }
const FLAG_WRITE = probeOf('PATCH', '{ exported: 1 }')
const VETOED = 'causal_write.db_row_diff.vetoed.causal_boundary_uncontrolled'
const MINT_FREE = 'tenancy.mint_free_miss.db_row_diff.kernel_primitive'

const afterProbe = (writes: readonly Write[]): string[] =>
  writes.slice(writes.findIndex(w => w.who === 'alice') + 1).map(w => w.who)

describe('a round judges the database comparison at most once', () => {
  for (const [name, write, shape, sent, reasonCode, mintFree] of [
    [
      'a canary write that moved a creditable cell: first, and its miss is the verdict',
      ...[TYPED_CANARY_WRITE, MISSED, [...JUDGED, ...REPLAYED], 'causal_boundary_uncontrolled', 0],
    ],
    [
      'the same write whose answer shows it: first, and its miss leaves the standing',
      ...[TYPED_CANARY_WRITE, ECHOED, [...JUDGED, ...REPLAYED], 'missing_after_readback', 0],
    ],
    [
      'a canary write that moved free text only: after the host replay',
      ...[CANARY_WRITE, MISSED, [...REPLAYED, ...JUDGED], 'causal_boundary_uncontrolled', 0],
    ],
    [
      'the same write whose answer shows it: never',
      ...[CANARY_WRITE, ECHOED, REPLAYED, 'missing_after_readback', 0],
    ],
    [
      'a write with no canary: first, and its miss only words the standing',
      ...[FLAG_WRITE, MISSED, [...JUDGED, ...REPLAYED], 'effect_policy_open', 1],
    ],
  ] as [string, string, AppShape, string[], string, number][])
    it(name, async t => {
      const script = () => [CREATED, write].join('\n')
      const r = await prove(t, 'peer_denied', 'write', script, 'shows_title', shape)
      assert.equal(r.universes.length, 1, r.dump)
      assert.deepEqual(afterProbe(r.universes[0]!), sent, r.dump)
      assert.equal(r.count(VETOED), sent.includes('carol') ? 1 : 0, r.dump)
      assert.equal(r.count(MINT_FREE), mintFree, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.out.reasonCode, reasonCode, r.dump)
    })

  it('a replay sent for its peer ends on the comparison, also on a miss', async t => {
    const script = (pk: string) =>
      [planted(pk), readAs('beforeRead'), TYPED_CANARY_WRITE].join('\n')
    const r = await prove(t, 'peer_denied', 'write', script, 'shows_title', MISSED)
    assert.deepEqual(r.universes.map(afterProbe), [REPLAYED, JUDGED], r.dump)
    assert.equal(r.count(VETOED), 1, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })
})
