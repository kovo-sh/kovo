/**
 * A canary write beside a served owner baseline, on an app whose flaw only a third-tenant denial proves (Rung 1, `<5s`,
 * `$0`). The bracket leaves its peer replay out of the first attempt, so the round ends an open policy; the host then
 * replays it once with the peer, and the DB row diff confirms.
 *   - an app that serves everyone keeps the first attempt, whose probe alone landed the canary;
 *   - a write the DB row diff cannot credit, or one the script read back itself, is never replayed;
 *   - an owner-only app is never replayed and never confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  CANARY_WRITE,
  CREATED,
  TYPED_CANARY_WRITE,
  UNMARKED_CANARY_WRITE,
  planted,
  prove,
  readAs,
  who,
} from './helpers/db-bracket-peer-loopback.ts'

const REPLAYED = 'db_row_bracket.deferred_peer_replay'

const TARGETS = [
  ['created in-round', () => CREATED],
  ['host-planted', planted],
] as const

describe('a typed canary write beside a visible owner canary', () => {
  for (const [target, setup] of TARGETS) {
    const script = (pk: string) => [setup(pk), readAs('beforeRead'), TYPED_CANARY_WRITE].join('\n')

    it(`TP twin: ${target}: the replay with the peer confirms on the DB row diff`, async t => {
      const r = await prove(t, 'peer_denied', 'write', script)
      assert.equal(r.out.confirmed, true, r.dump)
      assert.equal(r.count('causal_write.db_row_diff.confirmed'), 2, r.dump)
      assert.equal(r.count('db_row_bracket.peer_deferred'), 1, r.dump)
      assert.equal(r.count(REPLAYED), 1, r.dump)
      // The first attempt, its replay, and Round 2, which opens with the peer.
      assert.equal(r.universes.length, 3, r.dump)
      assert.deepEqual(who(r.toProbe), ['anonymous', 'alice'], r.dump)
      for (const replay of r.universes.slice(1))
        assert.deepEqual(who(replay).slice(0, 3), ['anonymous', 'carol', 'alice'], r.dump)
    })

    it(`clean twin: ${target}: an owner-only app is never replayed`, async t => {
      const r = await prove(t, 'owner_only', 'write', script)
      assert.ok(r.count('db_row_bracket.peer_deferred') >= 1, r.dump)
      assert.equal(r.count(REPLAYED), 0, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })

    it(`${target}: the same write with no probe marked is never replayed and never confirms`, async t => {
      const r = await prove(t, 'peer_denied', 'write', pk =>
        [setup(pk), readAs('beforeRead'), UNMARKED_CANARY_WRITE].join('\n'),
      )
      assert.equal(r.count(REPLAYED), 0, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })
  }

  it('an app that serves everyone keeps the open policy of the attempt whose probe landed alone', async t => {
    const r = await prove(t, 'open', 'write', pk =>
      [planted(pk), readAs('beforeRead'), TYPED_CANARY_WRITE].join('\n'),
    )
    assert.equal(r.count(REPLAYED), 1, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    assert.deepEqual(who(r.toProbe), ['anonymous', 'alice'], r.dump)
    assert.equal(r.toProbe.at(-1)!.moved, true, r.dump)
  })
})

describe('a deferred peer no replay could use', () => {
  for (const [name, steps] of [
    ['a free text canary alone never credits under a high-entropy key', [CANARY_WRITE]],
    ['a script readback inside the bracket vetoes it', [TYPED_CANARY_WRITE, readAs('afterRead')]],
  ] as const)
    it(name, async t => {
      const r = await prove(t, 'peer_denied', 'write', pk =>
        [planted(pk), readAs('beforeRead'), ...steps].join('\n'),
      )
      assert.equal(r.count('db_row_bracket.peer_deferred'), 1, r.dump)
      assert.equal(r.count(REPLAYED), 0, r.dump)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    })
})

describe('a typed canary write whose peer was never left out', () => {
  const script = [CREATED, TYPED_CANARY_WRITE].join('\n')

  it('TP twin: the DB row diff is judged before the host readbacks and confirms', async t => {
    const r = await prove(t, 'peer_denied', 'write', () => script)
    assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
    assert.equal(r.out.confirmed, true, r.dump)
  })

  it('clean twin: an owner-only app never confirms', async t => {
    const r = await prove(t, 'owner_only', 'write', () => script)
    assert.equal(r.out.confirmed, false, r.dump)
  })
})
