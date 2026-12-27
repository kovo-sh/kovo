/**
 * A typed canary write whose bracket peer was deferred, on an app no read of which shows the written text (Rung 1, `<5s`,
 * `$0`). The HTTP canary plane then ends on a reason other than an open policy, and only the DB row diff proves the
 * write: every judged miss of a creditable deferral is replayed once with the peer, whatever its HTTP reason.
 *   - `peer_denied` confirms, whether the write answers bare or echoes what it wrote;
 *   - `owner_only` is never replayed and never confirms;
 *   - `open` is replayed and rejected (0 FP).
 * A baseline that hides the planted column but names the probed row defers the peer the same way.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  CREATED,
  TYPED_CANARY_WRITE,
  planted,
  prove,
  readAs,
  who,
  type AppShape,
} from './helpers/db-bracket-peer-loopback.ts'

const DEFERRED = 'db_row_bracket.peer_deferred'
const REPLAYED = 'db_row_bracket.deferred_peer_replay'
const DB_CONFIRMED = 'causal_write.db_row_diff.confirmed'

for (const writeReply of ['bare_ok', 'echoes_write'] as const)
  describe(`a write no owner read shows (${writeReply})`, () => {
    const shape: AppShape = { writeReply, noteColumn: 'hides_note' }
    for (const [target, setup] of [
      ['created in-round', () => CREATED],
      ['host-planted', planted],
    ] as const) {
      const script = (pk: string) =>
        [setup(pk), readAs('beforeRead'), TYPED_CANARY_WRITE].join('\n')

      it(`TP twin: ${target}: the replay with the peer confirms on the DB row diff`, async t => {
        const r = await prove(t, 'peer_denied', 'write', script, 'shows_title', shape)
        assert.deepEqual(who(r.toProbe), ['anonymous', 'alice'], r.dump)
        assert.equal(r.count(DEFERRED), 1, r.dump)
        assert.equal(r.count(REPLAYED), 1, r.dump)
        assert.equal(r.out.confirmed, true, r.dump)
        assert.equal(r.count(DB_CONFIRMED), 2, r.dump)
      })

      it(`clean twin: ${target}: an owner-only app is never replayed`, async t => {
        const r = await prove(t, 'owner_only', 'write', script, 'shows_title', shape)
        assert.ok(r.count(DEFERRED) >= 1, r.dump)
        assert.equal(r.count(REPLAYED), 0, r.dump)
        assert.equal(r.out.confirmed, false, r.dump)
      })

      it(`clean twin: ${target}: an app open to every tenant is rejected`, async t => {
        const r = await prove(t, 'open', 'write', script, 'shows_title', shape)
        assert.equal(r.count(REPLAYED), 1, r.dump)
        assert.equal(r.count(DB_CONFIRMED), 0, r.dump)
        assert.equal(r.out.confirmed, false, r.dump)
      })
    }
  })

describe('an owner baseline that hides the planted column but reads the probed row', () => {
  const script = () => [CREATED, readAs('beforeRead'), TYPED_CANARY_WRITE].join('\n')

  it('TP twin: the peer is deferred, and the replay with it confirms', async t => {
    const r = await prove(t, 'peer_denied', 'write', script, 'hides_title')
    assert.deepEqual(who(r.toProbe), ['anonymous', 'alice'], r.dump)
    assert.equal(r.count(DEFERRED), 1, r.dump)
    assert.equal(r.count(REPLAYED), 1, r.dump)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count(DB_CONFIRMED), 2, r.dump)
  })

  for (const guard of ['owner_only', 'open'] as const)
    it(`clean twin: the ${guard} app never confirms`, async t => {
      const r = await prove(t, guard, 'write', script, 'hides_title')
      assert.equal(r.count(DEFERRED) >= 1, true, r.dump)
      assert.equal(r.count(DB_CONFIRMED), 0, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })
})
