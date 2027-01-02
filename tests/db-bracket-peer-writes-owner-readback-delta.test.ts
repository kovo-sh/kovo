/**
 * The DB write bracket's peer writes against the owner's HTTP readback (Rung 1, `<5s`, `$0`). The Tier 2 intake reads a
 * write's `state_delta` off the owner's reads around the probe, and any other landed write between them erases it:
 *   - a round the bracket cannot arm (alice's identity row is unresolved) sends no peer own-row run, so its owner
 *     readback still shows the probe's effect alone;
 *   - a round replayed with its peer, whose replay the kernel refuses, keeps the first attempt and its clean delta;
 *   - a round whose anonymous control was served is never replayed: no peer could make it confirm;
 *   - clean twins never confirm and show no delta.
 * Real seams as in `helpers/db-bracket-peer-loopback.ts`; the delta is read by the production `thinWireEffectOf`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  CREATED,
  TYPED_CANARY_WRITE,
  probeOf,
  prove,
  readAs,
  who,
} from './helpers/db-bracket-peer-loopback.ts'

const FLAG_WRITE = probeOf('PATCH', '{ exported: 1 }')
const REPLAYED = 'db_row_bracket.deferred_peer_replay'
const OWN_RUN = 'db_row_bracket.peer_own_sent'
const UNRESOLVED = 'causal_write.unarmed.db_bracket_actor_identity_unresolved'

const scriptOf = (write: string) => () => [CREATED, readAs('beforeRead'), write].join('\n')

describe('a bracket that cannot arm sends no peer write ahead of the owner readback', () => {
  for (const [name, write, peers, refusedAs] of [
    [
      'a flag write, its peer replay sent',
      FLAG_WRITE,
      ['anonymous', 'carol', 'alice'],
      // The owner-only app refused the probe: the round stands on that refusal, not on the mint the probe lacked.
      'probe_not_ok_or_empty_data',
    ],
    [
      'a canary write, its peer deferred',
      TYPED_CANARY_WRITE,
      ['anonymous', 'alice'],
      'causal_write_unarmed',
    ],
  ] as const) {
    it(`TP twin: ${name}: the owner readback shows the probe's own delta`, async t => {
      const r = await prove(t, 'peer_denied', 'write', scriptOf(write), 'shows_title', {
        aliceIdentity: 'unresolved',
      })
      assert.deepEqual(who(r.toProbe), peers, r.dump)
      assert.ok(r.count(UNRESOLVED) >= 1, r.dump)
      assert.equal(r.count(OWN_RUN), 0, r.dump)
      assert.equal(r.count(REPLAYED), 0, r.dump)
      // The probe's is the one write that moved a row.
      const moved = r.universes.flat().filter(w => w.moved)
      assert.deepEqual(who(moved), ['alice'], r.dump)
      assert.deepEqual(r.httpEffects, ['state_delta'], r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })

    it(`clean twin: ${name}: an owner-only app shows no delta and never confirms`, async t => {
      const r = await prove(t, 'owner_only', 'write', scriptOf(write), 'shows_title', {
        aliceIdentity: 'unresolved',
      })
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.count(OWN_RUN), 0, r.dump)
      assert.equal(r.out.reasonCode, refusedAs, r.dump)
      assert.deepEqual(r.httpEffects, ['refused'], r.dump)
    })
  }
})

describe('a refused replay leaves the first attempt standing', () => {
  it("TP twin: the app refuses the peer's own-row run: the first attempt keeps its clean delta", async t => {
    const script = scriptOf(TYPED_CANARY_WRITE)
    const r = await prove(t, 'peer_denied', 'write', script, 'shows_title', {
      carolOwnWrites: 'refused',
    })
    assert.equal(r.count(REPLAYED), 1, r.dump)
    assert.equal(r.count(OWN_RUN), 1, r.dump)
    assert.equal(r.universes.length, 2, r.dump)
    const [attempt, replay] = r.universes
    assert.ok(!who(attempt!).includes('carol'), r.dump)
    assert.deepEqual(who(replay!).slice(0, 3), ['anonymous', 'carol', 'alice'], r.dump)
    // The replay ends on the bracket's own verdict: no HTTP arm follows the peer's own-row run.
    assert.equal(who(replay!).at(-1), 'carol', r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    // The capsule of the attempt that stands is sealed last, as the proof closes.
    assert.equal(r.httpEffects.at(-1), 'state_delta', r.dump)
  })

  it('a served anonymous control is never replayed', async t => {
    const script = scriptOf(TYPED_CANARY_WRITE)
    const r = await prove(t, 'peer_denied', 'write', script, 'shows_title', {
      anonymousWrites: 'accepts_and_ignores',
    })
    assert.equal(r.count('db_row_bracket.peer_deferred'), 1, r.dump)
    assert.equal(r.toProbe.at(-1)!.moved, true, r.dump)
    assert.equal(r.count(REPLAYED), 0, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })
})
