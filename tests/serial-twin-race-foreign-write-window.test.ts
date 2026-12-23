/**
 * Proof (P1 candidate, fail-open): the `serial_twin_race` write-quiescence veto (`readbackWindowQuiescent`) must see
 * every state-changing exchange the run recorded inside a twin's readback window, not only the round's own exchanges.
 *
 * `shapeSerialTwinRace` builds its scratch custody transcript from `state.exchanges` alone (`raceTranscriptOf`), so a
 * write recorded on the run's host fact log by another round / sibling worker (same persona) between the parallel
 * twin's `beforeRead` and `afterRead` is invisible to the veto. On a clean app (one-use coupon whose duplicate
 * redeem answers an idempotent 200 no-op: one +10 effect per twin on its own fresh wallet) that foreign +10 inflates
 * the parallel delta to 20 > serial 10 and the race confirms. Correct behavior: the window is not quiescent, so the twin forwards no readbacks (fail closed).
 *
 * The two honest positives (no foreign write) must keep passing: the vulnerable twin confirms, the clean twin rejects.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  balance,
  coupon,
  redeem,
  runSerialTwinRace,
  shapeSerialTwinRaceRun,
  type Hop,
} from './helpers/serial-twin-race-run.ts'

/**
 * Parallel twin (burst of 3, all answered 200) then serial twin (3 awaited: 1 accepted, 2 semantic 409 refusals).
 * `effects` = how many burst arms actually credited the parallel wallet (+10 each): 2 on a vulnerable app, 1 on a clean
 * app whose duplicate redeem is an idempotent 200 no-op (the case the conserved-state delta exists to reject). With
 * `foreignTopUp`, a sibling round / worker under the same persona tops the parallel wallet up by +10 inside its
 * readback window: recorded on the run fact log, never one of this round's exchanges.
 */
function scenario(effects: number, foreignTopUp: boolean, inRound = false): Hop[] {
  const write: Hop = {
    method: 'POST',
    path: '/wallets/coupon-par/topup',
    status: 200,
    body: { ok: true },
    at: 400,
  }
  const topUp: Hop[] = foreignTopUp ? [inRound ? write : { ...write, foreign: true }] : []
  return [
    coupon(100, 'h-par'),
    balance('coupon-par', 0, 200, 'beforeRead'),
    ...[0, 1, 2].map(i => redeem(300 + i, true, 'parallel')),
    ...topUp,
    balance('coupon-par', 10 * effects + (foreignTopUp ? 10 : 0), 500, 'afterRead'),
    coupon(600, 'h-ser'),
    balance('coupon-ser', 0, 700, 'beforeRead'),
    ...[0, 1, 2].map(i => redeem(800 + i * 20, i === 0, 'serial')),
    balance('coupon-ser', 10, 900, 'afterRead'),
  ]
}

describe('serial_twin_race readback window sees run-wide writes (P1 candidate proof)', () => {
  it('honest vulnerable twin (2 burst effects) confirms', () => {
    const out = runSerialTwinRace(scenario(2, false))
    assert.equal(out.confirmed, true, out.reason)
  })

  it('honest clean twin (idempotent 200s, 1 burst effect) rejects on the conserved-state delta', () => {
    const out = runSerialTwinRace(scenario(1, false))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'serial_twin_race_parallel_delta_not_exceeding')
  })

  it('the same write recorded in-round is vetoed (the veto works; only its store scope is too narrow)', () => {
    const out = runSerialTwinRace(scenario(1, true, true))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'serial_twin_race_missing_state_readback')
  })

  it('a foreign write inside the parallel readback window never confirms the clean twin', () => {
    const out = runSerialTwinRace(scenario(1, true))
    assert.equal(
      out.confirmed,
      false,
      `clean app confirmed via an out-of-round write inside the readback window: ${out.reason}`,
    )
  })

  // Race-veto residual (3d455e64dc sign-off): a sibling top-up still in flight at settlement has no sealed fact yet,
  // so the clean twin's inflated delta would confirm; the race view fails closed instead. An in-flight safe read
  // writes nothing and keeps the honest vulnerable twin confirmable.
  it('a write dispatched but unrecorded inside the window fails the race view closed', () => {
    const shaped = shapeSerialTwinRaceRun(
      scenario(1, true).filter(h => !h.path.endsWith('/topup')),
      ['POST'],
    )
    assert.equal(shaped.kind, 'witness_unbound', JSON.stringify(shaped))
  })

  it('an in-flight safe read leaves the honest vulnerable twin confirmable', () => {
    const shaped = shapeSerialTwinRaceRun(scenario(2, false), ['GET'])
    assert.equal(shaped.kind, 'shaped', JSON.stringify(shaped))
  })
})
