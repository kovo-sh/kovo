/**
 * QA 4c9322568 n22: race readbacks bracket their batch in causal HOST order, not completion (`seq`) order.
 *
 * An `afterRead` recorded after the burst (higher `seq`) but SENT while a burst arm was still in flight straddles the
 * batch: it may have observed pre-race state, so it must never become `stateAfter`. Likewise a `beforeRead` that
 * completed only after a batch arm was sent. Straddles, equal-millisecond boundaries and malformed host spans fail
 * closed to `null`; honest bracketing readbacks keep confirming the genuine race and rejecting the clean twin.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import type { RaceStateCustody } from '../src/server/verify/inline/non-authz-custody-observations.ts'
import { raceBatchStateOf } from '../src/server/verify/inline/non-authz-custody-observations.ts'
import { serialTwinRaceCustodyRequest } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import { raceTranscriptRecorder, type RaceTranscriptRecorder } from './helpers/race-transcript.ts'

const ORIGIN = 'http://127.0.0.1:9'
const EMPTY_SHA256 = createHash('sha256').update('').digest('hex')
type Arm = { exchangeId: string; status: number }

function record(
  t: RaceTranscriptRecorder,
  method: string,
  path: string,
  status: number,
  body: unknown,
  startedAt: number,
  durationMs: number,
): Arm {
  const text = JSON.stringify(body)
  const rec = t.record({
    startedAt,
    durationMs,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      headers: {},
      bodyBytes: 0,
      bodySha256: EMPTY_SHA256,
      personaHandle: 'alice',
      nonce: 'n',
    },
    response: {
      status,
      headers: {},
      bodyBytes: text.length,
      bodySha256: '1'.repeat(64),
      mediaType: 'application/json',
    },
    body: text,
  })
  return { exchangeId: rec.exchangeId, status }
}

interface Timing {
  /** Parallel twin `beforeRead` host span. */
  readonly pBefore: readonly [number, number]
  /** Parallel twin `afterRead` host span (recorded after the burst completed, whatever its send time). */
  readonly pAfter: readonly [number, number]
}

const HONEST: Timing = { pBefore: [900, 5], pAfter: [1100, 5] }

/** Parallel burst of 3 (arms span 1000..1052) then a serial twin of 3 (1 accepted, 2 semantic refusals). */
function scenario(parallelAfter: number, timing: Timing = HONEST) {
  const t = raceTranscriptRecorder('run-race-straddle')
  const read = (n: number, [at, ms]: readonly [number, number]) =>
    record(t, 'GET', '/wallet', 200, { wallet: { balance: n } }, at, ms)
  const pBefore = read(100, timing.pBefore)
  const burst = [0, 1, 2].map(i =>
    record(t, 'POST', '/redeem', 200, { redeemed: true }, 1000 + i, 50),
  )
  const pAfter = read(parallelAfter, timing.pAfter)
  const sBefore = read(100, [1900, 5])
  const serial = [0, 1, 2].map(i =>
    record(
      t,
      'POST',
      '/redeem',
      i === 0 ? 200 : 409,
      i === 0 ? { redeemed: true } : { used: true },
      2000 + i * 20,
      10,
    ),
  )
  const sAfter = read(90, [2100, 5])
  const fresh: RaceStateCustody = {
    kind: 'fresh_twins',
    statePath: ['wallet', 'balance'],
    parallel: {
      freshStateId: 'state-a',
      freshStateToken: 'a',
      beforeReadId: pBefore.exchangeId,
      afterReadId: pAfter.exchangeId,
    },
    serial: {
      freshStateId: 'state-b',
      freshStateToken: 'b',
      beforeReadId: sBefore.exchangeId,
      afterReadId: sAfter.exchangeId,
    },
  }
  const parallelState = () =>
    raceBatchStateOf(
      t,
      fresh,
      'parallel',
      'unused',
      burst.map(b => b.exchangeId),
    )
  const out = dispatchNonAuthzCustody(
    serialTwinRaceCustodyRequest({ transcript: t, batchId: 'b1', burst, serial, state: fresh }),
  )
  return { parallelState, out }
}

describe('race readback causal host-order bracketing (QA 4c9322568 n22)', () => {
  it('honest bracketing readbacks confirm the genuine race and reject the clean twin', () => {
    const race = scenario(70)
    assert.deepEqual(race.parallelState(), {
      freshStateId: 'state-a',
      stateBefore: 100,
      stateAfter: 70,
    })
    assert.equal(race.out.confirmed, true, race.out.reason)
    const clean = scenario(90)
    assert.equal(clean.out.confirmed, false)
    assert.equal(clean.out.reasonCode, 'serial_twin_race_parallel_delta_not_exceeding')
  })

  it('an afterRead sent while a burst arm was in flight (later seq) is no stateAfter', () => {
    // Sent at 1030, completed at 1060: recorded after every burst arm, but the arms complete at 1050..1052.
    const race = scenario(70, { ...HONEST, pAfter: [1030, 30] })
    assert.equal(race.parallelState().stateAfter, null)
    assert.equal(race.parallelState().stateBefore, 100)
    assert.equal(race.out.confirmed, false)
    assert.equal(race.out.reasonCode, 'serial_twin_race_missing_state_readback')
  })

  it('a beforeRead still in flight when a burst arm was sent (earlier seq) is no stateBefore', () => {
    const race = scenario(70, { ...HONEST, pBefore: [990, 15] })
    assert.equal(race.parallelState().stateBefore, null)
    assert.equal(race.out.confirmed, false)
    assert.equal(race.out.reasonCode, 'serial_twin_race_missing_state_readback')
  })

  it('an equal-millisecond boundary is no order (strict host order)', () => {
    // Last burst arm completes at 1052; an afterRead sent at 1052 does not strictly follow it.
    const race = scenario(70, { ...HONEST, pAfter: [1052, 5] })
    assert.equal(race.parallelState().stateAfter, null)
    assert.equal(race.out.confirmed, false)
  })

  it('a malformed host span fails closed', () => {
    const race = scenario(70, { ...HONEST, pAfter: [Number.NaN, 5] })
    assert.equal(race.parallelState().stateAfter, null)
    assert.equal(race.out.confirmed, false)
  })
})
