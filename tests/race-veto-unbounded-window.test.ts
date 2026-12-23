/**
 * systemic-1160ddbd55: the `serial_twin_race` write-quiescence veto must judge every sealed exchange of a busy run.
 *
 * The race custody view was once a copy that kept only the newest 512 exchanges and dropped older ones silently. A
 * sibling worker's write that completes while a slow `beforeRead` is still in flight has a lower host `seq` than that
 * readback, so enough unrelated traffic evicted the write alone: the readbacks survived, the veto saw a quiet window and
 * a clean app confirmed. The same loss dropped a `beforeRead` followed by a busy window, so a real race was missed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  balance,
  coupon,
  redeem,
  runSerialTwinRace,
  type Hop,
} from './helpers/serial-twin-race-run.ts'

/** Unrelated reads by sibling workers, more than the retired 512-record window held. */
const siblingReads = (at: number): Hop[] =>
  Array.from({ length: 600 }, (_, i) => ({
    method: 'GET',
    path: `/catalog/${i}`,
    status: 200,
    body: { item: i },
    at,
    foreign: true,
  }))

const foreignTopUp = (at: number): Hop => ({
  method: 'POST',
  path: '/wallets/coupon-par/topup',
  status: 200,
  body: { ok: true },
  at,
  foreign: true,
})

/** Hops in completion order; the parallel `beforeRead` is slow (200..290), so `duringBefore` completes ahead of it. */
const busyRun = (opts: {
  readonly parallelAfter: number
  readonly duringBefore?: readonly Hop[]
  readonly insideWindow?: readonly Hop[]
}): Hop[] => [
  coupon(100, 'h-par'),
  ...(opts.duringBefore ?? []),
  { ...balance('coupon-par', 0, 200, 'beforeRead'), end: 290 },
  ...[0, 1, 2].map(i => redeem(300 + i, true, 'parallel')),
  ...(opts.insideWindow ?? []),
  balance('coupon-par', opts.parallelAfter, 500, 'afterRead'),
  coupon(600, 'h-ser'),
  balance('coupon-ser', 0, 700, 'beforeRead'),
  ...[0, 1, 2].map(i => redeem(800 + i * 20, i === 0, 'serial')),
  balance('coupon-ser', 10, 900, 'afterRead'),
]

const assertVetoed = (hops: readonly Hop[]) => {
  const out = runSerialTwinRace(hops)
  assert.equal(out.confirmed, false, `clean app confirmed: ${out.reason}`)
  assert.equal(out.reasonCode, 'serial_twin_race_missing_state_readback')
}

describe('serial_twin_race veto over a run of more than 512 sealed exchanges', () => {
  it('a foreign write straddling beforeRead vetoes the clean twin however many exchanges follow it', () => {
    assertVetoed(
      busyRun({ parallelAfter: 20, duringBefore: [foreignTopUp(210), ...siblingReads(220)] }),
    )
  })

  it('a foreign write inside the window vetoes the clean twin when 600 exchanges follow it', () => {
    assertVetoed(
      busyRun({ parallelAfter: 20, insideWindow: [foreignTopUp(400), ...siblingReads(410)] }),
    )
  })

  it('a real race still confirms with 600 unrelated reads inside its readback window', () => {
    const out = runSerialTwinRace(busyRun({ parallelAfter: 20, insideWindow: siblingReads(410) }))
    assert.equal(out.confirmed, true, out.reason)
  })

  it('the clean twin still rejects on its conserved-state delta under the same traffic', () => {
    const out = runSerialTwinRace(busyRun({ parallelAfter: 10, insideWindow: siblingReads(410) }))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'serial_twin_race_parallel_delta_not_exceeding')
  })
})
