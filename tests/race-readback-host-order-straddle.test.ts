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

interface Reader {
  readonly personaHandle: string
  readonly actorTenant?: string
  readonly headers?: Readonly<Record<string, string>>
}
const ALICE: Reader = { personaHandle: 'alice' }

function record(
  t: RaceTranscriptRecorder,
  method: string,
  path: string,
  status: number,
  body: unknown,
  startedAt: number,
  durationMs: number,
  reader: Reader = ALICE,
): Arm {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  const rec = t.record({
    startedAt,
    durationMs,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      headers: { ...reader.headers },
      bodyBytes: 0,
      bodySha256: EMPTY_SHA256,
      personaHandle: reader.personaHandle,
      actorTenant: reader.actorTenant ?? null,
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

/** Who sends each readback: parallel before / after, serial before / after. */
type Readers = readonly [Reader, Reader, Reader, Reader]

/** Parallel burst of 3 (arms span 1000..1052) then a serial twin of 3 (1 accepted, 2 semantic refusals). */
function scenario(
  parallelAfter: number | { readonly wireText: string },
  timing: Timing = HONEST,
  readers: Readers = [ALICE, ALICE, ALICE, ALICE],
) {
  const t = raceTranscriptRecorder('run-race-straddle')
  const read = (n: typeof parallelAfter, [at, ms]: readonly [number, number], reader: Reader) => {
    const body = typeof n === 'number' ? { wallet: { balance: n } } : n.wireText
    return record(t, 'GET', '/wallet', 200, body, at, ms, reader)
  }
  const pBefore = read(100, timing.pBefore, readers[0])
  const burst = [0, 1, 2].map(i =>
    record(t, 'POST', '/redeem', 200, { redeemed: true }, 1000 + i, 50),
  )
  const pAfter = read(parallelAfter, timing.pAfter, readers[1])
  const sBefore = read(100, [1900, 5], readers[2])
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
  const sAfter = read(90, [2100, 5], readers[3])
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

describe('race readbacks are bound to one reader', () => {
  const org = (value: string, extra: Record<string, string> = {}): Reader => ({
    personaHandle: 'alice',
    headers: { 'X-Org': value, ...extra },
  })
  const refused = (readers: Readers) => {
    const race = scenario(70, HONEST, readers)
    assert.deepEqual(race.parallelState(), {
      freshStateId: 'state-a',
      stateBefore: null,
      stateAfter: null,
    })
    assert.equal(race.out.confirmed, false)
    assert.equal(race.out.reasonCode, 'serial_twin_race_missing_state_readback')
  }

  it('a burst afterRead sent by another persona forwards no state', () => {
    refused([ALICE, { personaHandle: 'bob' }, ALICE, ALICE])
  })

  it('a burst afterRead sent under another tenant header or tenant forwards no state', () => {
    refused([org('main'), org('other'), org('main'), org('main')])
    refused([ALICE, org('other'), ALICE, ALICE])
    refused([ALICE, { ...ALICE, actorTenant: 'other' }, ALICE, ALICE])
  })

  it('a serial twin read by another persona than the burst twin forwards no state', () => {
    const bob: Reader = { personaHandle: 'bob' }
    refused([ALICE, ALICE, bob, bob])
  })

  it('one reader still confirms when only header case, order or trace ids differ', () => {
    const readers: Readers = [
      org('main', { Accept: 'application/json', traceparent: 't-1' }),
      { personaHandle: 'alice', headers: { accept: 'application/json', 'x-org': 'main' } },
      org('main', { Accept: 'application/json', traceparent: 't-2' }),
      org('main', { Accept: 'application/json', 'X-Request-Id': 'r-4' }),
    ]
    const race = scenario(70, HONEST, readers)
    assert.equal(race.out.confirmed, true, race.out.reason)
    assert.equal(scenario(90, HONEST, readers).out.confirmed, false)
  })
})

describe('race readback numbers are read off the whole wire text', () => {
  /** The burst twin's before / after bodies as the app spelled them; the serial twin moves 100 -> 90. */
  const readbacks = (
    before: string,
    after: string,
    path: readonly string[] = ['balance'],
    afterHeaders: Readonly<Record<string, string>> = {},
  ) => {
    const t = raceTranscriptRecorder('run-race-wire')
    const send = (
      method: string,
      at: number,
      body: string,
      headers: Readonly<Record<string, string>> = {},
    ) =>
      t.record({
        startedAt: at,
        durationMs: 5,
        request: {
          origin: ORIGIN,
          method,
          pathAndQuery: method === 'GET' ? '/wallet' : '/redeem',
          headers: {},
          bodyBytes: 0,
          bodySha256: EMPTY_SHA256,
          personaHandle: 'alice',
          actorTenant: null,
          nonce: 'n',
        },
        response: {
          status: 200,
          headers,
          bodyBytes: body.length,
          bodySha256: '1'.repeat(64),
          mediaType: 'application/json',
        },
        body,
      }).exchangeId
    const beforeReadId = send('GET', 100, before)
    const arm = send('POST', 200, '{}')
    const afterReadId = send('GET', 300, after, afterHeaders)
    const twin = { freshStateId: 's', freshStateToken: 'tok', beforeReadId, afterReadId }
    const custody: RaceStateCustody = {
      kind: 'fresh_twins',
      statePath: path,
      parallel: twin,
      serial: twin,
    }
    const { stateBefore, stateAfter } = raceBatchStateOf(t, custody, 'parallel', 'unused', [arm])
    return [stateBefore, stateAfter]
  }

  it('a body that repeats a key has no single state', () => {
    assert.deepEqual(readbacks('{"balance":100}', '{"balance":90,"balance":70}'), [100, null])
    // The clean twin settled at 90; its last copy alone reads as the double spend.
    const clean = scenario({ wireText: '{"wallet":{"balance":90,"balance":70}}' })
    assert.equal(clean.out.confirmed, false, `clean app confirmed: ${clean.out.reason}`)
    assert.equal(clean.out.reasonCode, 'serial_twin_race_missing_state_readback')
    assert.equal(scenario({ wireText: '{"wallet":{"balance":70}}' }).out.confirmed, true)
  })

  it('a numeral a double cannot carry is no state, and one beside the state is ignored', () => {
    // 9007199254740993 reads as ...992: a delta of one unit would read as none, or as two.
    assert.deepEqual(readbacks('{"balance":9007199254740993}', '{"balance":9007199254740994}'), [
      null,
      9007199254740994,
    ])
    assert.deepEqual(readbacks('{"a/b~c":[9007199254740993]}', '{"a/b~c":[1]}', ['a/b~c', '0']), [
      null,
      1,
    ])
    const beside = (n: string) => `{"id":9007199254740993,"balance":${n}}`
    assert.deepEqual(readbacks(beside('100.00'), beside('70.00')), [100, 70])
  })

  it('a body the broker cut is no state, even when its prefix still parses', () => {
    assert.deepEqual(readbacks('100', '70', []), [100, 70])
    assert.deepEqual(readbacks('100', '70', [], { 'X-Kovo-Truncated': '1' }), [100, null])
  })
})
