/**
 * Proof (P1 candidate, lossy-adapter-dup-key): the serial-twin race arm identity must not fold a repeated JSON key
 * away. A parallel burst whose raw body writes `qty` twice (large first, small last) and a serial twin writing `qty`
 * once (small) are NOT identical twins: a first-wins server parser applies different values. The twin guard must
 * reject (fail closed), while the clean twin pair (same body, own fresh-state token only) keeps confirming.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  serialTwinRaceCustodyRequest,
  type CustodyRaceArm,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import type { RaceStateCustody } from '../src/server/verify/inline/non-authz-custody-observations.ts'
import { raceTranscriptRecorder, type RaceTranscriptRecorder } from './helpers/race-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const JSON_CT = 'application/json'
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

function record(
  t: RaceTranscriptRecorder,
  method: string,
  path: string,
  body: string,
  status: number,
  response: unknown,
  startedAt: number,
  durationMs: number,
): CustodyRaceArm {
  const text = JSON.stringify(response)
  const rec = t.record({
    startedAt,
    durationMs,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      headers: body ? { 'Content-Type': JSON_CT } : {},
      bodyBytes: Buffer.byteLength(body),
      bodySha256: sha256(body),
      personaHandle: 'alice',
      nonce: 'n',
    },
    response: {
      status,
      headers: {},
      bodyBytes: text.length,
      bodySha256: sha256(text),
      mediaType: JSON_CT,
    },
    body: text,
    rawRequestBody: body,
  })
  return { exchangeId: rec.exchangeId, status }
}

/** Burst of 3 (all accepted) on fresh twin A, serial twin of 3 (1 accepted, 2 refusals) on fresh twin B. */
function race(parallelBody: string, serialBody: string) {
  const t = raceTranscriptRecorder('run-dup-key')
  const read = (n: number, at: number) =>
    record(t, 'GET', '/wallet', '', 200, { wallet: { balance: n } }, at, 5)
  const pBefore = read(100, 900)
  const burst = [0, 1, 2].map(i =>
    record(t, 'POST', '/cart/add', parallelBody, 200, { ok: true }, 1000 + i, 50),
  )
  const pAfter = read(70, 1100)
  const sBefore = read(100, 1900)
  const serial = [0, 1, 2].map(i =>
    record(
      t,
      'POST',
      '/cart/add',
      serialBody,
      i === 0 ? 200 : 409,
      i === 0 ? { ok: true } : { used: true },
      2000 + i * 20,
      10,
    ),
  )
  const sAfter = read(90, 2100)
  const state: RaceStateCustody = {
    kind: 'fresh_twins',
    statePath: ['wallet', 'balance'],
    parallel: {
      freshStateId: 'adopt:A',
      freshStateToken: 'A',
      beforeReadId: pBefore.exchangeId,
      afterReadId: pAfter.exchangeId,
    },
    serial: {
      freshStateId: 'adopt:B',
      freshStateToken: 'B',
      beforeReadId: sBefore.exchangeId,
      afterReadId: sAfter.exchangeId,
    },
  }
  return dispatchNonAuthzCustody(
    serialTwinRaceCustodyRequest({ transcript: t, batchId: 'bdup', burst, serial, state }),
  )
}

describe('serial_twin_race twin guard keeps repeated JSON keys as distinct readings', () => {
  it('clean positive: identical single-key bodies (own fresh-state token only) confirm', () => {
    const out = race('{"code":"A","qty":1}', '{"code":"B","qty":1}')
    assert.equal(out.confirmed, true, out.reason)
  })

  it('rejects a burst whose raw body repeats a key with a different value than the serial twin', () => {
    const out = race('{"code":"A","qty":100,"qty":1}', '{"code":"B","qty":1}')
    assert.equal(out.confirmed, false, `confirmed non-identical twins: ${out.reason}`)
  })
})
