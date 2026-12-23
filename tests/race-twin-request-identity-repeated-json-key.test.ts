/**
 * Lossy identity keys §4 (`systemic-494aaf5da8`): the serial-twin race arm request identity decodes the host-recorded
 * request body off the wire text. A JSON body that writes one field twice (large value first, small value last) has
 * two readings, so the arm has no request identity (fail closed) and never twins a serial arm that sends only the
 * small value; numerals one double cannot carry stay distinct. The clean twin keeps its identity.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  raceArmRequestIdentity,
  raceReadbackTargetIdentity,
} from '../src/server/verify/inline/race-twin-request-identity.ts'
import { raceTranscriptRecorder, type RaceTranscriptRecorder } from './helpers/race-transcript.ts'

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

function record(t: RaceTranscriptRecorder, body: string): string {
  const text = '{}'
  return t.record({
    startedAt: 1,
    durationMs: 1,
    request: {
      origin: 'http://127.0.0.1:4100',
      method: 'POST',
      pathAndQuery: '/redeem',
      headers: { 'Content-Type': 'application/json' },
      bodyBytes: Buffer.byteLength(body),
      bodySha256: sha256(body),
      personaHandle: 'alice',
      nonce: 'n',
    },
    response: {
      status: 200,
      headers: {},
      bodyBytes: text.length,
      bodySha256: sha256(text),
      mediaType: 'application/json',
    },
    body: text,
    rawRequestBody: body,
  }).exchangeId
}

const identityOf = (body: string, freshToken: string | null = null) => {
  const t = raceTranscriptRecorder()
  return raceArmRequestIdentity(t, record(t, body), freshToken)
}

describe('race twin request identity: repeated JSON key and lossy numerals', () => {
  it('a body that repeats a JSON key has no request identity (arm and readback fail closed)', () => {
    const t = raceTranscriptRecorder()
    const id = record(t, '{"qty":900,"qty":1}')
    assert.equal(raceArmRequestIdentity(t, id, null), null)
    assert.equal(raceReadbackTargetIdentity(t, id, null), null)
    assert.equal(identityOf('{"a":{"n":1,"n":1}}'), null, 'a nested repeat is two readings too')
  })

  it('clean twin: the single-reading body keeps an identity equal to its serial twin', () => {
    const burst = identityOf('{"qty":1}')
    assert.ok(burst)
    assert.deepEqual(burst, identityOf('{"qty":1}'))
    assert.notDeepEqual(burst, identityOf('{"qty":900}'))
  })

  it('numerals one double cannot carry, or spelled differently, never twin', () => {
    assert.notDeepEqual(
      identityOf('{"code":12345678901234567891}'),
      identityOf('{"code":12345678901234567892}'),
    )
    assert.notDeepEqual(identityOf('{"qty":1}'), identityOf('{"qty":1.0}'))
    assert.notDeepEqual(identityOf('{"qty":1}'), identityOf('{"qty":"1"}'))
  })

  it("the twin's own fresh-state token is still abstracted in JSON string leaves only", () => {
    assert.deepEqual(
      identityOf('{"code":"C-tokA1","n":7}', 'tokA1'),
      identityOf('{"code":"C-tokB2","n":7}', 'tokB2'),
    )
    assert.notDeepEqual(
      identityOf('{"code":"C-tokA1","n":7}', 'tokA1'),
      identityOf('{"code":"C-tokB2","n":8}', 'tokB2'),
    )
  })
})
