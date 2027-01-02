/**
 * A race twin's query keeps percent escapes that are not valid UTF-8 apart (`%E0` and `%E1`), as its form body does:
 * a burst of a repeatable operation and a serial twin of a once-only one never confirm a race.
 * Merge these cases into `tests/race-twin-request-identity.test.ts`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  serialTwinRaceCustodyRequest,
  type CustodyRaceArm,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import type { RaceStateCustody } from '../src/server/verify/inline/non-authz-custody-observations.ts'
import {
  decodeFormBody,
  raceArmRequestIdentity,
  raceReadbackTargetIdentity,
} from '../src/server/verify/inline/race-twin-request-identity.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { raceTranscriptRecorder, type RaceTranscriptRecorder } from './helpers/race-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

interface Req {
  readonly path: string
  readonly body?: string
  readonly contentType?: string
  readonly headers?: Readonly<Record<string, string>>
  /** Stored body differs from the recorded digest (truncated / unreadable custody). */
  readonly tamper?: boolean
}

function record(
  t: RaceTranscriptRecorder,
  method: string,
  req: Req,
  status: number,
  response: unknown,
  startedAt: number,
  durationMs: number,
): CustodyRaceArm {
  const text = JSON.stringify(response)
  const body = req.body ?? ''
  const rec = t.record({
    startedAt,
    durationMs,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery: req.path,
      headers: { ...req.headers, ...(req.contentType ? { 'Content-Type': req.contentType } : {}) },
      bodyBytes: Buffer.byteLength(body),
      bodySha256: sha256(req.tamper ? `${body}-full` : body),
      personaHandle: 'alice',
      nonce: 'n',
    },
    response: {
      status,
      headers: {},
      bodyBytes: text.length,
      bodySha256: sha256(text),
      mediaType: 'application/json',
    },
    body: text,
    rawRequestBody: body,
  })
  return { exchangeId: rec.exchangeId, status }
}

const JSON_CT = 'application/json'
const gql = (op: string, code: string): Req => ({
  path: '/graphql',
  contentType: JSON_CT,
  body: JSON.stringify({ operationName: op, variables: { code } }),
})

/** Readback (path, conserved value) per bracket: parallel before / after, serial before / after. */
type Reads = readonly [
  readonly [string, number],
  readonly [string, number],
  readonly [string, number],
  readonly [string, number],
]
const WALLET_READS: Reads = [
  ['/wallet', 100],
  ['/wallet', 70],
  ['/wallet', 100],
  ['/wallet', 90],
]

/** Burst of 3 (all accepted) on twin `a`, serial twin of 3 (1 accepted, 2 refusals) on twin `b`: a real race. */
function race(
  parallel: (i: number) => Req,
  serial: (i: number) => Req,
  freshTokens = ['A', 'B'],
  reads: Reads = WALLET_READS,
) {
  const t = raceTranscriptRecorder('run-bh36')
  const read = ([path, n]: readonly [string, number], at: number) =>
    record(t, 'GET', { path }, 200, { wallet: { balance: n } }, at, 5)
  const pBefore = read(reads[0], 900)
  const burst = [0, 1, 2].map(i => record(t, 'POST', parallel(i), 200, { ok: true }, 1000 + i, 50))
  const pAfter = read(reads[1], 1100)
  const sBefore = read(reads[2], 1900)
  const serialArms = [0, 1, 2].map(i =>
    record(
      t,
      'POST',
      serial(i),
      i === 0 ? 200 : 409,
      i === 0 ? { ok: true } : { used: true },
      2000 + i * 20,
      10,
    ),
  )
  const sAfter = read(reads[3], 2100)
  const state: RaceStateCustody = {
    kind: 'fresh_twins',
    statePath: ['wallet', 'balance'],
    parallel: {
      freshStateId: 'adopt:A',
      freshStateToken: freshTokens[0]!,
      beforeReadId: pBefore.exchangeId,
      afterReadId: pAfter.exchangeId,
    },
    serial: {
      freshStateId: 'adopt:B',
      freshStateToken: freshTokens[1]!,
      beforeReadId: sBefore.exchangeId,
      afterReadId: sAfter.exchangeId,
    },
  }
  const req = serialTwinRaceCustodyRequest({
    transcript: t,
    batchId: 'b36',
    burst,
    serial: serialArms,
    state,
  })
  return dispatchNonAuthzCustody(req)
}

describe('query escapes that are not valid UTF-8', () => {
  const at = (path: string) => () => ({ path })

  it('baseline: one operation raced on both twins confirms, spelled with such an escape or not', () => {
    assert.equal(race(at('/rpc?action=claim'), at('/rpc?action=claim')).confirmed, true)
  })

  it('clean twin: two operations told apart only by such an escape are no twins', () => {
    const out = race(at('/rpc?action=%E0'), at('/rpc?action=%E1'))
    assert.equal(out.confirmed, false, JSON.stringify(out).slice(0, 300))
  })

  it('two readbacks told apart only by such an escape name two resources', () => {
    const t = raceTranscriptRecorder('run-malformed-query')
    const identity = (path: string) =>
      raceReadbackTargetIdentity(t, record(t, 'GET', { path }, 200, {}, 1, 1).exchangeId, null)
    assert.notEqual(identity('/wallet?owner=%E0'), identity('/wallet?owner=%E1'))
  })
})
