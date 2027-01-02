// @kernel
/**
 * P1 candidate 7 proof (<1s, $0): `headerCarries` in `protocol-state-mixed-race.ts` must read request headers only.
 * Live prove rounds put the lossless raw `requestBody` on every arm beside `requestJson`; the sealed body reading
 * prefers `requestBody`, so a header-only reading that clears `requestJson` but keeps `requestBody` still sees a
 * body-carried canary and rejects every isolated arm as `probe_canary_not_isolated`.
 * Clean twin: the same set-once race with `requestJson` only (the unit-fixture shape) confirms today.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  evaluateMixedOpRace,
  type MixedOpRaceInput,
  type MixedRaceRun,
  type ProtocolExchange,
} from '../src/server/kernel/oracles/protocol-state.ts'

const ORIGIN = 'https://app.example.test'
type Span = readonly [number, number]

const ex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  requestJson: unknown,
  responseJson: unknown,
  [startedAtMs, endedAtMs]: Span,
  rawBody: boolean,
): ProtocolExchange =>
  ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery,
    status,
    principalId: 'alice',
    credentialFingerprint: 'fp-alice',
    requestJson,
    responseJson,
    startedAtMs,
    endedAtMs,
    ...(rawBody && requestJson !== undefined
      ? {
          requestBody: JSON.stringify(requestJson),
          requestHeaders: { 'content-type': 'application/json' },
        }
      : {}),
    ...(rawBody && responseJson !== undefined
      ? {
          responseBody: JSON.stringify(responseJson),
          responseHeaders: { 'content-type': 'application/json' },
        }
      : {}),
  }) as ProtocolExchange

const freshSetupOf = (batchId: string, seq: number, t: Span, raw: boolean) => {
  const token = `fresh-${batchId}-state-token`
  const exchange = ex(
    `${batchId}-fresh`,
    seq,
    'POST',
    '/api/v1/fresh-state',
    201,
    {},
    { token },
    t,
    raw,
  )
  return { exchange, token }
}

const CP = ['kc-p7-par-canary-01', 'kc-p7-par-canary-02']
const CS = ['kc-p7-ser-canary-01', 'kc-p7-ser-canary-02']
const write = (id: string, seq: number, c: string, status: number, t: Span, raw: boolean) =>
  ex(
    id,
    seq,
    'POST',
    '/api/v1/profile/nickname',
    status,
    { nickname: c },
    status < 300 ? { ok: true } : { error: 'set' },
    t,
    raw,
  )
const audit = (id: string, seq: number, values: string[], t: Span, raw: boolean) =>
  ex(id, seq, 'GET', '/api/v1/profile/activity', 200, undefined, { events: values }, t, raw)

type SetOnceRace = Extract<MixedOpRaceInput, { invariant: 'count_exceeds_serial' }>
/** A set-once nickname race: two parallel writes both persist; serially the second is refused. */
function setOnce(raw: boolean): SetOnceRace {
  const parallel: MixedRaceRun = {
    batchId: 'par',
    freshStateId: 'fresh-par',
    freshSetup: freshSetupOf('par', 0, [900, 950], raw),
    arms: [0, 1].map(i => ({
      exchange: write(`p${i + 1}`, i + 1, CP[i]!, 200, [1000 + i, 1100 + i], raw),
      witnessValue: CP[i]!,
      redemption: null,
    })),
    afterReadback: audit('p-rb', 3, CP, [1200, 1210], raw),
  }
  const serial: MixedRaceRun = {
    batchId: 'ser',
    freshStateId: 'fresh-ser',
    freshSetup: freshSetupOf('ser', 3, [1900, 1950], raw),
    arms: [
      {
        exchange: write('s1', 4, CS[0]!, 200, [2000, 2050], raw),
        witnessValue: CS[0]!,
        redemption: null,
      },
      {
        exchange: write('s2', 5, CS[1]!, 409, [2100, 2150], raw),
        witnessValue: CS[1]!,
        redemption: null,
      },
    ],
    afterReadback: audit('s-rb', 6, [CS[0]!], [2200, 2210], raw),
  }
  const transcript = [parallel, serial].flatMap(r => [
    ...r.arms.map(a => a.exchange),
    r.afterReadback!,
  ])
  return {
    invariant: 'count_exceeds_serial',
    allowedLimit: 1,
    witness: { kind: 'persisted_canary' },
    parallel,
    serial,
    transcript,
  }
}

describe('mixed_op_race header-only canary reading ignores the raw request body (@kernel)', () => {
  it('clean twin: requestJson-only arms with body canaries confirm', () => {
    const v = evaluateMixedOpRace(setOnce(false))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
  it('TP twin: live wire shape, the same arms also carrying the raw requestBody confirm', () => {
    const v = evaluateMixedOpRace(setOnce(true))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
  it('FP pin: a canary that also rides a request header still rejects beside a raw body', () => {
    const input = setOnce(true)
    const arm = input.parallel.arms[0]!.exchange
    Object.assign(arm, {
      requestHeaders: { 'content-type': 'application/json', 'x-note': CP[0]! },
    })
    const v = evaluateMixedOpRace(input)
    assert.equal(v.confirmed, false)
    assert.match(String(v.rejectedBy), /probe_canary_not_isolated/)
  })
  /** The setup sends its own fresh-state token in the body; the response does not mint it. */
  const requestAttested = (header: boolean): SetOnceRace => {
    const input = setOnce(true)
    for (const run of [input.parallel, input.serial]) {
      const { exchange, token } = run.freshSetup!
      Object.assign(exchange, {
        requestJson: { token },
        requestBody: JSON.stringify({ token }),
        responseJson: { ok: true },
        responseBody: JSON.stringify({ ok: true }),
        requestHeaders: {
          'content-type': 'application/json',
          ...(header ? { 'x-state': token } : {}),
        },
      })
    }
    return input
  }
  it('TP twin: a fresh-state token sent in the raw setup body attests the run', () => {
    const v = evaluateMixedOpRace(requestAttested(false))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
  it('FP pin: a fresh-state token that also rides a setup header still attests nothing', () => {
    const v = evaluateMixedOpRace(requestAttested(true))
    assert.equal(v.confirmed, false)
    assert.match(String(v.rejectedBy), /fresh_state_unattested/)
  })
})
