/**
 * C60-8E96 (D6): the mixed-op race fresh-state custody credits a run's state token only from the sealed raw-wire
 * response. A setup whose raw body repeats the token key (`{"token":"a","token":"<tok>"}`) names no single minted
 * token, so the host's last-wins pre-parsed record never credits it; the recorded unique-key twin still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  evaluateMixedOpRace,
  type MixedOpRaceInput,
  type ProtocolExchange,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { type MixedRaceRun } from '../src/server/kernel/oracles/protocol-state-mixed-race.ts'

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
  responseBody?: string,
): ProtocolExchange => ({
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
  ...(responseBody === undefined ? {} : { responseBody }),
})

type SetupBody = 'unique' | 'repeated_key'
const freshSetupOf = (batchId: string, seq: number, t: Span, body: SetupBody) => {
  const token = `fresh-${batchId}-state-token`
  const raw =
    body === 'unique'
      ? JSON.stringify({ token })
      : `{"token":"fresh-${batchId}-other-token","token":"${token}"}`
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
const CP = ['kc-8e96-par-canary-01', 'kc-8e96-par-canary-02']
const CS = ['kc-8e96-ser-canary-01', 'kc-8e96-ser-canary-02']
const write = (id: string, seq: number, c: string, status: number, t: Span) =>
  ex(
    id,
    seq,
    'POST',
    '/api/v1/profile/nickname',
    status,
    { nickname: c },
    status < 300 ? { ok: true } : { error: 'set' },
    t,
  )
const audit = (id: string, seq: number, values: string[], t: Span) =>
  ex(id, seq, 'GET', '/api/v1/profile/activity', 200, undefined, { events: values }, t)

function setOnce(body: SetupBody): MixedOpRaceInput {
  const parallel: MixedRaceRun = {
    batchId: 'par',
    freshStateId: 'fresh-par',
    freshSetup: freshSetupOf('par', 0, [900, 950], body),
    arms: [0, 1].map(i => ({
      exchange: write(`p${i + 1}`, i + 1, CP[i]!, 200, [1000 + i, 1100 + i]),
      witnessValue: CP[i]!,
      redemption: null,
    })),
    afterReadback: audit('p-rb', 3, CP, [1200, 1210]),
  }
  const serial: MixedRaceRun = {
    batchId: 'ser',
    freshStateId: 'fresh-ser',
    freshSetup: freshSetupOf('ser', 3, [1900, 1950], 'unique'),
    arms: [
      {
        exchange: write('s1', 4, CS[0]!, 200, [2000, 2050]),
        witnessValue: CS[0]!,
        redemption: null,
      },
      {
        exchange: write('s2', 5, CS[1]!, 409, [2100, 2150]),
        witnessValue: CS[1]!,
        redemption: null,
      },
    ],
    afterReadback: audit('s-rb', 6, [CS[0]!], [2200, 2210]),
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

test('clean twin: a fresh setup whose raw wire names the token once confirms (@kernel)', () => {
  const v = evaluateMixedOpRace(setOnce('unique'))
  assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
})

test('a fresh setup whose raw wire repeats the token key never credits from the last-wins record (@kernel)', () => {
  const v = evaluateMixedOpRace(setOnce('repeated_key'))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'mixed_op_race_fresh_state_unattested', v.reason)
})
