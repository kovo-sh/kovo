/**
 * recall-105d5ee20e (C60-8E96 follow-up): the mixed-op race fresh-state custody credits a run's state token from the
 * sealed raw-wire response decoded by the kernel's own wire-body dispatch, so a server-minted token in a Next.js
 * server-action Flight (`text/x-component`) or XML setup body is attested. The host's pre-parsed record never credits:
 * a token only that record names, or a Flight row that repeats the token key, stays `fresh_state_unattested`; the
 * clean twin (the parallel batch held the limit) still rejects.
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
interface Wire {
  readonly body: string
  readonly contentType: string
}
const ex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  requestJson: unknown,
  responseJson: unknown,
  [startedAtMs, endedAtMs]: Span,
  wire?: Wire,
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
  ...(wire === undefined
    ? {}
    : { responseBody: wire.body, responseHeaders: { 'content-type': wire.contentType } }),
})

type SetupBody = 'flight' | 'xml' | 'flight_repeated_key' | 'flight_record_only'
const FLIGHT = 'text/x-component'
function setupWire(body: SetupBody, token: string, other: string): Wire {
  switch (body) {
    case 'flight':
      return { body: `0:["$@1",["dev",null]]\n1:{"token":"${token}"}\n`, contentType: FLIGHT }
    case 'xml':
      return { body: `<state><token>${token}</token></state>`, contentType: 'application/xml' }
    case 'flight_repeated_key':
      return { body: `0:{"token":"${other}","token":"${token}"}\n`, contentType: FLIGHT }
    case 'flight_record_only':
      return { body: `0:{"token":"${other}"}\n`, contentType: FLIGHT }
  }
}
const freshSetupOf = (batchId: string, seq: number, t: Span, body: SetupBody) => {
  const token = `fresh-${batchId}-state-token`
  const wire = setupWire(body, token, `fresh-${batchId}-other-token`)
  const exchange = ex(`${batchId}-fresh`, seq, 'POST', '/settings', 200, {}, { token }, t, wire)
  return { exchange, token }
}
const CP = ['kc-105d-par-canary-01', 'kc-105d-par-canary-02']
const CS = ['kc-105d-ser-canary-01', 'kc-105d-ser-canary-02']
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

function setOnce(body: SetupBody, parallelHeld = false): MixedOpRaceInput {
  const parallel: MixedRaceRun = {
    batchId: 'par',
    freshStateId: 'fresh-par',
    freshSetup: freshSetupOf('par', 0, [900, 950], body),
    arms: [0, 1].map(i => ({
      exchange: write(`p${i + 1}`, i + 1, CP[i]!, parallelHeld && i === 1 ? 409 : 200, [
        1000 + i,
        1100 + i,
      ]),
      witnessValue: CP[i]!,
      redemption: null,
    })),
    afterReadback: audit('p-rb', 3, parallelHeld ? [CP[0]!] : CP, [1200, 1210]),
  }
  const serial: MixedRaceRun = {
    batchId: 'ser',
    freshStateId: 'fresh-ser',
    freshSetup: freshSetupOf('ser', 3, [1900, 1950], body),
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

test('a server-minted token in a Flight setup body credits from the decoded raw wire (@kernel)', () => {
  const v = evaluateMixedOpRace(setOnce('flight'))
  assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
})

test('a server-minted token in an XML setup body credits from the decoded raw wire (@kernel)', () => {
  const v = evaluateMixedOpRace(setOnce('xml'))
  assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
})

test('clean twin: a Flight-credited run whose parallel batch held the limit still rejects (@kernel)', () => {
  const v = evaluateMixedOpRace(setOnce('flight', true))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'mixed_op_race_parallel_within_limit', v.reason)
})

test('a Flight row that repeats the token key never credits from the last-wins record (@kernel)', () => {
  const v = evaluateMixedOpRace(setOnce('flight_repeated_key'))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'mixed_op_race_fresh_state_unattested', v.reason)
})

test('a token only the host pre-parsed record names never credits (@kernel)', () => {
  const v = evaluateMixedOpRace(setOnce('flight_record_only'))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'mixed_op_race_fresh_state_unattested', v.reason)
})
