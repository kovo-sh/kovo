/**
 * QA P1 `bh-proof-0e9146e52-14` (<1s, $0): `memberAlive` is judged by host DISPATCH order, never completion order.
 *
 * The member's custody-anchored `/profile` read is sent while its guarded-route request is still in flight; the server
 * drops the session, the guarded route answers 401, then the in-flight profile read lands 2xx (same generation). By
 * completion `seq` the read is "after" the denial, which used to bridge a session-loss 401 into a role-denial premise.
 * Every recording path (`tryPair` lookup, `noteAlive` back-fill, window close) now requires the read to have been
 * dispatched after the denial completed. A read sent after the denial completed still pairs.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://127.0.0.1:4311'
const TENANT = 'acct-7'
const ENTITY = '/api/v1/boards/b_owner_4'
const PROFILE = '/api/v1/profile'
const CUSTODY: Readonly<Record<string, readonly string[]>> = {
  owner: ['owner@example.test'],
  member: ['member@example.test'],
}
type Who = 'owner' | 'member'
type Hop = Omit<LiveRoleDenialExchange, 'dispatchedAfter'>

let n = 0
const hop = (who: Who, o: Partial<Hop> = {}): Hop => ({
  exchangeId: `ho_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ENTITY,
  status: 200,
  credKey: who,
  tenant: TENANT,
  requestHeaders: { accept: 'application/json', authorization: `Bearer ${who}-tok` },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: 'b_owner_4', name: 'roadmap' }),
  ...custodyStamps({ sessionGeneration: `gen-${who}-1` }),
  ...o,
})
const ownerRead = () => hop('owner')
const memberDenial = () => hop('member', { status: 401, responseBody: '{"error":"unauthorized"}' })
const memberProfile = () =>
  hop('member', {
    pathAndQuery: PROFILE,
    responseBody: JSON.stringify({ id: 'usr_m', email: 'member@example.test', account_id: TENANT }),
  })

/** Host transport model: `send` reads the ledger's dispatch order now; `land` records the response later. */
function host() {
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => CUSTODY[k] ?? [] })
  const send = (h: Hop) => {
    const dispatchedAfter = ledger.dispatchOrder()
    return { land: () => ledger.recordExchange({ ...h, dispatchedAfter }), id: h.exchangeId }
  }
  const sequential = (h: Hop) => send(h).land()
  return { ledger, send, sequential }
}

test('noteAlive back-fill: a profile read in flight across the 401 never becomes memberAlive', () => {
  const { ledger, send, sequential } = host()
  sequential(ownerRead())
  const profile = send(memberProfile()) // sent while the session is still live
  sequential(memberDenial()) // server drops the session; the guarded route 401s first
  profile.land() // the in-flight read lands 2xx with the same generation
  const [p] = ledger.pairs()
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(p!.memberStatus, 401)
  assert.equal(p!.memberAliveExchangeId, null)
  const [w] = ledger.witnesses()
  assert.equal(w!.memberAliveExchange, null)
  assert.equal(w!.aliveSameGeneration, false)
})

test('tryPair lookup: the owner control landing after a straddling read still finds no memberAlive', () => {
  const { ledger, send, sequential } = host()
  const owner = send(ownerRead())
  const profile = send(memberProfile())
  sequential(memberDenial())
  profile.land()
  owner.land() // pairs now: the alive candidate is judged against the denial's completion
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(ledger.pairs()[0]!.memberAliveExchangeId, null)
})

test('a straddling read never closes the denial window: the next read sent after the 401 pairs', () => {
  const { ledger, send, sequential } = host()
  sequential(ownerRead())
  const straddle = send(memberProfile())
  sequential(memberDenial())
  straddle.land()
  const after = send(memberProfile())
  after.land()
  const [p] = ledger.pairs()
  assert.equal(p!.memberAliveExchangeId, after.id)
  assert.equal(ledger.witnesses()[0]!.aliveSameGeneration, true)
})

test('clean sequential twin: a profile read sent after the 401 completed is memberAlive (same generation)', () => {
  const { ledger, sequential, send } = host()
  sequential(ownerRead())
  sequential(memberDenial())
  const profile = send(memberProfile())
  profile.land()
  const [p] = ledger.pairs()
  assert.equal(p!.memberAliveExchangeId, profile.id)
  assert.equal(ledger.witnesses()[0]!.aliveSameGeneration, true)
})

test('an out-of-range dispatch stamp (at or past its own completion) fails closed', () => {
  const { ledger, sequential } = host()
  sequential(ownerRead())
  sequential(memberDenial())
  ledger.recordExchange({ ...memberProfile(), dispatchedAfter: ledger.dispatchOrder() + 1 })
  ledger.recordExchange({ ...memberProfile(), dispatchedAfter: Number.NaN })
  assert.equal(ledger.pairs()[0]!.memberAliveExchangeId, null)
})
