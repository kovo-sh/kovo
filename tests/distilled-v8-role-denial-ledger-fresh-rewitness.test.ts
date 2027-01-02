/**
 * Distilled v8 Gate-2: a fresh same-shape re-witness extends the live role-denial ledger (and leads premise
 * resolution) instead of the first recon observation freezing the witness window forever: a write after the stale recon
 * pair no longer pins every later prove to `intervening_role_mutation`. Refutation stays fail-closed: a refuting
 * observation is its own ledger entry and is never overwritten by a newer exchange. The prove hint names the
 * witness->probe re-witness for the kernel's id-free `window mutation` reason.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
} from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const TENANT = 'org-a'
const JSON_HDR = { 'content-type': 'application/json' }
const COOKIE = { owner: 'sid=fresh-owner', member: 'sid=fresh-member' } as const
type Who = keyof typeof COOKIE

let n = 0
const hop = (
  who: Who,
  status: number,
  seq: number,
  over: Partial<SequentialDenialExchange> = {},
): SequentialDenialExchange => ({
  exchangeId: `fresh_${who}_${seq}_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/orgs/org-a/settings',
  status,
  credKey: who,
  tenant: TENANT,
  requestHeaders: sentHeadersOf({ accept: 'application/json', cookie: COOKIE[who] }),
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(status === 200 ? { name: 'settings', plan: 'pro' } : { error: 'x' }),
  factLogSeq: seq,
  ...over,
})
const ledgerOf = (counts?: Map<string, number>) =>
  new LiveRoleDenialLedger({
    count: c => counts?.set(c, (counts.get(c) ?? 0) + 1),
  })

test('stale recon pair (seq 10/12) + write (seq 20) + fresh re-witness (seq 30/32) records the fresher window', () => {
  const counts = new Map<string, number>()
  const ledger = ledgerOf(counts)
  const [o10, m12] = [hop('owner', 200, 10), hop('member', 403, 12)]
  for (const h of [o10, m12]) recordSequential(ledger, h)
  // The intervening write (another request entirely) lands between the recon pair and the re-witness.
  recordSequential(
    ledger,
    hop('owner', 200, 20, { method: 'POST', pathAndQuery: '/api/orgs/org-a/roles' }),
  )
  const [o30, m32] = [hop('owner', 200, 30), hop('member', 403, 32)]
  for (const h of [o30, m32]) recordSequential(ledger, h)

  // v9: every window is retained (append-only history); the freshest is the latest record and `pairs()` reports it.
  const ws = ledger.witnesses()
  const windows = ws.map(w => [w.ownerExchange.timestampMs, w.memberExchange.timestampMs])
  assert.deepEqual(windows, [
    [10, 12],
    [30, 12],
    [30, 32],
  ])
  assert.equal(ws.at(-1)!.ownerExchange.exchangeId, o30.exchangeId)
  assert.equal(ws.at(-1)!.memberExchange.exchangeId, m32.exchangeId)
  assert.deepEqual(
    ledger.pairs().map(p => [p.ownerExchangeId, p.memberExchangeId]),
    [[o30.exchangeId, m32.exchangeId]],
  )
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(counts.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED), 1, 'a refresh is not a new pair')
})

test('an older fact-log seq arriving late never replaces the fresher witness', () => {
  const ledger = ledgerOf()
  const [o30, m32] = [hop('owner', 200, 30), hop('member', 403, 32)]
  for (const h of [o30, m32, hop('owner', 200, 8), hop('member', 403, 9)])
    recordSequential(ledger, h)
  const [w] = ledger.witnesses()
  assert.equal(w?.ownerExchange.exchangeId, o30.exchangeId)
  assert.equal(w?.memberExchange.exchangeId, m32.exchangeId)
})

test('a re-witness of a different member denial class never overwrites the recorded pair', () => {
  const ledger = ledgerOf()
  const m12 = hop('member', 403, 12)
  for (const h of [hop('owner', 200, 10), m12, hop('owner', 200, 30), hop('member', 401, 32)])
    recordSequential(ledger, h)
  assert.deepEqual(
    ledger.pairs().map(p => [p.memberExchangeId, p.memberStatus]),
    [[m12.exchangeId, 403]],
  )
})

test('refutation stays fail-closed: a member 2xx on the request is never erased by a newer re-witness', () => {
  const ledger = ledgerOf()
  const post = (who: Who, status: number, seq: number) =>
    hop(who, status, seq, {
      method: 'POST',
      pathAndQuery: '/api/orgs/org-a/api-keys/rotate',
      requestBody: JSON.stringify({ label: 'primary' }),
      responseBody: JSON.stringify(
        status === 200 ? { keys: [{ id: 'k2', label: 'p' }] } : { error: 'x' },
      ),
    })
  recordSequential(ledger, post('owner', 200, 10))
  recordSequential(ledger, post('member', 403, 12))
  assert.equal(ledger.pairsRecorded, 1, 'TP baseline: the unsafe-method pair is admitted')
  recordSequential(ledger, post('member', 200, 20)) // refuting: the member's own non-denied 2xx
  assert.equal(ledger.pairsRecorded, 0)
  for (const h of [post('owner', 200, 30), post('member', 403, 32), post('member', 403, 34)])
    recordSequential(ledger, h)
  assert.equal(ledger.pairsRecorded, 0, 'fresh re-witness never resurrects a refuted pair')
  assert.deepEqual(ledger.witnesses(), [])
})
