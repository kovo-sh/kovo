/**
 * Distilled v9 Gate-2: the live role-denial ledger retains every re-witness window (append-only history) instead of
 * overwriting a pair in place with the latest host `seq`, and the prove host feeds the premise resolver only witnesses
 * strictly before its probe in host fact-log order (`witnessesBeforeProbe`), freshest first. So a stale recon pair is
 * still superseded by a fresh pre-probe re-witness (the v8 fix), AND post-probe parallel traffic on the sibling route
 * never clobbers the valid pre-probe witness (the v8 regression: `denial_witness_not_before_probe`). Refutation stays
 * fail-closed over the whole history.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import {
  LIVE_DENIAL_LEDGER_TRUNCATED,
  LiveRoleDenialLedger,
} from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:4311'
const TENANT = 'org-a'
const JSON_HDR = { 'content-type': 'application/json' }
const COOKIE = { owner: 'sid=hist-owner', member: 'sid=hist-member' } as const
type Who = keyof typeof COOKIE
let n = 0
const hop = (
  who: Who,
  status: number,
  seq: number,
  over: Partial<SequentialDenialExchange> = {},
): SequentialDenialExchange => ({
  exchangeId: `hist_${who}_${seq}_${(n += 1)}`,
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
// ---------------------------------------------------------------------------------------------------------------------
// Refutation stays fail-closed across the whole history.
// ---------------------------------------------------------------------------------------------------------------------
const post = (who: Who, status: number, seq: number) =>
  hop(who, status, seq, {
    method: 'POST',
    pathAndQuery: '/api/orgs/org-a/api-keys/rotate',
    requestBody: JSON.stringify({ label: 'primary' }),
    responseBody: JSON.stringify(
      status === 200 ? { keys: [{ id: 'k2', label: 'p' }] } : { error: 'x' },
    ),
  })

test('refutation: a later refuting observation retires every retained pre-probe window (antiForgeryAdmitted)', () => {
  const ledger = ledgerOf()
  for (const h of [post('owner', 200, 10), post('member', 403, 12)]) recordSequential(ledger, h)
  for (const h of [post('owner', 200, 30), post('member', 403, 32)]) recordSequential(ledger, h)
  assert.equal(ledger.pairsRecorded, 1, 'TP baseline: the unsafe-method pair is admitted')
  assert.equal(ledger.witnesses().length, 3, 'history: 10/12, 30/12, 30/32')
  // Refuting: the member's own non-denied 2xx on the same request, even one recorded AFTER the probe.
  recordSequential(ledger, post('member', 200, 50))
  assert.equal(ledger.pairsRecorded, 0)
  assert.deepEqual(ledger.witnesses(), [], 'no retained window survives a refutation')
  for (const h of [post('owner', 200, 60), post('member', 403, 62)]) recordSequential(ledger, h)
  assert.equal(ledger.pairsRecorded, 0, 'a fresh re-witness never resurrects a refuted pair')
  assert.deepEqual(ledger.witnesses(), [])
})

test('refutation: an owner denied under the member carriage refutes the carriage-tracking pair across history', () => {
  const ledger = ledgerOf()
  const csrf = (who: Who, status: number, seq: number, token: boolean) =>
    hop(who, status, seq, {
      method: 'POST',
      pathAndQuery: '/api/orgs/org-a/invite',
      requestHeaders: sentHeadersOf({
        accept: 'application/json',
        cookie: COOKIE[who],
        ...(token ? { 'x-csrf-token': `t-${who}` } : {}),
      }),
      requestBody: '{}',
      responseBody: JSON.stringify(status === 200 ? { invited: [{ id: 'i1' }] } : { error: 'x' }),
    })
  // The member omits the carrier the owner sent: unexplained gap, fail closed (never admitted, at any window).
  for (const h of [csrf('owner', 200, 10, true), csrf('member', 403, 12, false)])
    recordSequential(ledger, h)
  for (const h of [csrf('owner', 200, 30, true), csrf('member', 403, 32, false)])
    recordSequential(ledger, h)
  assert.equal(ledger.pairsRecorded, 0)
  assert.deepEqual(ledger.witnesses(), [])
  // The owner sent WITHOUT the carrier gets the same denial: the denial tracks the carriage, not the role.
  recordSequential(ledger, csrf('owner', 403, 34, false))
  assert.equal(ledger.pairsRecorded, 0)
  assert.deepEqual(ledger.witnesses(), [])
})

// ---------------------------------------------------------------------------------------------------------------------
// The pair ceiling: re-witness history gives way to a new pair, never the reverse.
// ---------------------------------------------------------------------------------------------------------------------
/** Poll one request until its re-witness windows alone reach the ceiling; the last member exchange it recorded. */
function pollToCeiling(ledger: LiveRoleDenialLedger): SequentialDenialExchange {
  let last = hop('member', 403, 2)
  for (let i = 0; i < LIVE_ROLE_DENIAL_LEDGER_BUDGETS.maxPairs; i += 1) {
    recordSequential(ledger, hop('owner', 200, 10 * i + 1))
    last = hop('member', 403, 10 * i + 2)
    recordSequential(ledger, last)
  }
  return last
}

test('ceiling: polling one denied request never keeps a new pair out (QA 365d135ed)', () => {
  const counts = new Map<string, number>()
  const ledger = ledgerOf(counts)
  const { maxPairs } = LIVE_ROLE_DENIAL_LEDGER_BUDGETS
  const last = pollToCeiling(ledger)
  assert.equal(ledger.witnesses().length, maxPairs)
  assert.ok((counts.get(LIVE_DENIAL_LEDGER_TRUNCATED) ?? 0) > 0, 'dropped windows are counted')
  assert.equal(ledger.pairs()[0]?.memberExchangeId, last.exchangeId, 'the polled pair stays fresh')

  const other = { pathAndQuery: '/api/orgs/org-a/billing' }
  const denied = hop('member', 403, 90_002, other)
  recordSequential(ledger, hop('owner', 200, 90_001, other))
  recordSequential(ledger, denied)
  assert.deepEqual(
    ledger.pairs().map(p => p.memberExchangeId),
    [last.exchangeId, denied.exchangeId],
  )
  assert.equal(ledger.witnesses().length, maxPairs, 'the ceiling still holds')
})

test('ceiling: a pair admitted by dropping history is still refuted by the member own 2xx', () => {
  const ledger = ledgerOf()
  pollToCeiling(ledger)
  recordSequential(ledger, post('owner', 200, 90_001))
  recordSequential(ledger, post('member', 403, 90_002))
  assert.equal(ledger.pairsRecorded, 2)
  recordSequential(ledger, post('member', 200, 90_003))
  assert.equal(ledger.pairsRecorded, 1)
  assert.ok(ledger.witnesses().every(w => w.method === 'GET'))
})
