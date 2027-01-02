/**
 * A `200` that carries a refusal in prose (@kernel): the live role-denial ledger pairs it with no owner answer, so one
 * differing request alone never orders two personas. The refusal text is deliberately non-English and never inspected.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const O = 'http://127.0.0.1'
const TENANT = 'org-a'
const COOKIE = { owner: 'sid=soft200-owner-session', member: 'sid=soft200-member-session' }
type Who = keyof typeof COOKIE
const REFUSAL = (ref: string) => ({ notice: 'Zugriff verweigert', ref })
let m = 0
const live = (who: Who, path: string, res: unknown): SequentialDenialExchange => ({
  exchangeId: `lx_${(m += 1)}`,
  origin: O,
  method: 'GET',
  pathAndQuery: path,
  status: 200,
  credKey: who,
  tenant: TENANT,
  requestHeaders: sentHeadersOf({ cookie: COOKIE[who] }),
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(res),
})
test('ledger soft prefilter: one differing request alone never emits a soft witness', () => {
  const ledger = new LiveRoleDenialLedger({})
  recordSequential(
    ledger,
    live('owner', '/api/projects/p_owner_99', { id: 'p_owner_99', title: 'seed' }),
  )
  recordSequential(ledger, live('member', '/api/projects/p_owner_99', REFUSAL('r-1')))
  assert.equal(ledger.witnesses().length, 0)
  assert.equal(ledger.pairsRecorded, 0)
})
