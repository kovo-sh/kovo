/**
 * Live role-denial ledger host contracts: the attested browser-visit feed and explicit-only page exclusivity.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  createAttestedBrowserLedgerFeed,
  type BrowserVisitEvidence,
} from '../src/server/engine/live-role-denial-alive.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  recordSequential,
  type SequentialDenialExchange,
} from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }
let n = 0
const ex = (
  credKey: string,
  over: Partial<SequentialDenialExchange>,
): SequentialDenialExchange => ({
  exchangeId: `ex_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/reports',
  status: 200,
  credKey,
  tenant: 'main',
  requestHeaders: sentHeadersOf({ accept: 'application/json' }),
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ data: [{ id: 1, title: 'q3' }] }),
  ...over,
})
const vaultLedger = () => new LiveRoleDenialLedger({})

test('browser visits feed the ledger only when wire-tap attested and fact-log stamped', () => {
  const ledger = vaultLedger()
  const feed = createAttestedBrowserLedgerFeed(ledger)
  const visit = (over: Partial<BrowserVisitEvidence>, credKey: string | null, status = 200) => ({
    // A dispatch-stamped visit (sent after every prior hop completed).
    exchange: {
      ...ex(credKey ?? 'anon', { credKey, status, pathAndQuery: '/settings' }),
      dispatchedAfter: ledger.dispatchOrder(),
    },
    sessionExpired: false,
    credentialFingerprint: 'fp-1',
    factLogSeq: (n += 1),
    ...over,
  })
  assert.equal(feed.feed(visit({ credentialFingerprint: undefined }, 'viewer', 403)), false)
  assert.equal(feed.feed(visit({ factLogSeq: undefined }, 'viewer', 403)), false)
  assert.equal(feed.feed(visit({}, null)), false)
  assert.equal(feed.dropped, 2)
  assert.equal(ledger.pairsRecorded, 0)
  assert.equal(feed.feed(visit({ credentialFingerprint: 'fp-owner' }, 'owner')), true)
  assert.equal(feed.feed(visit({ credentialFingerprint: 'fp-viewer' }, 'viewer', 403)), true)
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(feed.dropped, 2)
})

test('a page denial carries only an explicit routeExclusiveVerified fact (absent stays absent)', () => {
  const page = { pathAndQuery: '/settings', responseHeaders: { 'content-type': 'text/html' } }
  const witnessOf = (route: Pick<SequentialDenialExchange, 'routeExclusiveVerified'>) => {
    const ledger = vaultLedger()
    recordSequential(
      ledger,
      ex('owner', { ...page, ...route, responseBody: '<main>Settings</main>' }),
    )
    recordSequential(ledger, ex('viewer', { ...page, ...route, status: 403, responseBody: '' }))
    return ledger.witnesses()[0]
  }
  assert.equal(witnessOf({ routeExclusiveVerified: true })?.routeExclusiveVerified, true)
  const unverified = witnessOf({})
  assert.equal(unverified?.kind, 'page_denial')
  assert.equal(unverified?.routeExclusiveVerified, undefined)
})
