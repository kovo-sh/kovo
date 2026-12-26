/**
 * Live role-denial ledger host contracts: request-plane echo withdrawal of learned identities, `(credKey, generation)`
 * keyed `memberAlive` windows ordered by the host `factLogSeq`, the attested browser-visit feed, and
 * explicit-only page exclusivity.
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
  requestHeaders: { accept: 'application/json' },
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ data: [{ id: 1, title: 'q3' }] }),
  ...over,
})
const me = (credKey: string, over: Partial<SequentialDenialExchange> = {}) =>
  ex(credKey, {
    pathAndQuery: '/api/me',
    responseBody: JSON.stringify({ email: `${credKey}@example.test` }),
    ...over,
  })
const vaultLedger = () => new LiveRoleDenialLedger({ custodyOf: k => [`${k}@example.test`] })

test('a learned identity echoed by the same credential request plane is withdrawn (conflicted)', () => {
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  const profile = (credKey: string, username: string) =>
    ex(credKey, {
      pathAndQuery: '/api/profile',
      responseBody: JSON.stringify({ data: { username, email: `${username}@example.test` } }),
    })
  recordSequential(ledger, ex('admin', { method: 'PUT', requestBody: '{"a":1}' }))
  recordSequential(ledger, ex('viewer', { method: 'PUT', requestBody: '{"a":1}', status: 403 }))
  recordSequential(ledger, profile('viewer', 'kovo_viewer'))
  recordSequential(ledger, profile('admin', 'kovo_admin'))
  assert.deepEqual(ledger.witnesses()[0]?.memberCustody, [
    'kovo_viewer',
    'kovo_viewer@example.test',
  ])
  // The viewer itself later sends its username (a write it controls): that leaf is not identity, withdrawn.
  recordSequential(
    ledger,
    ex('viewer', {
      method: 'POST',
      pathAndQuery: '/api/notes',
      requestBody: JSON.stringify({ title: 'KOVO_VIEWER' }),
      status: 201,
    }),
  )
  assert.deepEqual(ledger.witnesses()[0]?.memberCustody, ['kovo_viewer@example.test'])
  // A form-encoded echo withdraws the remaining leaf, and a re-read never re-learns either one.
  recordSequential(
    ledger,
    ex('viewer', {
      method: 'POST',
      pathAndQuery: '/api/invite',
      requestBody: 'to=kovo_viewer%40example.test',
      status: 201,
    }),
  )
  recordSequential(ledger, profile('viewer', 'kovo_viewer'))
  assert.deepEqual(ledger.witnesses()[0]?.memberCustody, [])
})

test('memberAlive is keyed by (credKey, generation): stale / unknown generations never back a 401', () => {
  const ledger = vaultLedger()
  recordSequential(ledger, ex('owner', { factLogSeq: 10, sessionGeneration: 'o1' }))
  recordSequential(
    ledger,
    ex('viewer', { factLogSeq: 11, status: 401, responseBody: '{}', sessionGeneration: 'g1' }),
  )
  assert.equal(ledger.pairs()[0]?.kind, 'operation_denial')
  // Unknown generation, then a stale one: neither is the denial's session.
  recordSequential(ledger, me('viewer', { factLogSeq: 12 }))
  recordSequential(ledger, me('viewer', { factLogSeq: 13, sessionGeneration: 'g0' }))
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, null)
  // A same-generation read stamped BEFORE the denial (fact-log order) is not post-denial liveness.
  recordSequential(ledger, me('viewer', { factLogSeq: 9, sessionGeneration: 'g1' }))
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, null)
  const alive = me('viewer', { factLogSeq: 14, sessionGeneration: 'g1' })
  recordSequential(ledger, alive)
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, alive.exchangeId)
  assert.equal(ledger.witnesses()[0]?.aliveSameGeneration, true)
})

test('a null generation backs 403 / typed denials only (aliveSameGeneration false), never a 401', () => {
  const forbidden = vaultLedger()
  recordSequential(forbidden, ex('owner', { method: 'PUT', requestBody: '{"a":1}' }))
  recordSequential(forbidden, ex('viewer', { method: 'PUT', requestBody: '{"a":1}', status: 403 }))
  const alive = me('viewer')
  recordSequential(forbidden, alive)
  assert.equal(forbidden.pairs()[0]?.memberAliveExchangeId, alive.exchangeId)
  assert.equal(forbidden.witnesses()[0]?.aliveSameGeneration, false)

  const unauth = vaultLedger()
  recordSequential(unauth, ex('owner', {}))
  recordSequential(unauth, ex('viewer', { status: 401, responseBody: '{}' }))
  recordSequential(unauth, me('viewer'))
  assert.equal(unauth.pairsRecorded, 1)
  assert.equal(unauth.pairs()[0]?.memberAliveExchangeId, null)
})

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
  // The attested fingerprint is the denial's generation: a same-fingerprint self read bridges it.
  feed.feed({
    ...visit({ credentialFingerprint: 'fp-viewer' }, 'viewer'),
    exchange: { ...me('viewer'), dispatchedAfter: ledger.dispatchOrder() },
  })
  assert.equal(ledger.witnesses()[0]?.aliveSameGeneration, true)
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
