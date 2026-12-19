/**
 * `LiveRoleDenialLedger` cookie-session username identity: personas whose vault record attests no identity (opaque
 * session cookie, no login identifier) resolve their username as a caller-relative identity learned differentially
 * from same-request reads, so a post-denial self read anchors `memberAlive`; a read of a PEER's record (the peer's
 * username) never does, and an identity two principals would both learn is withdrawn (fail closed, 0 FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  LIVE_DENIAL_LEDGER_TRUNCATED,
  LiveRoleDenialLedger,
} from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }
const SETTINGS = JSON.stringify({ app: { root_url: 'http://app.local' } })
let n = 0
const ex = (
  credKey: string,
  over: Partial<SequentialDenialExchange>,
): SequentialDenialExchange => ({
  exchangeId: `ex_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/profile',
  status: 200,
  credKey,
  tenant: 'main',
  requestHeaders: { accept: 'application/json', cookie: `session=${credKey}-opaque` },
  responseHeaders: JSON_HDR,
  ...over,
})
const profile = (credKey: string, id: number, username: string, extra = {}) =>
  ex(credKey, {
    responseBody: JSON.stringify({
      data: { id, username, email: `${username}@example.test`, ...extra },
    }),
  })
/** Owner `PUT /api/settings` 200 control + viewer 403 variant (cookie-only: no anti-forgery carrier gap). */
const recordDenial = (ledger: LiveRoleDenialLedger): void => {
  recordSequential(
    ledger,
    ex('admin', {
      method: 'PUT',
      pathAndQuery: '/api/settings',
      requestBody: SETTINGS,
      responseBody: JSON.stringify({ data: { app: { root_url: 'http://app.local' } } }),
    }),
  )
  recordSequential(
    ledger,
    ex('viewer', {
      method: 'PUT',
      pathAndQuery: '/api/settings',
      requestBody: SETTINGS,
      status: 403,
      responseBody: JSON.stringify({ message: 'permission denied' }),
    }),
  )
}
/** Cookie personas: the vault attests no identity for any of them. */
const cookieLedger = () => new LiveRoleDenialLedger({ custodyOf: () => [] })

test('cookie-session username persona: a peer read of the same request attests its post-denial self read', () => {
  const ledger = cookieLedger()
  recordDenial(ledger)
  assert.equal(ledger.pairsRecorded, 1)
  const self = profile('viewer', 51, 'kovo_viewer')
  recordSequential(ledger, self)
  // One principal's read alone is not differential: no identity, no `memberAlive` yet.
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, null)
  assert.deepEqual(ledger.witnesses()[0]?.memberCustody, [])
  // A same-tenant peer reads the same request: the viewer's username / email become its identity (numeric ids never).
  recordSequential(ledger, profile('role_admin', 52, 'kovo_roleadmin'))
  const [pair] = ledger.pairs()
  assert.equal(pair?.memberCredKey, 'viewer')
  assert.equal(pair?.memberAliveExchangeId, self.exchangeId)
  assert.deepEqual(ledger.witnesses()[0]?.memberCustody, [
    'kovo_viewer',
    'kovo_viewer@example.test',
  ])
  assert.equal(ledger.aliveProbeTarget('viewer', ORIGIN), '/api/profile')
})

test('learned username anchors a post-denial self read immediately when identities precede the denial', () => {
  const ledger = cookieLedger()
  recordSequential(ledger, profile('viewer', 51, 'kovo_viewer'))
  recordSequential(ledger, profile('role_admin', 52, 'kovo_roleadmin'))
  recordDenial(ledger)
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, null)
  const alive = ex('viewer', {
    pathAndQuery: '/api/campaigns?per_page=1',
    responseBody: JSON.stringify({ data: { results: [], created_by: 'kovo_viewer' } }),
  })
  recordSequential(ledger, alive)
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, alive.exchangeId)
})

test("a peer's username alive read never anchors the member (fail closed, 0 FP)", () => {
  const ledger = cookieLedger()
  recordSequential(ledger, profile('viewer', 51, 'kovo_viewer'))
  recordSequential(ledger, profile('role_admin', 52, 'kovo_roleadmin'))
  recordDenial(ledger)
  // The viewer reads the PEER's record: the peer's username is the peer's identity, never the viewer's.
  recordSequential(
    ledger,
    ex('viewer', {
      pathAndQuery: '/api/users/52',
      responseBody: JSON.stringify({
        data: { id: 52, username: 'kovo_roleadmin', email: 'kovo_roleadmin@example.test' },
      }),
    }),
  )
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, null)
  const custody = ledger.witnesses()[0]?.memberCustody ?? []
  assert.ok(!custody.includes('kovo_roleadmin'))
  assert.ok(!custody.includes('kovo_roleadmin@example.test'))
})

test('an identity two principals would both learn is withdrawn from both', () => {
  const ledger = cookieLedger()
  // `/api/profile`: the viewer's `manager` differs from the peer's, so `shared_lead` looks like the viewer's ...
  recordSequential(ledger, profile('viewer', 51, 'kovo_viewer', { manager: 'shared_lead' }))
  recordSequential(ledger, profile('role_admin', 52, 'kovo_roleadmin', { manager: 'other_lead' }))
  // ... but on `/api/team` the same value is the peer's caller-relative field: never injective, withdrawn.
  recordSequential(
    ledger,
    ex('role_admin', {
      pathAndQuery: '/api/team',
      responseBody: JSON.stringify({ team: { lead: 'shared_lead' } }),
    }),
  )
  recordSequential(
    ledger,
    ex('viewer', {
      pathAndQuery: '/api/team',
      responseBody: JSON.stringify({ team: { lead: 'someone_else' } }),
    }),
  )
  recordDenial(ledger)
  recordSequential(
    ledger,
    ex('viewer', {
      pathAndQuery: '/api/directory',
      responseBody: JSON.stringify({ entry: { name: 'shared_lead' } }),
    }),
  )
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, null)
  assert.ok(!(ledger.witnesses()[0]?.memberCustody ?? []).includes('shared_lead'))
})

test('a request-named value is the requested resource, never the caller', () => {
  const ledger = cookieLedger()
  for (const [credKey, who] of [
    ['viewer', 'kovo_viewer'],
    ['role_admin', 'kovo_roleadmin'],
  ] as const) {
    recordSequential(
      ledger,
      ex(credKey, {
        pathAndQuery: '/api/lookup?u=kovo_viewer',
        responseBody: JSON.stringify({ data: { query: 'kovo_viewer', caller: who } }),
      }),
    )
  }
  recordDenial(ledger)
  assert.deepEqual(ledger.witnesses()[0]?.memberCustody, [])
})

test('a body nested past the registered leaf-depth ceiling learns nothing and emits truncation telemetry', () => {
  const counts = new Map<string, number>()
  const ledger = new LiveRoleDenialLedger({
    custodyOf: () => [],
    count: c => counts.set(c, (counts.get(c) ?? 0) + 1),
  })
  const deep = (username: string): string => {
    let node: unknown = { username }
    for (let i = 0; i < VERIFY_PAYLOAD_MAX_LEAF_DEPTH + 1; i += 1) node = { n: node }
    return JSON.stringify({ data: { username }, nested: node })
  }
  recordSequential(ledger, ex('viewer', { responseBody: deep('kovo_viewer') }))
  recordSequential(ledger, ex('role_admin', { responseBody: deep('kovo_roleadmin') }))
  recordDenial(ledger)
  assert.deepEqual(ledger.witnesses()[0]?.memberCustody, [])
  assert.equal(counts.get(LIVE_DENIAL_LEDGER_TRUNCATED), 1)
})
