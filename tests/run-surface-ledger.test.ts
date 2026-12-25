/** The run surface ledger: spellings join on one scoped key, distinct operations never do, and facts stay raw. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  operationIdentityOf,
  type ScopedOperationKey,
} from '../src/server/core/coverage/operation-identity.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { surfaceAnomaliesOf } from '../src/server/core/coverage/surface-anomaly.ts'
import type { CanonicalOperationKey } from '../src/server/protocol/operation-key-serializer.ts'
import type { CanonicalRouteTemplate } from '../src/server/core/url/route-template.ts'

const ORIGIN = 'http://app-a.test'

const keyOf = (method: string, path: string, origin = ORIGIN): string => {
  const result = operationIdentityOf({ origin, method, path })
  return result.kind === 'identified' ? result.identity.key : result.reason
}

const get = (path: string, exchangeId: string, status = 200, persona: string | null = 'alice') => ({
  origin: ORIGIN,
  method: 'GET',
  path,
  exchangeId,
  status,
  persona,
})

export function brandContracts(raw: string, operation: CanonicalOperationKey): void {
  // @ts-expect-error an operation key names no origin
  const scoped: ScopedOperationKey = operation
  // @ts-expect-error an origin is parsed, never assumed
  const origin: CanonicalOrigin = raw
  void [scoped, origin]
}

test('source, spec and wire spellings of one operation share one scoped key', () => {
  const expected = `${ORIGIN} GET /orgs/:id/members`
  for (const path of [
    '/orgs/{orgId}/members',
    '/orgs/:org/members',
    '/orgs/<int:id>/members',
    '/orgs/42/members?page=2',
    '/orgs/42/members/',
  ])
    assert.equal(keyOf('get', path), expected, path)
  assert.equal(keyOf('GET', '/orgs/42/members', 'HTTP://APP-A.test:80/ignored?x=1'), expected)
})

test('distinct operations never share a key', () => {
  const keys = [
    keyOf('GET', '/orgs/42'),
    keyOf('DELETE', '/orgs/42'),
    keyOf('GET', '/orgs/42', 'http://app-a.test:8080'),
    keyOf('GET', '/orgs/42', 'https://app-a.test'),
    keyOf('GET', '/search-v2'),
    keyOf('GET', '/search-v3'),
    keyOf('POST', '/graphql#gql:query:me'),
    keyOf('POST', '/graphql#gql:mutation:me'),
    keyOf('POST', '/index.php?action=approve'),
    keyOf('POST', '/index.php?action=reject'),
  ]
  assert.equal(new Set(keys).size, keys.length)
})

test('the identity carries the shared operation parts', () => {
  const result = operationIdentityOf({
    origin: ORIGIN,
    method: 'post',
    path: '/index.php?action=approve',
  })
  assert.ok(result.kind === 'identified')
  const template: CanonicalRouteTemplate = result.identity.operation.template
  assert.equal(template, '/index.php')
  assert.equal(result.identity.operation.dispatch, 'action=approve')
  assert.equal(result.identity.operation.key, 'POST /index.php?action=approve')
})

test('malformed observations are refused and counted', () => {
  const ledger = new RunSurfaceLedger()
  const source = 'declared_spec'
  const results = [
    ledger.recordDiscovery({ source, origin: 'file:///x', method: 'GET', path: '/a' }),
    ledger.recordDiscovery({ source, origin: ORIGIN, method: '', path: '/a' }),
    ledger.recordDiscovery({ source, origin: ORIGIN, method: 'GET', path: 'a' }),
    ledger.recordExchange(get('/a', ' ')),
    ledger.recordMount({ kind: 'root_redirect', origin: ORIGIN, path: '//other.test/app' }),
    ledger.recordMount({ kind: 'root_redirect', origin: ORIGIN, path: '/\\other.test/app' }),
    ledger.recordMount({ kind: 'auth_path', origin: ORIGIN, path: 'login' }),
  ]
  assert.ok(results.every(r => r.kind === 'rejected'))
  assert.deepEqual(ledger.snapshot(), {
    operations: [],
    mounts: [],
    rejected: {
      invalid_origin: 1,
      invalid_operation: 2,
      invalid_mount_path: 3,
      unbound_exchange: 1,
    },
  })
})

test('re-observing is idempotent, distinct answers are kept, and a snapshot is detached', () => {
  const ledger = new RunSurfaceLedger()
  for (let i = 0; i < 2; i++) {
    ledger.recordDiscovery({
      source: 'served_spec',
      origin: ORIGIN,
      method: 'GET',
      path: '/items/{id}',
    })
    ledger.recordExchange(get('/items/1', 'ex-1'))
    ledger.recordMount({ kind: 'served_spec', origin: ORIGIN, path: '/api' })
  }
  ledger.recordExchange(get('/items/2', 'ex-2'))
  ledger.recordExchange(get('/items/1', 'ex-3', 403, 'bob'))
  ledger.recordExchange(get('/items/1', 'ex-4', 200, null))
  const before = ledger.snapshot()
  ledger.recordExchange(get('/items/1', 'ex-5', 500))
  ledger.recordDiscovery({ source: 'wire_index', origin: ORIGIN, method: 'GET', path: '/items/1' })
  assert.equal(before.mounts.length, 1)
  assert.equal(before.operations.length, 1)
  assert.deepEqual(before.operations[0]?.sources, ['served_spec'])
  assert.deepEqual(before.operations[0]?.answers, [
    { exchangeId: 'ex-1', persona: 'alice', status: 200 },
    { exchangeId: 'ex-3', persona: 'bob', status: 403 },
    { exchangeId: 'ex-4', persona: null, status: 200 },
  ])
})

test('a mount fact never re-keys an operation, whatever the order', () => {
  const ledger = new RunSurfaceLedger()
  const discover = (path: string) =>
    ledger.recordDiscovery({ source: 'source_attested', origin: ORIGIN, method: 'GET', path })
  discover('/items')
  ledger.recordMount({ kind: 'served_spec', origin: ORIGIN, path: '/api' })
  ledger.recordMount({ kind: 'root_redirect', origin: ORIGIN, path: '/app/login?next=%2F#top' })
  ledger.recordMount({ kind: 'auth_path', origin: ORIGIN, path: '/api/v1/auth' })
  discover('/users')
  ledger.recordExchange(get('/api/items', 'ex-1'))
  const { operations, mounts } = ledger.snapshot()
  assert.deepEqual(
    operations.map(o => o.identity.operation.key),
    ['GET /items', 'GET /users', 'GET /api/items'],
  )
  assert.deepEqual(mounts, [
    { kind: 'served_spec', origin: ORIGIN, path: '/api' },
    { kind: 'root_redirect', origin: ORIGIN, path: '/app/login' },
    { kind: 'auth_path', origin: ORIGIN, path: '/api/v1/auth' },
  ])
})

test('anomalies name each disagreement and stay silent on a consistent surface', () => {
  const ledger = new RunSurfaceLedger()
  const discover = (path: string) =>
    ledger.recordDiscovery({ source: 'declared_spec', origin: ORIGIN, method: 'GET', path })
  for (const path of ['/ok/{id}', '/mixed', '/unsent', '/gone']) discover(path)
  ledger.recordExchange(get('/ok/7', 'ex-ok'))
  ledger.recordExchange(get('/mixed', 'ex-m1', 404))
  ledger.recordExchange(get('/mixed', 'ex-m2', 403, 'bob'))
  ledger.recordExchange(get('/gone', 'ex-gone', 404))
  ledger.recordExchange(get('/extra', 'ex-extra'))
  ledger.recordMount({ kind: 'served_spec', origin: ORIGIN, path: '/api' })
  ledger.recordMount({ kind: 'served_spec', origin: ORIGIN, path: '/api/' })
  ledger.recordMount({ kind: 'auth_path', origin: ORIGIN, path: '/v2/login' })
  ledger.recordMount({ kind: 'served_spec', origin: 'http://app-b.test', path: '/other' })
  const sources = ['declared_spec']
  const served = { kind: 'served_spec', origin: ORIGIN }
  assert.deepEqual(surfaceAnomaliesOf(ledger.snapshot()), [
    { kind: 'discovered_unsent', key: `${ORIGIN} GET /unsent`, sources },
    {
      kind: 'discovered_only_404',
      key: `${ORIGIN} GET /gone`,
      sources,
      answers: [{ exchangeId: 'ex-gone', persona: 'alice', status: 404 }],
      mounts: [
        { ...served, path: '/api' },
        { ...served, path: '/api/' },
        { kind: 'auth_path', origin: ORIGIN, path: '/v2/login' },
      ],
    },
    {
      kind: 'sent_undiscovered',
      key: `${ORIGIN} GET /extra`,
      answers: [{ exchangeId: 'ex-extra', persona: 'alice', status: 200 }],
    },
  ])

  ledger.recordMount({ kind: 'served_spec', origin: ORIGIN, path: '/api/v2' })
  assert.deepEqual(surfaceAnomaliesOf(ledger.snapshot()).at(-1), {
    kind: 'served_mount_conflict',
    origin: ORIGIN,
    paths: ['/api', '/api/v2'],
  })
})
