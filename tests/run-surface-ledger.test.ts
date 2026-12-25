/** The run surface ledger: spellings join on one scoped key, distinct operations never do, and facts stay raw. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  concreteIdentityOf,
  templateIdentityOf,
  type ScopedOperationKey,
} from '../src/server/core/coverage/operation-identity.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { surfaceAnomaliesOf } from '../src/server/core/coverage/surface-anomaly.ts'
import type { SurfaceDiscoverySource } from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import type { CanonicalOperationKey } from '../src/server/protocol/operation-key-serializer.ts'
import type { CanonicalRouteTemplate } from '../src/server/core/url/route-template.ts'

const ORIGIN = 'http://app-a.test'

const keyOf = (method: string, path: string, origin = ORIGIN): string => {
  const result = concreteIdentityOf({ origin, method, path }, new Map())
  return result.kind === 'identified' ? result.identity.key : result.reason
}

const sighting = (exchangeId: string, persona: string, status: number) => ({
  exchangeId,
  persona,
  status,
  authenticated: persona !== 'anonymous',
  locationTemplate: null,
  workerId: 'w1',
  roundId: 'r1',
})

const get = (path: string, exchangeId: string, status = 200, persona = 'alice') => ({
  origin: ORIGIN,
  method: 'GET',
  path,
  ...sighting(exchangeId, persona, status),
  liveExemplar: status === 200 ? path : null,
})

const answer = (exchangeId: string, persona: string, status: number) => ({
  phase: 'live' as const,
  ...sighting(exchangeId, persona, status),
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

const discover = (
  ledger: RunSurfaceLedger,
  method: string,
  path: string,
  source: SurfaceDiscoverySource = 'served_spec',
) => ledger.recordDiscovery({ source, origin: ORIGIN, method, path })

const opsOf = (ledger: RunSurfaceLedger) =>
  ledger.snapshot().operations.map(o => [o.identity.operation.key, o.answers.length])

test('declared id-shaped literal routes stay distinct and their requests join them', () => {
  for (const source of ['declared_spec', 'served_spec', 'source_attested'] as const) {
    const ledger = new RunSurfaceLedger()
    for (const path of [
      '/auth/enable-2fa',
      '/auth/disable-2fa',
      '/rpc/getUserByIdV2',
      '/rpc/deleteUserByIdV2',
      '/orgs/{orgId}/getUserByIdV2',
    ])
      discover(ledger, 'GET', path, source)
    ledger.recordExchange(get('/auth/disable-2fa', 'ex-1'))
    ledger.recordExchange(get('/rpc/getUserByIdV2?x=1', 'ex-2'))
    ledger.recordExchange(get('/orgs/42/getUserByIdV2', 'ex-3'))
    ledger.recordProve({ ...prove('open', null), path: '/rpc/deleteUserByIdV2' })
    assert.deepEqual(opsOf(ledger), [
      ['GET /auth/enable-2fa', 0],
      ['GET /auth/disable-2fa', 1],
      ['GET /rpc/getUserByIdV2', 1],
      ['GET /rpc/deleteUserByIdV2', 0],
      ['GET /orgs/:id/getUserByIdV2', 1],
    ])
    const proved = ledger.snapshot().operations.filter(o => o.proofs.length > 0)
    assert.deepEqual(
      proved.map(o => o.identity.operation.key),
      ['GET /rpc/deleteUserByIdV2'],
    )
  }
})

test('live concrete ids still fold onto :id, beside a declared literal too', () => {
  const ledger = new RunSurfaceLedger()
  discover(ledger, 'GET', '/files/{fileId}')
  discover(ledger, 'GET', '/files/getUserByIdV2')
  const ids = ['Ab3dE5fG7hJ9kL2m', '7Xk29QpLm4TzR8vW', '550e8400-e29b-41d4-a716-446655440000']
  ids.forEach((id, i) => {
    ledger.recordExchange(get(`/files/${id}`, `ex-${i}`, 200 + i))
    ledger.recordExchange(get(`/undeclared/${id}`, `ex-u${i}`, 200 + i))
    discover(ledger, 'GET', `/frames/${id}`, 'wire_index')
  })
  // Another origin's or method's template never lends its literal.
  ledger.recordExchange({ ...get('/files/getUserByIdV2', 'ex-m'), method: 'DELETE' })
  ledger.recordExchange({ ...get('/files/getUserByIdV2', 'ex-o'), origin: 'http://app-b.test' })
  assert.deepEqual(opsOf(ledger), [
    ['GET /files/:id', 3],
    ['GET /files/getUserByIdV2', 0],
    ['GET /undeclared/:id', 3],
    ['GET /frames/:id', 0],
    ['DELETE /files/:id', 1],
    ['GET /files/:id', 1],
  ])
})

test('a restored literal template still names its requests', () => {
  const prior = new RunSurfaceLedger()
  discover(prior, 'GET', '/rpc/getUserByIdV2')
  const read = parseSurfaceCheckpoint(
    JSON.parse(JSON.stringify(surfaceCheckpointOf(prior.snapshot()))),
  )
  assert.ok(read.kind === 'loaded')
  const ledger = new RunSurfaceLedger()
  ledger.restore(read.surface)
  ledger.recordExchange(get('/rpc/getUserByIdV2', 'ex-1'))
  assert.deepEqual(opsOf(ledger), [['GET /rpc/getUserByIdV2', 1]])
})

test('the identity carries the shared operation parts', () => {
  const result = templateIdentityOf({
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
    declaredSpecOps: 0,
    unanchoredSiblingFiles: [],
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
  ledger.recordExchange(get('/items/1', 'ex-4', 200, 'anonymous'))
  const before = ledger.snapshot()
  ledger.recordExchange(get('/items/1', 'ex-5', 500))
  ledger.recordDiscovery({ source: 'wire_index', origin: ORIGIN, method: 'GET', path: '/items/1' })
  assert.equal(before.mounts.length, 1)
  assert.equal(before.operations.length, 1)
  assert.deepEqual(before.operations[0]?.sources, ['served_spec'])
  assert.deepEqual(before.operations[0]?.answers, [
    answer('ex-1', 'alice', 200),
    answer('ex-3', 'bob', 403),
    answer('ex-4', 'anonymous', 200),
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
      answers: [answer('ex-gone', 'alice', 404)],
      mounts: [
        { ...served, path: '/api' },
        { ...served, path: '/api/' },
        { kind: 'auth_path', origin: ORIGIN, path: '/v2/login' },
      ],
    },
    {
      kind: 'sent_undiscovered',
      key: `${ORIGIN} GET /extra`,
      answers: [answer('ex-extra', 'alice', 200)],
    },
  ])

  ledger.recordMount({ kind: 'served_spec', origin: ORIGIN, path: '/api/v2' })
  assert.deepEqual(surfaceAnomaliesOf(ledger.snapshot()).at(-1), {
    kind: 'served_mount_conflict',
    origin: ORIGIN,
    paths: ['/api', '/api/v2'],
  })
})

const prove = (outcome: 'confirmed' | 'open', receiptId: string | null) => ({
  origin: ORIGIN,
  method: 'GET',
  path: '/items/7',
  oracle: 'cross_tenant_read',
  persona: 'bob',
  outcome,
  reasonCode: null,
  receiptId,
})

test('each distinct prove verdict keeps its own row and counts its rounds', () => {
  const ledger = new RunSurfaceLedger()
  ledger.recordProve(prove('open', null))
  ledger.recordProve(prove('open', null))
  ledger.recordProve(prove('confirmed', 'rc-1'))
  assert.deepEqual(
    ledger.snapshot().operations[0]?.proofs.map(p => [p.outcome, p.attempts, p.receiptId]),
    [
      ['open', 2, null],
      ['confirmed', 1, 'rc-1'],
    ],
  )
  assert.throws(() => ledger.recordProve(prove('confirmed', null)), /host receipt id/)
  assert.throws(() => ledger.recordProve(prove('open', 'rc-2')), /host receipt id/)
})

test('a restored fact is marked resumed and never hides the live one', () => {
  const prior = new RunSurfaceLedger()
  prior.recordExchange(get('/items/1', 'ex-old'))
  prior.recordProve(prove('open', null))
  const ledger = new RunSurfaceLedger()
  ledger.restore(prior.snapshot())
  const live = ledger.recordExchange(get('/items/1', 'ex-new'))
  assert.ok(live.kind === 'recorded' && live.fresh, 'this run had not seen the answer itself')
  const [row] = ledger.snapshot().operations
  assert.deepEqual(
    row?.answers.map(a => [a.phase, a.exchangeId]),
    [
      ['resumed', 'ex-old'],
      ['live', 'ex-new'],
    ],
  )
  assert.deepEqual(
    row?.proofs.map(p => p.phase),
    ['resumed'],
  )
  assert.equal(row?.liveExemplar, '/items/1')
  const untouched = new RunSurfaceLedger()
  untouched.restore(prior.snapshot())
  assert.equal(
    untouched.snapshot().operations[0]?.liveExemplar,
    null,
    'a prior run proves no path live',
  )
})

test('declared spec operations count each operation a declared or served spec names once', () => {
  const ledger = new RunSurfaceLedger()
  const named = (source: SurfaceDiscoverySource, path: string) =>
    ledger.recordDiscovery({ source, origin: ORIGIN, method: 'GET', path })
  named('source_attested', '/a')
  named('wire_index', '/b')
  assert.equal(ledger.snapshot().declaredSpecOps, 0)
  named('declared_spec', '/a')
  named('served_spec', '/a')
  named('served_spec', '/c')
  assert.equal(ledger.snapshot().declaredSpecOps, 2)
})

test('files beside a route file are listed until a route is registered in them', () => {
  const ledger = new RunSurfaceLedger()
  const asked: string[] = []
  const files = new Map([
    ['src/x', ['src/x/a', 'src/x/b', 'src/x/c']],
    ['.', ['main']],
  ])
  const record = (file: string) =>
    ledger.recordRouteFile(file, dir => {
      asked.push(dir)
      return files.get(dir) ?? assert.fail(dir)
    })
  const open = () => ledger.snapshot().unanchoredSiblingFiles
  record('src/x/b')
  assert.deepEqual(open(), ['src/x/a', 'src/x/c'])
  record('src/x/a')
  assert.deepEqual(open(), ['src/x/c'])
  record('main')
  assert.deepEqual(open(), ['src/x/c'])
  record('src/x/c')
  assert.deepEqual(open(), [])
  assert.deepEqual(asked, ['src/x', '.'], 'each directory is listed once')
})

test('a directory that failed to list is asked again by its next route file', () => {
  const ledger = new RunSurfaceLedger()
  assert.throws(() =>
    ledger.recordRouteFile('src/a', () => {
      throw new Error('EIO')
    }),
  )
  ledger.recordRouteFile('src/b', () => ['src/a', 'src/b', 'src/c'])
  assert.deepEqual(ledger.snapshot().unanchoredSiblingFiles, ['src/c'])
})
