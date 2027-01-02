/**
 * Route identity seams (< 1s, $0, no network): `canonicalRouteKeyOf` keys one operation by an explicit discriminator,
 * and `resolveUniqueRouteTemplate` joins a concrete path to exactly one declared route or says why it cannot.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  canonicalLeadOperationKey,
  canonicalRouteKeyOf,
  leadOperationKeyCovers,
  splitLeadOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import { resolveUniqueRouteTemplate } from '../src/server/core/url/route-shape.ts'

const CREATE = 'gql:mutation:createWidget'
const REST = { kind: 'rest' } as const
const UNDECODED = { kind: 'undecoded' } as const

test('route key: rest and multiplexed keys equal the persisted lead keys', () => {
  assert.equal(
    canonicalRouteKeyOf('get', '/orgs/{orgId}/items/42?x=1', REST),
    'GET /orgs/:id/items/:id',
  )
  assert.equal(
    canonicalRouteKeyOf('POST', '/graphql', { kind: 'multiplexed', opId: CREATE }),
    canonicalLeadOperationKey('POST', `/graphql#${CREATE}`),
  )
  assert.equal(canonicalLeadOperationKey('POST', '/graphql', CREATE), `POST /graphql#${CREATE}`)
  assert.equal(
    canonicalRouteKeyOf('GET', '/api/trpc/user.get', {
      kind: 'multiplexed',
      opId: 'trpc:user.get',
    }),
    'GET /api/trpc/user.get',
  )
  assert.equal(
    canonicalLeadOperationKey('EVENT', '/socket.io', 'ns:/admin|event:ban'),
    'socketio:EVENT /socket.io#ns:/admin|event:ban',
  )
})

test('route key: an undecoded operation neither covers nor is covered, and survives re-canonicalization', () => {
  const undecoded = canonicalRouteKeyOf('POST', '/graphql', UNDECODED)
  const named = canonicalRouteKeyOf('POST', '/graphql', { kind: 'multiplexed', opId: CREATE })
  const bare = canonicalRouteKeyOf('POST', '/graphql', REST)
  assert.equal(new Set([undecoded, named, bare]).size, 3)
  for (const other of [undecoded, named, bare]) {
    assert.equal(leadOperationKeyCovers(undecoded, other), false)
    assert.equal(leadOperationKeyCovers(other, undecoded), false)
  }
  assert.equal(leadOperationKeyCovers(named, named), true)
  const { method, path } = splitLeadOperationKey(undecoded)
  assert.equal(canonicalRouteKeyOf(method, path, UNDECODED), undecoded)
  assert.equal(
    canonicalRouteKeyOf('POST', '/graphql', { kind: 'multiplexed', opId: 'createWidget' }),
    undecoded,
    'an unrecognized opId is never a silent REST key',
  )
})

test('route resolution: the most literal route wins and two spellings of one route never tie', () => {
  assert.deepEqual(
    resolveUniqueRouteTemplate(['/items/:id', '/items/export'], '/items/export?f=1'),
    {
      kind: 'unique',
      template: '/items/export',
      identity: '/items/export',
    },
  )
  assert.deepEqual(resolveUniqueRouteTemplate(['/items/{itemId}', '/items/:id'], '/items/42'), {
    kind: 'unique',
    template: '/items/{itemId}',
    identity: '/items/{id}',
  })
})

test('route resolution: different routes of equal rank are ambiguous unless a more literal one matches', () => {
  const tie = ['/:org/items', '/orgs/:id']
  assert.deepEqual(resolveUniqueRouteTemplate(tie, '/orgs/items'), { kind: 'ambiguous' })
  assert.equal(resolveUniqueRouteTemplate([...tie, '/orgs/items'], '/orgs/items').kind, 'unique')
  assert.deepEqual(
    resolveUniqueRouteTemplate(['/graphql#gql:query:me', `/graphql#${CREATE}`], '/graphql'),
    { kind: 'ambiguous' },
  )
  assert.deepEqual(resolveUniqueRouteTemplate(tie, '/a/b/c'), { kind: 'unmatched' })
})
