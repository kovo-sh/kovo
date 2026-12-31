/**
 * V6B-NEON-01: one route declared under two placeholder spellings (OpenAPI `{projectId}`, persisted `:id`) is one route
 * in the observed-denial index, never an ambiguous tie that drops its denials.
 *
 *   TP twin: coexisting spellings, in either order, yield the one recorded denial, and rows matching different
 *            spellings still pair.
 *   Clean twin: different routes that tie on literal rank, operations multiplexed on one URL (`#gql:`, dispatch query)
 *               and an undeclared literal path stay dropped; a route served to everyone yields nothing.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { BrokerExchangeOriginLike } from '../src/server/core/dedup/origin-policy.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { pairedDenials } from './helpers/paired-denials.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

const ORIGIN = 'https://app-a.test'
const PERSONAS = new Map([
  ['owner_a', { privilege: 'owner' as const, tenantRef: 'tenant-a' }],
  ['member_a', { privilege: 'member' as const, tenantRef: 'tenant-a' }],
])
const LEAD = { origin: ORIGIN, method: 'PUT', pathTemplate: '/api/other' }

/** A recorded broker row with its state universe (`null`: unattested, as offline fixtures are). */
type BrokerRow = BrokerExchangeOriginLike & { readonly id: string; readonly forkId: string | null }

type Hit = readonly [personaHandle: string, status: number, pathAndQuery: string]

const denialsOf = (
  method: string,
  templates: readonly string[],
  hits: readonly Hit[],
  lead = LEAD,
) =>
  observedDenialIndexOf({
    flips: NO_RUN_AUTHORITY.flips,
    rows: hits.map(([personaHandle, status, pathAndQuery], i): BrokerRow => ({
      id: `x${i}`,
      origin: ORIGIN,
      method,
      pathAndQuery,
      personaHandle,
      status,
      forkId: null,
    })),
    routes: templates.map(pathTemplate => ({ origin: ORIGIN, method, pathTemplate })),
    personas: PERSONAS,
  })(lead)

const pair = (path: string): readonly Hit[] => [
  ['owner_a', 200, path],
  ['member_a', 403, path],
]

const SPELLINGS = ['/api/projects/:id', '/api/projects/{projectId}']

test('TP twin: `{param}` and `:id` spellings of one route keep its denial, in either order', () => {
  for (const templates of [SPELLINGS, SPELLINGS.toReversed()]) {
    const facts = pairedDenials(denialsOf('GET', templates, pair('/api/projects/7')))
    assert.equal(facts.length, 1)
    assert.equal(facts[0]!.routeTemplate, templates[0])
    assert.equal(facts[0]!.refused.persona.handle, 'member_a')
    assert.equal(facts[0]!.served.persona.handle, 'owner_a')
  }
  const nested = ['/orgs/:id/items/:id', '/orgs/{orgId}/items/{itemId}', '/orgs/[org]/items/[item]']
  assert.equal(denialsOf('GET', nested, pair('/orgs/1/items/7')).length, 1)
})

test('TP twin: a more literal route still wins over both spellings, and each route keeps its own denial', () => {
  const facts = denialsOf(
    'GET',
    [...SPELLINGS, '/api/projects/archived'],
    [...pair('/api/projects/archived'), ...pair('/api/projects/7')],
  )
  assert.deepEqual(
    facts.map(f => f.routeTemplate),
    ['/api/projects/archived', '/api/projects/:id'],
  )
})

test('a concrete-id spelling merges with its placeholder route without widening to undeclared literals', () => {
  const both = denialsOf(
    'GET',
    ['/api/projects/42', '/api/projects/{projectId}'],
    [...pair('/api/projects/7'), ...pair('/api/projects/alpha')],
  )
  assert.deepEqual(
    both.map(f => f.refused.path),
    ['/api/projects/7', '/api/projects/alpha'],
  )
  assert.deepEqual(denialsOf('GET', ['/api/projects/42'], pair('/api/projects/alpha')), [])
})

test('clean twin: different routes tied on literal rank stay ambiguous', () => {
  const tied = ['/orgs/{orgId}/members', '/orgs/active/{section}']
  assert.deepEqual(denialsOf('GET', tied, pair('/orgs/active/members')), [])
  const respelled = [...tied, '/orgs/:id/members', '/orgs/active/:id']
  assert.deepEqual(denialsOf('GET', respelled, pair('/orgs/active/members')), [])
})

test('clean twin: operations multiplexed on one URL never collapse into one route', () => {
  for (const templates of [
    ['/graphql', '/graphql#gql:query:me', '/graphql#gql:mutation:deleteUser'],
    ['/graphql#gql:query:me', '/graphql#gql:mutation:deleteUser'],
    ['/graphql', '/graphql#gql:query:me'],
  ])
    assert.deepEqual(denialsOf('POST', templates, pair('/graphql')), [], templates.join(' '))
  const scoped = ['/t/:id/graphql#gql:query:me', '/t/{tenant}/graphql#gql:mutation:deleteUser']
  assert.deepEqual(denialsOf('POST', scoped, pair('/t/7/graphql')), [])
  assert.deepEqual(denialsOf('POST', ['/rpc?op=read', '/rpc?op=remove'], pair('/rpc')), [])
})

test('clean twin: served to everyone, a different object, or the lead own route yields no denial', () => {
  const open: readonly Hit[] = [
    ['owner_a', 200, '/api/projects/7'],
    ['member_a', 200, '/api/projects/7'],
  ]
  assert.deepEqual(denialsOf('GET', SPELLINGS, open), [])
  const otherObject: readonly Hit[] = [
    ['owner_a', 200, '/api/projects/7'],
    ['member_a', 403, '/api/projects/8'],
  ]
  assert.deepEqual(denialsOf('GET', SPELLINGS, otherObject), [])
  for (const pathTemplate of SPELLINGS) {
    const own = { origin: ORIGIN, method: 'GET', pathTemplate }
    assert.deepEqual(denialsOf('GET', SPELLINGS, pair('/api/projects/7'), own), [])
  }
})

test('a typed GraphQL refusal inside a 200 is one denial per object; an untyped error is none', () => {
  const errorsOf = (error: object) => JSON.stringify({ data: null, errors: [error] })
  const typed = errorsOf({ message: 'no', extensions: { code: 'FORBIDDEN' } })
  const rowOf = (personaHandle: string, id: number, responseBody: string) => ({
    ...{ id: `${personaHandle} ${id}`, origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql' },
    ...{ personaHandle, status: 200, forkId: null, responseBody },
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ query: `{ record(id: ${id}) { id } }` }),
  })
  const refusedIn = (answer: string) =>
    observedDenialIndexOf({
      flips: NO_RUN_AUTHORITY.flips,
      rows: [7, 7, 8].flatMap(id => [
        rowOf('member_a', id, answer),
        rowOf('owner_a', id, JSON.stringify({ data: { record: { id } } })),
      ]),
      routes: [{ origin: ORIGIN, method: 'POST', pathTemplate: '/graphql#gql:query:record' }],
      personas: PERSONAS,
    })(LEAD)
  assert.deepEqual(
    pairedDenials(refusedIn(typed)).map(d => d.refused.persona.handle),
    ['member_a', 'member_a'],
  )
  assert.deepEqual(refusedIn(errorsOf({ message: 'forbidden' })), [])
})
