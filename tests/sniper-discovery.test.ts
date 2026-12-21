/**
 * Framework route discovery: canonical operation route identity (GraphQL / metadata plane / Next-Action).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseGraphqlSdlOperations } from '../src/server/discovery/route-ir/graphql-sdl.ts'
import type { StaticExtractedRoute } from '../src/server/discovery/providers/phase0/types.ts'
import { mintOperationKey } from '../src/server/protocol/operation-key.ts'

const route = (method: string, pathTemplate: string): StaticExtractedRoute => ({
  method,
  pathTemplate,
  framework: 'graphql',
  authRequirement: null,
  ownershipGuard: null,
  sinkKinds: [],
  riskScore: 50,
  params: [],
  codeLocation: { repo: 'r', file: 'f.ts', startLine: 1, endLine: 1 },
})

test('canonical operation identity: distinct GraphQL ops (incl. metadata plane) and Next-Actions never collapse', () => {
  const routes = [
    route('POST', '/graphql#gql:query:OpA'),
    route('POST', '/gql-meta#gql:query:OpB'),
    route('POST', '/api/graphql#gql:mutation:opC'),
    route('POST', '/api/graphql#gql:mutation:opD'),
    route('POST', '/metadata#gql:mutation:opE'),
    route('POST', '/app/settings#next-action:aaaa'),
    route('POST', '/app/settings#next-action:bbbb'),
    route('POST', '/app/settings'),
  ]
  const routeKey = (r: StaticExtractedRoute): string =>
    mintOperationKey({ method: r.method, endpoint: r.pathTemplate })
  const keys = routes.map(routeKey)
  assert.equal(new Set(keys).size, routes.length)
  assert.equal(
    routeKey(route('GET', '/rest/items/:id')),
    'GET /rest/items/:id',
    'REST keys stay byte-identical',
  )
  assert.deepEqual(
    parseGraphqlSdlOperations(
      '"""doc"""\ntype Query {\n  me: User\n  items(\n    first: Int\n  ): [Item]\n}\nextend type Mutation { rotateKey(id: ID!): Boolean # c\n}',
      'schema.graphql',
    ).map(({ type, field, line }) => ({ type, field, line })),
    [
      { type: 'Query', field: 'me', line: 3 },
      { type: 'Query', field: 'items', line: 4 },
      { type: 'Mutation', field: 'rotateKey', line: 8 },
    ],
  )
})
