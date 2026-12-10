/**
 * Council #31 W1: discovery / engine modules keep the full multi-protocol `CanonicalOperationKey` (control vs. variant).
 *
 * Each module below used an ad-hoc `#`-splitter or hand-built `METHOD path#opId` template; they now route through the
 * canonical `mintOperationKey` / `splitOperationSuffix` primitives. The variants pin that a protocol opId (`#gql:`,
 * `#next-action:`, Socket.IO `#ns:`) is never truncated away, so distinct multiplexed operations never collapse onto one
 * transport path, while REST keys stay byte-identical (control).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildServerActionMap,
  canonicalRoleOperationKey,
  nestGqlOperationHint,
  serverActionOperationHint,
} from '../src/server/discovery/audit/policy-schema-premises.ts'
import { projectStaticSurfaceIndex } from '../src/server/discovery/audit/sink-digest.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const GQL_KEY = 'POST /graphql#gql:mutation:deleteUser'
const NEXT_KEY = 'POST /settings#next-action:abc123'
const SIO_KEY = 'socketio:EVENT /socket.io#ns:/admin|event:kick'

test('policy-schema-premises: minted GraphQL / Server Action hints keep their protocol opId', () => {
  assert.equal(nestGqlOperationHint('Mutation', '', 'deleteUser'), GQL_KEY)
  assert.equal(
    nestGqlOperationHint('Query', "{ name: 'listUsers' }", 'ignored'),
    'POST /graphql#gql:query:listUsers',
  )
  assert.equal(serverActionOperationHint({ actionId: 'ABC123', pageRoute: '/settings' }), NEXT_KEY)
  for (const key of [GQL_KEY, NEXT_KEY, SIO_KEY]) assert.equal(canonicalRoleOperationKey(key), key)
  // Control: REST keys stay byte-identical.
  assert.equal(canonicalRoleOperationKey(' DELETE /api/users/:id '), 'DELETE /api/users/:id')
})

test('policy-schema-premises: an action id that cannot mint a `#next-action:` opId never binds (fail closed)', () => {
  const map = buildServerActionMap([
    { actionId: 'ab#cd', exportName: 'hashed', pageRoute: '/a' },
    { actionId: 'ab?cd', exportName: 'queried', pageRoute: '/b' },
    { actionId: 'abcd', exportName: 'clean', pageRoute: '/c' },
  ])
  assert.deepEqual([...map.keys()], ['clean'])
})

const route = (opKey: string, method: string, pathTemplate: string): RouteGuardIRRecord => ({
  opKey,
  protocol: 'graphql',
  framework: 'graphql',
  method,
  pathTemplate,
  sourceFile: './spec/schema.graphql',
  line: 3,
  mountChain: [],
  guardChain: [],
  paramSlots: [],
  provenance: 'inferred',
  confidence: 0.5,
})

test('sink-digest: route rows keep the verbatim operation key and route-row path template', () => {
  const records = [
    route(`graphql:${GQL_KEY}`, 'POST', '/graphql'),
    route('http:GET /api/users/:id', 'GET', '/api/users/:id'),
  ]
  const { rows, digest } = projectStaticSurfaceIndex({ records, truncated: [] }, null)
  const shape = rows.map(r => [
    r.rowKind,
    r.operationKey,
    r.opId,
    r.method,
    r.pathTemplate,
    r.sinkFile,
  ])
  assert.deepEqual(shape, [
    [
      'route',
      `graphql:${GQL_KEY}`,
      `graphql:${GQL_KEY}`,
      'POST',
      '/graphql',
      'spec/schema.graphql',
    ],
    [
      'route',
      'http:GET /api/users/:id',
      'http:GET /api/users/:id',
      'GET',
      '/api/users/:id',
      'spec/schema.graphql',
    ],
  ])
  assert.equal(digest.routeRows, 2)
  assert.equal(digest.sinkRows, 0)
})
