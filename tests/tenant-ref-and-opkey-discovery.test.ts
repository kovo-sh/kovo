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
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'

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

const hypothesis = (id: string, operationKey: string): CompiledSinkHypothesis => ({
  id,
  family: 'role_guard_tier',
  kind: 'weak_or_missing_role_guard',
  file: 'src/handlers.ts',
  line: 10,
  entrypointFile: 'src/routes.ts',
  entrypointLine: 3,
  entrypointKind: 'http',
  operationKey,
  hops: 0,
  unboundParams: [],
  codeSlice: '',
  suggestedOracle: 'intra_tenant_rbac_bfla',
  summary: 'structural fixture',
})

test('sink-digest: sink rows keep the verbatim operation key and a suffix-free path template', () => {
  const sinks = {
    truncated: false,
    hypotheses: [
      hypothesis('h1', `http:${GQL_KEY}`),
      hypothesis('h2', SIO_KEY),
      hypothesis('h3', `http:${NEXT_KEY}`),
      hypothesis('h4', 'http:GET /api/users/:id'),
    ],
  }
  const { rows } = projectStaticSurfaceIndex(null, sinks, null)
  const shape = rows.map(r => [r.operationKey, r.method, r.pathTemplate])
  assert.deepEqual(shape, [
    [`http:${GQL_KEY}`, 'POST', '/graphql'],
    [SIO_KEY, 'EVENT', '/socket.io'],
    [`http:${NEXT_KEY}`, 'POST', '/settings'],
    ['http:GET /api/users/:id', 'GET', '/api/users/:id'],
  ])
})
