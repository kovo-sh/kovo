/**
 * Guard-bound privileged GraphQL mutations rank first on multiplexed `/metadata`-style transports (pure, zero
 * transport).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { rankGraphqlOperations } from '../src/server/engine/graphql-op-priority.ts'

test('guard-bound privileged GraphQL mutations rank first', () => {
  const ops = [
    { type: 'Query' as const, field: 'apiKeys', mount: '/metadata' },
    { type: 'Mutation' as const, field: 'archiveNote', mount: '/graphql' },
    { type: 'Mutation' as const, field: 'renameView', mount: '/metadata' },
    { type: 'Mutation' as const, field: 'mintAppSecret', mount: '/metadata' },
  ]
  const ranked = rankGraphqlOperations(
    ops,
    [{ routeHint: 'POST /metadata#gql:mutation:mintAppSecret' }],
    [],
  )
  assert.deepEqual(
    ranked.map(o => `${o.field}${o.policyBound ? '*' : ''}`),
    ['mintAppSecret*', 'archiveNote', 'renameView', 'apiKeys'],
  )
  // Ranking is structural: an unbound op with a credential-sounding name gets no privilege.
  const unbound = rankGraphqlOperations(ops, [], ['POST /api/members/promote'])
  assert.ok(unbound.every(o => !o.policyBound))
})
