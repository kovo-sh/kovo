/**
 * @kernel BH37 operation-key-aliasing: a GraphQL operation whose only root selection is `__typename` never takes
 * a root-field operation key from its client-chosen operation name, so it cannot impersonate the real
 * root-field operation a `schema_role_annotation` premise guards.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { type IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const JSON_HDR = { 'content-type': 'application/json' }
const META_ONLY = 'query adminUsers { __typename }'
const REAL_FIELD = 'query adminUsers { adminUsers { id email } }'
const opIdOf = (query: string): string =>
  decodeProtocolRequest({ method: 'POST', path: '/graphql', headers: JSON_HDR, body: { query } })
    .opId

test('codec: a __typename-only operation takes the meta key, never its operation name', () => {
  assert.equal(opIdOf(REAL_FIELD), 'gql:query:adminUsers')
  assert.equal(opIdOf(META_ONLY), 'gql:query:__typename')
  assert.equal(opIdOf('mutation deleteOrg { __typename }'), 'gql:mutation:__typename')
  assert.equal(opIdOf('query { __typename adminUsers { id } }'), 'gql:query:adminUsers')
})

type ExFields = Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'status'>
const ex = (
  query: string,
  o: ExFields & Partial<IntraTenantRbacExchange>,
): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  method: 'POST',
  path: '/graphql',
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { ...JSON_HDR, cookie: 'sid=bh37-member' },
  requestBody: { query },
  ...o,
})
const rbacOf = (query: string) =>
  evaluateIntraTenantRbac({
    probeExchange: ex(query, {
      exchangeId: 'probe',
      seq: 3,
      status: 200,
      responseJson: { data: { __typename: 'Query' } },
    }),
    privilegedControlExchange: ex(query, {
      exchangeId: 'priv',
      seq: 1,
      status: 200,
      actorPersona: 'org-a:owner',
      actorRole: 'owner',
      requestHeaders: { ...JSON_HDR, cookie: 'sid=bh37-owner' },
      responseJson: { data: { __typename: 'Query' } },
    }),
    anonExchanges: [
      ex(query, {
        exchangeId: 'anon',
        seq: 5,
        status: 401,
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        requestHeaders: JSON_HDR,
        responseJson: {
          errors: [{ message: 'unauthorized', extensions: { code: 'UNAUTHENTICATED' } }],
        },
      }),
    ],
    transcript: [],
    targetTenant: 'org-a',
    premise: {
      kind: 'schema_role_annotation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'POST /graphql#gql:query:adminUsers',
      requiredRole: 'admin',
      schemaRef: 'schema.graphql#Query.adminUsers',
      operationRef: 'POST /graphql#gql:query:adminUsers',
      annotation: '@auth(requires: ADMIN)',
    },
  })

test('FP pin: a __typename-only probe named like the guarded field never matches the schema_role_annotation premise', () => {
  const res = rbacOf(META_ONLY)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.rejectedBy, 'premise_operation_mismatch')
})

test('clean twin: the real root-field operation still matches the premise and confirms', () => {
  const res = rbacOf(REAL_FIELD)
  assert.equal(res.confirmed, true, `${res.rejectedBy} ${res.reason}`)
})
