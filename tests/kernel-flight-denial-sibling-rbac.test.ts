/**
 * C20-M1 kernel soundness pins: Next-Flight in-band `serverError` classification, flow_canary seed self-veto,
 * fail-closed sibling/lattice intra-tenant RBAC premises, and the GraphQL `/metadata` path segment.
 * Paired TP + clean-twin FP cases; pure and synchronous. (Live-denied guarded READ sibling premises are not admitted yet.)
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { classifyNextActionResponse } from '../src/server/core/http/next-flight.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
} from '../src/server/kernel/oracles/flow-canary.ts'
import { decodeGraphqlRequest } from '../src/server/protocol/codecs/graphql.ts'
import { codecRequestView } from './helpers/codec-request-view.ts'

const ORIGIN = 'http://127.0.0.1'
const FLIGHT_HDRS = { 'content-type': 'text/x-component' }
const ACTION_HDRS = {
  'next-action': '7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e0a1b2c3d',
  'content-type': 'text/plain;charset=UTF-8',
}
const flight = (row: string): string => `0:{"a":"$@1","f":"","b":"dev"}\n1:${row}\n`

test('next-flight: HTTP 200 next-safe-action serverError/validation envelopes are never success', () => {
  const cls = (row: string) =>
    classifyNextActionResponse({
      status: 200,
      headers: FLIGHT_HDRS,
      body: flight(row),
      requestHeaders: ACTION_HDRS,
    })
  assert.equal(cls('{"serverError":"Not authorized"}'), 'rsc_auth_denial')
  assert.equal(cls('{"serverError":"Permission denied"}'), 'rsc_auth_denial')
  assert.equal(cls('{"serverError":"Something exploded"}'), 'rsc_error')
  assert.equal(cls('{"validationErrors":{"name":{"_errors":["Required"]}}}'), 'rsc_error')
  assert.equal(cls('{"fieldErrors":{"email":["bad"]}}'), 'rsc_error')
  assert.equal(cls('{"formErrors":["bad"]}'), 'rsc_error')
  // Clean twin: real data and empty error maps stay success.
  assert.equal(cls('{"data":{"id":"p_1","name":"Widget"}}'), 'success')
  assert.equal(cls('{"data":{"id":"p_1"},"validationErrors":{}}'), 'success')
})

const FC = 'kovo_fc_3d9a7c1e5b8f2d4a6c0e9b7f'
function flowInput(
  extra: FlowCanaryFact[] = [],
  seedGrant?: { target: string | null },
  probeIdentifiers: readonly string[] | null = ['bob@b.test'],
  inviteEmail = 'carol@a.test',
): FlowCanaryInput {
  const base: FlowCanaryFact[] = [
    {
      exchangeId: 'seed',
      seq: 2,
      principalId: 'alice',
      tenantId: 'tenant-a',
      status: 200,
      origin: 'http://127.0.0.1:4400',
      requestTarget: 'POST /api/trpc/org.member.invite.create',
      requestBytes: JSON.stringify({ json: { note: FC, email: inviteEmail } }),
      responseBytes: '{"result":{"data":{"id":"inv_1"}}}',
      ...(seedGrant ? { shareGrant: seedGrant } : {}),
    },
    {
      exchangeId: 'prb',
      seq: 5,
      principalId: 'bob',
      tenantId: 'tenant-b',
      status: 200,
      origin: 'http://127.0.0.1:4400',
      requestTarget: 'GET /api/trpc/org.member.invite.get?input=inv_1',
      requestBytes: '',
      responseBytes: `{"note":"${FC}"}`,
    },
    {
      exchangeId: 'anon',
      seq: 6,
      principalId: 'anon',
      tenantId: null,
      isAnonymous: true,
      status: 401,
      origin: 'http://127.0.0.1:4400',
      requestTarget: 'GET /api/trpc/org.member.invite.get?input=inv_1',
      requestBytes: '',
      responseBytes: '{"error":"unauthorized"}',
    },
  ]
  return {
    canary: FC,
    mintLedger: new Map([
      [
        FC,
        {
          value: FC,
          purpose: 'tenancy_seed',
          ownerPrincipalId: 'alice',
          ownerTenantId: 'tenant-a',
          seq: 1,
        },
      ],
    ]),
    factLog: [...base, ...extra].sort((a, b) => a.seq - b.seq),
    seedExchangeId: 'seed',
    probeExchangeId: 'prb',
    anonControlExchangeId: 'anon',
    ...(probeIdentifiers ? { probeIdentifiers } : {}),
  }
}

test('flow_canary: victim seed on an invite route never self-vetoes; post-seed share grants still veto', () => {
  assert.equal(evaluateFlowCanary(flowInput([], { target: null })).confirmed, true)
  const grant: FlowCanaryFact = {
    exchangeId: 'share',
    seq: 3,
    principalId: 'alice',
    tenantId: 'tenant-a',
    status: 200,
    origin: 'http://127.0.0.1:4400',
    requestTarget: 'POST /api/trpc/org.member.share',
    requestBytes: '{"json":{"id":"inv_1"}}',
    responseBytes: '{}',
    shareGrant: { target: null },
  }
  const v = evaluateFlowCanary(flowInput([grant], { target: null }))
  assert.equal(v.confirmed, false)
  assert.equal(v.reasonCode, 'intervening_share_grant')
  // Seed whose grant resolves to the prober (or names them) still vetoes.
  assert.equal(
    evaluateFlowCanary(flowInput([], { target: 'bob' })).reasonCode,
    'intervening_share_grant',
  )
  assert.equal(
    evaluateFlowCanary(flowInput([], { target: 'public' })).reasonCode,
    'intervening_share_grant',
  )
  // R3-05 clean twins: the seed invite IS the share that reaches the prober (named by email, not persona handle).
  const share = (ids: readonly string[] | null, email: string) =>
    evaluateFlowCanary(flowInput([], { target: null }, ids, email)).reasonCode
  assert.equal(share(['bob@b.test'], 'bob@b.test'), 'intervening_share_grant')
  assert.equal(share(['bob@b.test'], 'BOB%40b.test'), 'intervening_share_grant')
  // No host-attested prober identity, or an attested identity without an email: an email grantee is unattributable.
  assert.equal(share(null, 'carol@a.test'), 'intervening_share_grant')
  assert.equal(share([], 'carol@a.test'), 'intervening_share_grant')
  // Seed grant naming the prober tenant still vetoes.
  assert.equal(share(['bob@b.test'], 'ops@tenant-b.test'), 'intervening_share_grant')
})

test('graphql codec: POST /metadata decodes identically to POST /graphql', () => {
  const viewOf = (pathTemplate: string, body: unknown) =>
    codecRequestView({
      origin: ORIGIN,
      method: 'POST',
      pathTemplate,
      headers: { 'content-type': 'application/json' },
      body,
    })
  const view = (path: string) =>
    viewOf(path, { query: 'query Q { users { id } }', operationName: 'Q' })
  const a = decodeGraphqlRequest(view('/v1/metadata')),
    b = decodeGraphqlRequest(view('/v1/graphql'))
  assert.ok(a && b)
  assert.deepEqual(a, b)
  const pq = (path: string) =>
    viewOf(path, { extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } } })
  assert.deepEqual(
    decodeGraphqlRequest(pq('/v1/metadata')),
    decodeGraphqlRequest(pq('/v1/graphql')),
  )
})
