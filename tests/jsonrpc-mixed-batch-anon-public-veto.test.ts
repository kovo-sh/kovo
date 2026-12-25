// @kernel
/**
 * Proof (QA bug-hunt b89e7d551, c60-0a80a4e2f2 site 2): the JSON-RPC reply fold (`foldRpcReply` over
 * `foldWsMemberOutcomes`) read `hasSubstantiveData` as "the whole fold reads `ok` and a member carries data", so an
 * anonymous batch `[getRecord -> result, audit.list -> -32603 error]` that SERVED the record decoded data-free. The
 * `auth_bypass` publicness stage (`isAnonPublicCandidateSuccess`: `isSemanticSuccess || hasSubstantiveData`) then saw
 * no anonymous public witness, and a header-bypass probe of the same public method could confirm. The fold now reads
 * substance as ANY member serving data (the tRPC / GraphQL batch codecs' reading); the envelope keeps the worst
 * outcome, so the batch still never credits success. Clean twin: an anonymous batch erroring on every member serves
 * nothing and leaves the probe non-public.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { evaluateMustBeNonPublicStage } from '../src/server/proof-kernel/publicness.ts'
import { decodeJsonRpcResponse } from '../src/server/protocol/codecs/jsonrpc-ws.ts'
import { foldWsMemberOutcomes } from '../src/server/protocol/codecs/ws-array-frame.ts'

const JSON_CT = { 'content-type': 'application/json' }
const RECORD = '{"id":"rec-1","title":"tenant-a settings"}'
const ANON_REQ = JSON.stringify([
  { jsonrpc: '2.0', id: 1, method: 'getRecord', params: { id: 'rec-1' } },
  { jsonrpc: '2.0', id: 2, method: 'audit.list', params: {} },
])
const INTERNAL = '{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"internal"}}'
const MIXED = `[{"jsonrpc":"2.0","id":1,"result":${RECORD}},${INTERNAL}]`
const ALL_ERR = `[{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"internal"}},${INTERNAL}]`

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const anon = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const
const step = (
  id: string,
  arm: ImpactStep['arm'],
  requestJson: string,
  body: string,
  headers: Record<string, string> = JSON_CT,
): ImpactStep => ({
  id,
  arm,
  method: 'POST',
  route: '/rpc',
  pathAndQuery: '/rpc',
  status: 200,
  actor: anon,
  requestJson,
  body,
  requestHeaders: headers,
  responseHeaders: JSON_CT,
  origin: 'http://127.0.0.1:4410',
})
const probe = step(
  'prb',
  'probe',
  JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getRecord', params: { id: 'rec-1' } }),
  `{"jsonrpc":"2.0","id":1,"result":${RECORD}}`,
  { ...JSON_CT, 'x-api-token': 'bypass-value' },
)
const stage = (anonBody: string) =>
  evaluateMustBeNonPublicStage({
    spec,
    steps: [step('anon', 'control', ANON_REQ, anonBody), probe],
    probe,
  })
const decode = (body: string) =>
  decodeJsonRpcResponse(
    { status: 200, headers: JSON_CT, bodyText: body, json: JSON.parse(body) as unknown },
    {
      overflowTotal: null,
      calls: ['1', '2'].map(rpcIdKey => ({
        kind: 'call' as const,
        method: 'm',
        opId: 'jsonrpc:m',
        rpcIdKey,
      })),
    },
  )

describe('JSON-RPC mixed batch: a served member beside an error sibling is anonymous public substance', () => {
  test('the JSON-RPC fold keeps the worst outcome but reads any served item as substance; WS tuples stay ok-only', () => {
    const d = decode(MIXED)
    assert.notEqual(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, true)
    const ok = { envelope: { outcome: 'ok' as const }, substantive: true }
    const err = { envelope: { outcome: 'error' as const }, substantive: false }
    assert.deepEqual(foldWsMemberOutcomes([ok, err], 'any_member'), {
      envelope: { outcome: 'error' },
      substantive: true,
    })
    assert.equal(foldWsMemberOutcomes([ok, err], 'ok_fold').substantive, false)
  })

  test('the anonymous mixed batch vetoes the auth_bypass probe as public', () => {
    const v = stage(MIXED)
    assert.equal(v.public, true, v.reason)
    assert.equal(v.passed, false, v.reason)
    assert.equal(v.referenceId, 'anon')
  })

  test('clean twin: an anonymous batch erroring on every member serves nothing and never vetoes', () => {
    assert.equal(decode(ALL_ERR).hasSubstantiveData, false)
    const v = stage(ALL_ERR)
    assert.equal(v.public, false, v.reason)
  })
})
