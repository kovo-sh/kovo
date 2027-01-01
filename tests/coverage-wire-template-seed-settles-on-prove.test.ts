/**
 * A prove settles the operation that was discovered before it, whatever query or body fields its request carried. The
 * retired obligation ledger keyed a row on those field names, so a GraphQL or query-string prove minted a second row and
 * the discovered one stayed open forever. Hermetic, over the real fact log, verdict recorder and surface ledger.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/prove-verdict-record.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ACTION_ID = '7f'.repeat(20)

interface Case {
  readonly name: string
  readonly method: string
  /** The path the operation was discovered under. */
  readonly discovered: string
  readonly pathAndQuery: string
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string
}

const JSON_TYPE = { 'content-type': 'application/json' }
const CASES: readonly Case[] = [
  {
    name: 'GraphQL JSON body',
    method: 'POST',
    discovered: '/graphql#gql:mutation:deleteItem',
    pathAndQuery: '/graphql',
    requestHeaders: JSON_TYPE,
    rawRequestBody: JSON.stringify({
      query: 'mutation deleteItem($id: ID!) { deleteItem(id: $id) { id } }',
      variables: { id: '1' },
      operationName: 'deleteItem',
    }),
  },
  {
    name: 'GraphQL GET ?query=',
    method: 'GET',
    discovered: '/graphql#gql:query:items',
    pathAndQuery: `/graphql?query=${encodeURIComponent('query items { items { id } }')}`,
    requestHeaders: {},
    rawRequestBody: '',
  },
  {
    name: 'REST GET with a query string',
    method: 'GET',
    discovered: '/api/items',
    pathAndQuery: '/api/items?owner=2&page=1',
    requestHeaders: {},
    rawRequestBody: '',
  },
  {
    name: 'Next-Action (no named field)',
    method: 'POST',
    discovered: `/settings#next-action:${ACTION_ID}`,
    pathAndQuery: '/settings',
    requestHeaders: { 'Next-Action': ACTION_ID, 'content-type': 'text/plain' },
    rawRequestBody: '[]',
  },
]

describe('a prove settles the operation discovered before it', () => {
  for (const c of CASES)
    it(`${c.name}: one row, carrying the attempt`, t => {
      const ledger = new RunSurfaceLedger()
      t.after(() => ledger.dispose())
      const factLog = new HostFactLog()
      const rows = () =>
        ledger
          .snapshot()
          .operations.map(o => [o.identity.operation.key, o.proofs.map(p => p.attempts)])
      const discovered = ledger.recordSourceSpelling({
        origin: ORIGIN,
        method: c.method,
        path: c.discovered,
      })
      assert.equal(discovered.kind, 'recorded')
      const [key] = rows()[0] ?? assert.fail('the operation was discovered')
      assert.deepEqual(rows(), [[key, []]])

      const { operation } = factLog.recordExchange({
        ...{ exchangeId: 'ex-1', origin: ORIGIN, method: c.method, status: 200, actor: 'mia' },
        ...{ pathAndQuery: c.pathAndQuery, rawRequestBody: c.rawRequestBody },
        requestHeaders: c.requestHeaders,
      })
      const outcome: ProofScriptOutcome = {
        ...{ confirmed: false, oracle: 'intra_tenant_rbac', round: 1 },
        ...{ failedStage: 'kernel_prove', reasonCode: 'no_diff' },
        ...{ probeMethod: c.method, pathTemplate: operation.operationKey.replace(/^\S+ /, '') },
      }
      const bump = () => {}
      recordProveVerdict({ ledger, factLog, servedIdParamsOf: () => [], bump }, outcome, 'ex-1')
      assert.deepEqual(rows(), [[key, [1]]], 'no second row beside the discovered one')
    })
})
