/**
 * Surface operation parity: a prove verdict lands on the very operation row the hop tap sighted.
 *   (a) a live `Next-Action` attempt lands on its own `#next-action:<id>` row, never on a bare page POST;
 *   (b) distinct GraphQL operations on one URL keep distinct `#gql:<op>` rows; a plain REST POST keeps its bare key.
 * Real `RunSurfaceAdapter`, hop tap and verdict recorder over a real `HostFactLog` stamp; < 5s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  recordProveVerdict,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { servedIdParamsReader } from '../src/server/engine/coding-swarm/served-id-params.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { splitOperationSuffix } from '../src/server/protocol/operation-key.ts'
import { tappedHop } from './helpers/route-hops.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ACTION_ID = '7f'.repeat(20)
const LIVE_PAGE = '/environments/env1/settings'

/** Send one POST as the prove round would: recorded, tapped, then judged. Returns `op sent=<n> proofs=<n>` rows. */
function harness() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: ORIGIN,
    ledger,
    counter: () => {},
    personas: [],
    onAnomaly: () => {},
  })
  const factLog = new HostFactLog()
  const prove = (id: string, path: string, headers: Record<string, string>, body: string) => {
    factLog.recordExchange({
      exchangeId: id,
      actor: 'anonymous',
      url: `${ORIGIN}${path}`,
      pathAndQuery: path,
      origin: ORIGIN,
      method: 'POST',
      status: 403,
      requestHeaders: headers,
      responseHeaders: {},
      rawRequestBody: body,
      rawResponseBody: '{}',
    })
    const { operationKey } = factLog.getExchange(id)!.operation
    adapter.recordHop(
      tappedHop({
        exchangeId: id,
        persona: 'anonymous',
        method: 'POST',
        url: `${ORIGIN}${path}`,
        status: 403,
        operationKey,
      }),
    )
    recordProveVerdict(
      { ledger, factLog, servedIdParamsOf: servedIdParamsReader(factLog), bump: () => {} },
      {
        confirmed: false,
        oracle: 'cross_tenant_write',
        round: 1,
        failedStage: 'kernel_prove',
        reasonCode: 'probe_not_2xx',
        decisive: {
          probe: {
            probeMethod: 'POST',
            dispatch: '',
            wireRoute: path,
            probeAnchor: 'tagged',
            persona: 'anonymous',
            protocolOp: splitOperationSuffix(operationKey).opId,
            accessDecision: 'observed',
          },
        },
      },
      id,
    )
  }
  const rows = () =>
    adapter
      .coverage()
      .operations.map(o => `${o.op} sent=${o.authEvidence.length} proofs=${o.proofs.length}`)
  return { prove, rows }
}

describe('surface operation parity', () => {
  it('(a) a Next-Action attempt and its hop share one #next-action row', () => {
    const { prove, rows } = harness()
    const headers = { 'Next-Action': ACTION_ID.toUpperCase(), 'content-type': 'text/plain' }
    prove('ex-1', LIVE_PAGE, headers, '[]')
    assert.deepEqual(rows(), [`POST ${LIVE_PAGE}#next-action:${ACTION_ID} sent=1 proofs=1`])
  })

  it('(b) distinct GraphQL operations on one URL keep distinct rows; REST keeps its bare key', () => {
    const { prove, rows } = harness()
    const json = { 'content-type': 'application/json' }
    const gql = (id: string, query: string) =>
      prove(id, '/graphql', json, JSON.stringify({ query }))
    gql('ex-del', 'mutation { deleteItem(id: 1) { id } }')
    gql('ex-ren', 'mutation { renameItem(id: 1, name: "x") { id } }')
    prove('ex-rest', '/api/v1/items', json, '{"name":"x"}')
    assert.deepEqual(rows(), [
      'POST /graphql#gql:mutation:deleteItem sent=1 proofs=1',
      'POST /graphql#gql:mutation:renameItem sent=1 proofs=1',
      'POST /api/v1/items sent=1 proofs=1',
    ])
  })
})
