/**
 * @kernel C-BIND-2F-FACT-GRAPH: `graph.interveningMutations` admits exactly the mutations the C47 window rule
 * (`mutationMayHaveCommitted`) says may have committed. A partial-commit `5xx`, an unknown status and a GraphQL mutation
 * denied on a sibling field while its own field returned data stay inside the window. The intra-tenant RBAC
 * `server_page_gate` premise therefore rejects a role grant that committed and then returned 500. Clean twins: no mutation
 * confirms, and a cleanly refused (`4xx`) grant stays outside the window and still confirms. The readback window
 * (`findInterveningMutationId`) reads the same admission without re-filtering by outcome, and a `2xx` typed error the
 * codec did not refuse (outcome `error`) stays in the window as the pre-fix builder kept it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/index.ts'
import { mutationMayHaveCommitted } from '../src/server/kernel/support/tenancy-window-soundness.ts'

const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=window-unit-owner' }
test('@kernel fact graph: interveningMutations admission equals mutationMayHaveCommitted', () => {
  const put = (exchangeId: string, seq: number, status: number | null, responseJson: unknown) => ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'PUT',
    pathAndQuery: '/api/members/u_member3',
    actorPersona: 'org-a:owner',
    requestHeaders: OWNER_HDR,
    requestJson: { role: 'owner' },
    status,
    responseJson,
  })
  const gql = {
    exchangeId: 'gql_partial',
    seq: 9,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    actorPersona: 'org-a:owner',
    requestHeaders: { ...OWNER_HDR, 'content-type': 'application/json' },
    requestJson: {
      query: 'mutation { setRole(id: "u_member3", role: OWNER) { id role } audit { id } }',
    },
    status: 200,
    responseJson: {
      data: { setRole: { id: 'u_member3', role: 'OWNER' }, audit: null },
      errors: [{ message: 'denied', path: ['audit'], extensions: { code: 'FORBIDDEN' } }],
    },
  }
  const rpcBody = { jsonrpc: '2.0', id: 1, method: 'members.setRole', params: { role: 'owner' } }
  const rpcErr = (code: number) => ({ jsonrpc: '2.0', id: 1, error: { code, message: 'failed' } })
  const graph = buildEvidenceFactGraph({
    exchanges: [
      put('s500', 1, 500, { error: 'internal error' }),
      put('s503', 2, 503, null),
      put('snull', 3, null, null),
      put('s202', 4, 202, { queued: true }),
      put('s200', 5, 200, { id: 'u_member3', role: 'owner' }),
      put('s403', 6, 403, { error: 'forbidden' }),
      put('s404', 7, 404, { error: 'not found' }),
      put('s422', 8, 422, { error: 'invalid' }),
      gql,
      {
        ...gql,
        exchangeId: 'rpc_32003',
        seq: 10,
        pathAndQuery: '/rpc',
        requestJson: rpcBody,
        responseJson: rpcErr(-32003),
      },
      {
        ...gql,
        exchangeId: 'rpc_403',
        seq: 11,
        pathAndQuery: '/rpc',
        requestJson: rpcBody,
        responseJson: rpcErr(403),
      },
    ],
  })
  const admitted = new Set(graph.interveningMutations.map(m => m.exchangeId))
  for (const f of graph.exchanges) {
    const expected = !f.isReadOperation && mutationMayHaveCommitted(f)
    assert.equal(admitted.has(f.exchangeId), expected, f.exchangeId)
  }
  for (const id of ['s500', 's503', 'snull', 's202', 's200', 'gql_partial', 'rpc_32003'])
    assert.ok(admitted.has(id), `${id} may have committed`)
  for (const id of ['s403', 's404', 's422', 'rpc_403'])
    assert.ok(!admitted.has(id), `${id} cleanly refused`)
})
