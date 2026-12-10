/**
 * `verify_finding` role-premise lookup keys on the operation the replayed attacker probe decodes to on the wire: a
 * GraphQL probe carries its `#gql:<kind>:<field>` operation id on every mount path (`/metadata`, `/api/graphql`,
 * `/v1/gql`), so a mount-agnostic `POST /graphql#gql:` policy premise binds it even when the replay's template key is a
 * bare `METHOD /path`. Non-GraphQL bodies stay bare REST keys; rounds that disagree keep the template key (fail-closed).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { replayedProbeOperationKey } from '../src/server/verify/compiler/probe-operation-key.ts'
import type { WitnessReplayRound } from '../src/server/verify/compiler/trace-witness-plan.ts'

const MUTATION = 'mutation UpdateWorkspace { updateWorkspace(data: {}) { id } }'

function roundWith(path: string, body: string | null, round = 0): WitnessReplayRound {
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: `probe_${round}`,
    origin: 'http://app.test',
    method: 'POST',
    pathAndQuery: path,
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: body,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"data":{"updateWorkspace":{"id":"w1"}}}',
    actor: 'member',
  })
  return {
    round,
    factLog,
    mintLedger: [],
    victimCanary: 'canary',
    mutationCanary: null,
    arms: { attacker_probe: `probe_${round}` },
    hops: [],
    capabilities: [],
    reboundEntityIds: 0,
  }
}

const gqlBody = JSON.stringify({ operationName: 'UpdateWorkspace', query: MUTATION, variables: {} })

test('replayed GraphQL probe carries #gql: operation id on every mount path', () => {
  for (const mount of ['/metadata', '/graphql', '/api/graphql', '/v1/gql']) {
    const key = replayedProbeOperationKey({
      operationKey: `POST ${mount}`,
      rounds: [roundWith(mount, gqlBody, 0), roundWith(mount, gqlBody, 1)],
    })
    assert.equal(key, `POST ${mount}#gql:mutation:updateWorkspace`, mount)
  }
})

test('non-GraphQL JSON probe bodies keep their bare REST operation key', () => {
  const body = JSON.stringify({ displayName: 'Acme', data: { query: 'not a document' } })
  const key = replayedProbeOperationKey({
    operationKey: 'POST /metadata',
    rounds: [roundWith('/api/workspaces/:id', body)],
  })
  assert.equal(key, 'POST /api/workspaces/:id')
  const plain = replayedProbeOperationKey({
    operationKey: 'POST /metadata',
    rounds: [roundWith('/metadata', JSON.stringify({ name: 'x' }))],
  })
  assert.equal(plain, 'POST /metadata')
})

test('rounds decoding to different operations or lacking a probe keep the template key (fail-closed)', () => {
  const other = JSON.stringify({ query: 'mutation { deleteWorkspace { id } }' })
  const split = replayedProbeOperationKey({
    operationKey: 'POST /metadata',
    rounds: [roundWith('/metadata', gqlBody, 0), roundWith('/metadata', other, 1)],
  })
  assert.equal(split, 'POST /metadata')
  const none = { ...roundWith('/metadata', gqlBody), arms: {} }
  assert.equal(
    replayedProbeOperationKey({ operationKey: 'POST /metadata', rounds: [none] }),
    'POST /metadata',
  )
})
