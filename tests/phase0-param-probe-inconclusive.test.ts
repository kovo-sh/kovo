/**
 * Phase-0 param discovery only concludes on a clean, definitive differential: a transport error,
 * timeout, or failed baseline is never negative evidence, so inferred params survive for retry.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'

import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type {
  Phase0OriginCtx,
  Phase0RunCtx,
} from '../src/server/discovery/providers/phase0/context.ts'
import { phase0OriginParamDiscovery } from '../src/server/discovery/providers/phase0/stages/origin-params.ts'

const ORIGIN = 'http://127.0.0.1:9'
const INFERRED = {
  name: 'sortKey',
  location: 'query',
  source: 'inferred_bundle',
  inferredType: 'string',
  isCsrf: false,
  isObjectId: false,
}

type Respond = (req: BrokerHttpRequest, call: number) => string

function exchange(body: string): BrokerExchangeResult {
  const sha = createHash('sha256').update(body).digest('hex')
  const fields = { status: 200, body, bodyPreview: body, bodySha256: sha, bodyBytes: body.length }
  return { ...fields, mediaType: 'application/json' } as unknown as BrokerExchangeResult
}

function harness(respond: Respond) {
  const deleted: string[] = []
  const upserts: Array<{ name: string; source: string }> = []
  const sensitivity = { checked: 0, passed: 0, dropped: 0 }
  let call = 0
  const broker = {
    executeHttp: async (req: BrokerHttpRequest) => exchange(respond(req, call++)),
  } as unknown as RequestBroker
  const grant = { tier: 1, canRead: () => true, audit: () => undefined } as unknown as Grant
  const storage = {
    listEndpointParams: () => [INFERRED],
    upsertEndpointParam: (row: { name: string; source: string }) =>
      upserts.push({ name: row.name, source: row.source }),
    upsertEndpoint: () => undefined,
  }
  const run = {
    host: {
      PARAM_DISCOVERY_ACTIVE_CAP: 4,
      STATIC_ASSET_RE: /\.css$/,
      capParamProbeNames: (names: string[]) => names,
      deleteDeadInferredParam: (_s: unknown, _r: string, _e: string, p: { name: string }) =>
        deleted.push(p.name),
    },
    signal: new AbortController().signal,
    storage,
    runId: 'run-param-probe',
    perOriginCap: 100,
    grant,
    params: {},
    broker,
    paramSensitivity: sensitivity,
    dynamicParams: new Set<string>(),
    scopeRevision: 1,
    requestsUsed: 0,
    paramsDiscovered: 0,
  } as unknown as Phase0RunCtx
  const ep = {
    id: 'ep-1',
    method: 'GET',
    pathTemplate: '/api/items',
    source: 'crawl',
    riskScore: 10,
  }
  const oc = {
    origin: ORIGIN,
    originUsed: 0,
    originHalted: false,
    paramEvidence: new Map(),
    readPaged: () => [ep],
    noteDiscoveryResponse: () => undefined,
  } as unknown as Phase0OriginCtx
  return { run, oc, deleted, upserts, sensitivity }
}

const carriesParam = (req: BrokerHttpRequest) => req.pathAndQuery.includes('sortKey=')

describe('phase0 param discovery: inconclusive probes are not negative evidence', () => {
  it('preserves the inferred param when every probe request times out', async () => {
    const h = harness(() => {
      throw new Error('ETIMEDOUT')
    })
    await phase0OriginParamDiscovery(h.run, h.oc)
    assert.deepEqual(h.deleted, [])
    assert.deepEqual(h.sensitivity, { checked: 0, passed: 0, dropped: 0 })
    assert.equal(
      h.upserts.some(u => u.source.includes(':sensitive')),
      false,
    )
  })

  it('preserves the inferred param when only the candidate chunk hits a transport error', async () => {
    const h = harness(req => {
      if (carriesParam(req)) throw new Error('socket hang up')
      return '{"items":[]}'
    })
    await phase0OriginParamDiscovery(h.run, h.oc)
    assert.deepEqual(h.deleted, [])
    assert.equal(h.sensitivity.checked, 0)
  })

  it('still prunes a dead inferred param on a clean definitive probe', async () => {
    const h = harness(() => '{"items":[]}')
    await phase0OriginParamDiscovery(h.run, h.oc)
    assert.deepEqual(h.deleted, ['sortKey'])
    assert.deepEqual(h.sensitivity, { checked: 1, passed: 0, dropped: 1 })
  })

  it('upgrades a param the target demonstrably reads on a clean probe', async () => {
    const h = harness(req => (carriesParam(req) ? '{"items":[1,2,3]}' : '{"items":[]}'))
    await phase0OriginParamDiscovery(h.run, h.oc)
    assert.deepEqual(h.deleted, [])
    assert.deepEqual(h.upserts, [{ name: 'sortKey', source: 'inferred_bundle:sensitive' }])
    assert.deepEqual(h.sensitivity, { checked: 1, passed: 1, dropped: 0 })
  })
})
