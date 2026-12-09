/**
 * Lossless Phase-0 runtime fact hydration (Council 7, c7-lazy-program-graph).
 *
 * Proves the eager truncation cliffs are gone: the runtime OpenAPI / API dependency facts keep >120 rows and
 * resolve endpoints past the first 500-row page. (The Program-Graph sink-path and code-slice cases were deleted
 * with the Program-Graph crawlers.)
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'

import type { BrokerExchangeResult, Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

describe('Phase-0 lossless route hydration', () => {
  test('runtime OpenAPI facts keep >200 rows and API dependencies resolve endpoints past row 500', async (t) => {
    const ORIGIN = 'https://portal.example.invalid'
    const OPS = 220
    const { storage } = makeStore(t)
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const asset = run.candidates.find(c => run.approved.includes(c.id))!
    const worker = storage.makeWorker(run, 'threat_model', asset, 'Phase-0 Recon', 'Map runtime surface', { sourceOrigins: [ORIGIN] })

    // 620 stored endpoints; the dependency endpoints have the lowest risk, so they sort past the first 500-row page.
    for (let i = 0; i < 618; i += 1) {
      storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'GET', pathTemplate: `/seed/e${i}`, source: 'spa_crawl', riskScore: 90 })
    }
    const producer = storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'POST', pathTemplate: '/zz/producer', source: 'spa_crawl', riskScore: 0 })
    const consumer = storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'GET', pathTemplate: '/zz/consumer/:id', source: 'spa_crawl', riskScore: 0 })
    storage.recordApiDependency({ runId, producerEndpointId: producer.id, consumerEndpointId: consumer.id, resourceKey: 'itemId' })

    const openApi = JSON.stringify({
      openapi: '3.0.3',
      security: [{ bearerAuth: [] }],
      paths: Object.fromEntries(Array.from({ length: OPS }, (_, i) => [`/api/v1/items${i}`, { get: { operationId: `listItems${i}`, responses: { 200: { description: 'ok' } } } }])),
    })
    const exchange = (method: string, pathAndQuery: string, status: number, mediaType: string, body: string): BrokerExchangeResult => ({
      origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method, pathAndQuery, reqHeaders: {}, status,
      respHeaders: { 'content-type': mediaType }, setCookies: [], mediaType, body, bodyPreview: body.slice(0, 256),
      bodyBytes: Buffer.byteLength(body, 'utf8'), bodyTruncated: false, bodySha256: '0'.repeat(64), durationMs: 1, personaHandle: null,
      observation: { origin: ORIGIN, finalOrigin: ORIGIN, status, headers: { 'content-type': mediaType }, setCookies: [], bodyPreview: body.slice(0, 256), bodyBytes: Buffer.byteLength(body, 'utf8') },
    } as unknown as BrokerExchangeResult)
    const broker = {
      async executeHttp(req: { method?: string; pathAndQuery: string }): Promise<BrokerExchangeResult> {
        const method = (req.method ?? 'GET').toUpperCase()
        if (req.pathAndQuery === '/') return exchange(method, '/', 200, 'text/html', '<html><body>portal</body></html>')
        return exchange(method, req.pathAndQuery, 404, 'text/plain', 'not found')
      },
    } as unknown as RequestBroker
    // The declared API reference is the OpenAPI source (Phase 0 no longer guesses `/openapi.json` on the wire).
    storage.importProjectSpec({
      requestId: randomUUID(), projectId: run.projectId, name: 'portal.json', kind: 'openapi', origin: ORIGIN, content: openApi,
    })
    const grant = { canRead: () => true, canWrite: () => true, personas: new Map() } as unknown as Grant

    const recon = await runPhase0Recon({
      storage, runId, scopeRevision: run.scopeRevision, tier: 2, origins: [ORIGIN], budgetRequests: 600,
      broker, grant, signal: new AbortController().signal, assignmentId: worker.id,
    })
    assert.ok((recon.runtimeOpenApiOperations?.length ?? 0) >= OPS, `runtime OpenAPI ops=${recon.runtimeOpenApiOperations?.length}`)

    const facts = storage.listFacts(runId, { includeTainted: false, limit: 1000 })
    const factData = (subkind: string) => facts.filter(f => f.data?.subkind === subkind).map(f => f.data as Record<string, unknown>)
    const opRows = factData('runtime_openapi_catalog').flatMap(d => (Array.isArray(d.openApiOperations) ? d.openApiOperations : []))
    assert.ok(opRows.length >= OPS, `OpenAPI fact keeps every operation (no 120 cap): ${opRows.length}`)
    const deps = factData('runtime_api_dependencies').flatMap(d => (Array.isArray(d.apiDependencies) ? d.apiDependencies : [])) as Array<{ producer?: string }>
    assert.ok(deps.some(dep => dep.producer === 'POST /zz/producer'), 'dependency endpoints past the first 500 rows are resolved')
  })
})
