/**
 * Served OpenAPI feedback over the REAL route ledger (Rung 1, hermetic, `$0`): a served spec's `paramSlots` are
 * published whoever saw the route first, and a body Phase-0 already published is never folded again.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { planeOpenapiRoutesOf } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { discoveredOps } from './helpers/route-coverage.ts'

const TARGET = 'http://app-a.test'

function harness(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'served-spec-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const exchangesDir = join(root, 'exchanges')
  const plane = join(root, 'shared')
  mkdirSync(exchangesDir, { recursive: true })
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true }],
    onAnomaly: () => {},
  })
  let seq = 0
  const servedSpec = (path: string, body: string) => {
    const stem = `r${(seq += 1)}-e1`
    const bodyDigest = createHash('sha256').update(body).digest('hex')
    writeFileSync(join(exchangesDir, `${stem}.body`), body)
    ledger.foldServedSpecs({
      exchanges: [
        {
          ...{ exchangeId: stem, persona: 'alice', method: 'GET', path, status: 200 },
          ...{ bytes: body.length, preview: '', bodyDigest, foreignCanaryHits: [] },
          archive: {
            origin: TARGET,
            artifact: `/kovo-scratch/exchanges/${stem}.body`,
            meta: `/kovo-scratch/exchanges/${stem}.meta.json`,
            ...{ contentType: 'application/json', bodyBytes: body.length, bodyDigest },
            bodyTruncated: false,
          },
        },
      ],
      ...{ exchangesDir, plane },
    })
  }
  const published = () =>
    planeOpenapiRoutesOf(plane).map(r => [`${r.method} ${r.pathTemplate}`, r.paramSlots])
  return { ledger, plane, servedSpec, published }
}

const specOf = (title: string, paths: Record<string, unknown>): string =>
  JSON.stringify({ openapi: '3.0.3', info: { title, version: '1' }, paths })

const writeOp = (field: string) => ({
  requestBody: {
    content: {
      'application/json': {
        schema: { type: 'object', properties: { [field]: { type: 'string' } } },
      },
    },
  },
})

test('a served spec publishes paramSlots after wire_index and source sightings, once per route', t => {
  const { ledger, plane, servedSpec, published } = harness(t)
  mkdirSync(plane, { recursive: true })
  const wireIndexFile = join(plane, 'wire-index.jsonl')
  const frame = { method: 'GET', url: `${TARGET}/reports`, status: 200, visit: 'v1', line: 1 }
  writeFileSync(wireIndexFile, `${JSON.stringify({ ...frame, persona: 'alice' })}\n`)
  ledger.foldWireIndex(wireIndexFile)
  ledger.declareSource([{ method: 'PUT', pathTemplate: '/notes' }])
  ledger.seedDeclaredRoutes([{ method: 'POST', pathTemplate: '/declared' }])
  assert.deepEqual(discoveredOps(ledger), ['GET /reports', 'PUT /notes', 'POST /declared'])
  const query = { parameters: [{ name: 'from', in: 'query', schema: { type: 'string' } }] }
  const paths = {
    '/reports': { get: query },
    '/notes': { put: writeOp('body') },
    '/declared': { post: writeOp('x') },
  }
  servedSpec('/openapi.json', specOf('app-a', paths))
  const once = [
    ['GET /reports', [{ name: 'from', location: 'query' }]],
    ['PUT /notes', [{ name: 'body', location: 'body' }]],
  ]
  assert.deepEqual(published(), once, 'a declared row is already published')
  servedSpec('/v3/api-docs', specOf('app-a again', paths))
  assert.deepEqual(published(), once, 'a served row is published once')
})

test('a body Phase-0 already published adds no rows; another document of the target does', t => {
  const { ledger, servedSpec, published } = harness(t)
  const first = specOf('public', { '/items': { get: {} } })
  ledger.seedServedSpecDocuments([
    { bodyDigest: createHash('sha256').update(first).digest('hex'), mount: '' },
  ])
  servedSpec('/openapi.json', first)
  assert.deepEqual(discoveredOps(ledger), [])
  servedSpec('/v3/api-docs', specOf('internal', { '/audit': { delete: {} } }))
  assert.deepEqual(
    published().map(([op]) => op),
    ['DELETE /audit'],
  )
})
