/**
 * Producer/consumer parity contract for declared OpenAPI / Swagger parameters (proof for bug-hunt P1 candidate 13).
 *
 * The SAME document must persist the SAME `(method, path, name, location)` param set whether it arrives as a project
 * spec (`ingestDeclaredSurface`) or is served by the origin at runtime (`extractRuntimeSpecRoutesDelta` ->
 * `persistRuntimeSpecSurface`). The clean twin (path + query + JSON body only) agrees on both paths; the Swagger 2
 * document with `in: formData` and `in: header` parameters exposes whether the route-IR projection drops them.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { extractRuntimeSpecRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { persistRuntimeSpecSurface } from '../src/server/discovery/providers/index.ts'
import { ingestDeclaredSurface } from '../src/server/discovery/providers/phase0/declared-surface.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:9'

function readGrant(runId: string): Grant {
  return {
    runId,
    scopeRevision: 1,
    tier: 1,
    allowLocalLab: true,
    origin: ORIGIN,
    maxRpsPerOrigin: 1000,
    canRead: (o: string) => o === ORIGIN,
    canWrite: () => false,
    canUseAuth: () => false,
    audit: () => undefined,
  } as unknown as Grant
}

/** Sorted `METHOD /path name@location` keys of every persisted param of the run. */
function paramKeys(storage: Store, runId: string): string[] {
  const endpoints = new Map(
    storage.listEndpoints(runId).map(e => [e.id, `${e.method} ${e.pathTemplate}`]),
  )
  return storage
    .listEndpointParams(runId)
    .map(p => `${endpoints.get(p.endpointId) ?? '?'} ${p.name}@${p.location}`)
    .sort()
}

async function viaProjectSpec(t: TestContext, doc: unknown): Promise<string[]> {
  const { storage } = makeStore(t, 'declared-param-parity-spec-')
  const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 1 })
  storage.upsertProjectSpecRaw(setup.projectId, {
    name: 'swagger.json',
    kind: 'openapi',
    origin: null,
    content: JSON.stringify(doc),
  })
  const summary = await ingestDeclaredSurface({
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    origins: [ORIGIN],
    reposDir: undefined,
    staticSnapshot: undefined,
    signal: AbortSignal.timeout(4_000),
  })
  assert.equal(summary.unparsedSpecs, 0, 'the fixture parses as a declared spec')
  return paramKeys(storage, setup.runId)
}

async function viaRuntimeSpec(t: TestContext, doc: unknown): Promise<string[]> {
  const { storage } = makeStore(t, 'declared-param-parity-runtime-')
  const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 1 })
  const delta = extractRuntimeSpecRoutesDelta(
    ORIGIN,
    { path: 'swagger.json', content: JSON.stringify(doc) },
    AbortSignal.timeout(4_000),
  )
  persistRuntimeSpecSurface(
    {
      runId: setup.runId,
      grant: readGrant(setup.runId),
      storage,
      scopeRevision: setup.run.scopeRevision,
    },
    delta,
  )
  return paramKeys(storage, setup.runId)
}

const CLEAN_TWIN_DOC = {
  swagger: '2.0',
  info: { title: 'parity-clean-twin', version: '1' },
  paths: {
    '/tenants/{tenantId}/invoices': {
      get: {
        parameters: [
          { name: 'tenantId', in: 'path', required: true, type: 'string' },
          { name: 'page', in: 'query', type: 'integer' },
        ],
      },
    },
    '/invoices': {
      post: {
        parameters: [
          {
            name: 'payload',
            in: 'body',
            schema: { type: 'object', properties: { amount: { type: 'number' } } },
          },
        ],
      },
    },
  },
}

const FORM_AND_HEADER_DOC = {
  swagger: '2.0',
  info: { title: 'parity-form-header', version: '1' },
  paths: {
    '/login': {
      post: {
        consumes: ['application/x-www-form-urlencoded'],
        parameters: [
          { name: 'username', in: 'formData', type: 'string', required: true },
          { name: 'password', in: 'formData', type: 'string', required: true },
        ],
      },
    },
    '/tenants/{tenantId}/invoices': {
      get: {
        parameters: [
          { name: 'tenantId', in: 'path', required: true, type: 'string' },
          { name: 'X-Tenant-Id', in: 'header', required: true, type: 'string' },
        ],
      },
    },
  },
}

describe('declared spec param-location parity (project spec vs runtime-served spec)', () => {
  test('clean twin: path / query / body params persist identically on both ingest paths', async t => {
    const spec = await viaProjectSpec(t, CLEAN_TWIN_DOC)
    const runtime = await viaRuntimeSpec(t, CLEAN_TWIN_DOC)
    assert.ok(spec.length >= 3, `project-spec path persisted params: ${JSON.stringify(spec)}`)
    assert.deepEqual(runtime, spec)
  })

  test('Swagger 2 formData + header params persist identically on both ingest paths', async t => {
    const spec = await viaProjectSpec(t, FORM_AND_HEADER_DOC)
    assert.ok(
      spec.some(k => k.endsWith(' username@form')),
      `formData kept on spec path: ${JSON.stringify(spec)}`,
    )
    assert.ok(
      spec.some(k => k.endsWith(' X-Tenant-Id@header')),
      `header kept on spec path: ${JSON.stringify(spec)}`,
    )
    const runtime = await viaRuntimeSpec(t, FORM_AND_HEADER_DOC)
    assert.deepEqual(
      runtime,
      spec,
      'runtime-served spec must keep the same (name, location) param set',
    )
  })
})
