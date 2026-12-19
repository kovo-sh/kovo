/**
 * Declared-surface body param location (P1 candidate 12, proof-carrying, hermetic, < 5s): an OpenAPI 3 operation whose
 * `requestBody.content` declares ONLY `application/x-www-form-urlencoded` must persist its body keys as `form`
 * `endpoint_params`, not `json` — otherwise replays send a JSON body the form handler rejects (415/400 no-signal).
 * Clean twin: an `application/json` operation keeps `json`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { extractRuntimeSpecRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { ingestDeclaredSurface } from '../src/server/discovery/providers/phase0/declared-surface.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:41999'

const SPEC = JSON.stringify({
  openapi: '3.0.0',
  info: { title: 'declared-form-body', version: '1' },
  paths: {
    '/oauth/token': {
      post: {
        requestBody: {
          content: {
            'application/x-www-form-urlencoded': {
              schema: {
                type: 'object',
                properties: { grant_type: { type: 'string' }, client_id: { type: 'string' } },
              },
            },
          },
        },
        responses: { '200': { description: 'ok' } },
      },
    },
    '/api/notes': {
      post: {
        requestBody: {
          content: {
            'application/json': {
              schema: { type: 'object', properties: { title: { type: 'string' } } },
            },
          },
        },
        responses: { '201': { description: 'created' } },
      },
    },
  },
})

test('declared form-urlencoded request body keys persist as form params; JSON twin stays json', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-declared-form-'))
  const storage = new Store(dataDir)
  try {
    const { runId } = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [ORIGIN],
      tier: 2,
    })
    const run = storage.run(runId)
    storage.upsertProjectSpecRaw(run.projectId, {
      name: 'declared.json',
      kind: 'openapi',
      content: SPEC,
    })
    const summary = await ingestDeclaredSurface({
      storage,
      runId,
      scopeRevision: run.scopeRevision,
      origins: [ORIGIN],
      reposDir: undefined,
      staticSnapshot: undefined,
      signal: new AbortController().signal,
    })
    assert.equal(summary.unparsedSpecs, 0)
    const endpoints = storage.listEndpoints(runId)
    const locationsFor = (path: string): Record<string, string> => {
      const ep = endpoints.find(e => e.pathTemplate === path && e.method === 'POST')
      assert.ok(ep, `endpoint ${path}`)
      return Object.fromEntries(
        storage.listEndpointParams(runId, ep.id).map(p => [p.name, p.location]),
      )
    }
    // clean twin: application/json body keys are json
    assert.deepEqual(locationsFor('/api/notes'), { title: 'json' })
    // form-only body keys must be form
    assert.deepEqual(locationsFor('/oauth/token'), { grant_type: 'form', client_id: 'form' })
  } finally {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('route IR keeps the declared body media location (form / xml / Swagger 2 consumes) through code-routes', () => {
  const doc = {
    swagger: '2.0',
    consumes: ['application/json'],
    paths: {
      '/session': {
        post: {
          consumes: ['application/x-www-form-urlencoded'],
          parameters: [{ name: 'username', in: 'formData' }],
        },
      },
      '/import': {
        post: {
          consumes: ['application/xml'],
          parameters: [{ in: 'body', name: 'b', schema: { properties: { item: {} } } }],
        },
      },
      '/notes': {
        post: { parameters: [{ in: 'body', name: 'b', schema: { properties: { title: {} } } }] },
      },
    },
  }
  const delta = extractRuntimeSpecRoutesDelta(
    ORIGIN,
    { path: 'runtime-spec/openapi.json', content: JSON.stringify(doc) },
    new AbortController().signal,
  )
  const located = delta.params.map(p => `${p.routeTemplate} ${p.name}:${p.location}`).sort()
  assert.deepEqual(located, ['/import item:xml', '/notes title:json', '/session username:form'])
})

test('an origin-less reference whose default server names one target origin attaches there only', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-declared-server-origin-'))
  const storage = new Store(dataDir)
  const other = 'http://127.0.0.1:41998'
  try {
    const { runId } = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [ORIGIN, other],
      tier: 2,
    })
    const run = storage.run(runId)
    const named = { ...JSON.parse(SPEC), servers: [{ url: `${ORIGIN}/v1` }] }
    // clean twin: a server URL naming a non-target host keeps the attach-to-every-target behaviour
    const foreign = {
      openapi: '3.0.0',
      servers: [{ url: 'https://elsewhere.invalid/v2' }],
      paths: { '/ping': { get: {} } },
    }
    storage.upsertProjectSpecRaw(run.projectId, {
      name: 'named.json',
      kind: 'openapi',
      content: JSON.stringify(named),
    })
    storage.upsertProjectSpecRaw(run.projectId, {
      name: 'foreign.json',
      kind: 'openapi',
      content: JSON.stringify(foreign),
    })
    const summary = await ingestDeclaredSurface({
      storage,
      runId,
      scopeRevision: run.scopeRevision,
      origins: [ORIGIN, other],
      reposDir: undefined,
      staticSnapshot: undefined,
      signal: new AbortController().signal,
    })
    const rows = (origin: string): string[] =>
      storage
        .listEndpoints(runId)
        .filter(e => e.origin === origin)
        .map(e => `${e.method} ${e.pathTemplate}`)
        .sort()
    assert.deepEqual(rows(ORIGIN), ['GET /v2/ping', 'POST /v1/api/notes', 'POST /v1/oauth/token'])
    assert.deepEqual(rows(other), ['GET /v2/ping'])
    assert.deepEqual(summary.endpointsByOrigin, { [ORIGIN]: 3, [other]: 1 })
  } finally {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
})
