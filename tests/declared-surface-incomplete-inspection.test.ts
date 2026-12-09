// @isolated: swaps the process-global ComputePoolPort for a failing worker pool
/**
 * Declared-surface worker inspections fail typed, never empty (Rung 1, hermetic): a crashed untrusted-compute task is
 * an `incomplete` result carrying its reason (aborts still throw), the declared-spec ingestion records it as a
 * `phase0.inspection_incomplete` event and falls back to the tolerant textual scan, and a declared GraphQL SDL never
 * writes a synthetic `POST /graphql` endpoint.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  registerComputePoolPort,
  UntrustedComputeAbortedError,
} from '../src/server/core/ports/runtime-discovery.ts'
import {
  inspectHtmlInWorker,
  inspectJsonOrYamlInWorker,
} from '../src/server/discovery/providers/phase0/declared-surface.ts'
import { ingestDeclaredApiSurfaceAsync } from '../src/server/discovery/providers/phase0-recon.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

let failure: Error = new Error('worker crashed: heap limit')
registerComputePoolPort({ run: () => Promise.reject(failure) })

describe('declared-surface incomplete worker inspection', () => {
  it('returns a typed incomplete result instead of empty links / a null document', async () => {
    failure = new Error('worker crashed: heap limit')
    assert.deepEqual(await inspectHtmlInWorker('<a href="/x">x</a>', 'https://a.example.test'), {
      kind: 'incomplete',
      reason: 'worker crashed: heap limit',
    })
    assert.deepEqual(await inspectJsonOrYamlInWorker('{"a":1}'), {
      kind: 'incomplete',
      reason: 'worker crashed: heap limit',
    })
  })

  it('still propagates aborts', async () => {
    failure = new UntrustedComputeAbortedError('aborted')
    await assert.rejects(
      inspectHtmlInWorker('<p>', 'https://a.example.test'),
      UntrustedComputeAbortedError,
    )
    failure = new Error('late failure after abort')
    const ac = new AbortController()
    ac.abort()
    await assert.rejects(inspectJsonOrYamlInWorker('{}', ac.signal), /late failure after abort/)
  })

  it('records the incomplete spec pre-parse, ingests via the tolerant scan, and writes no synthetic /graphql', async t => {
    failure = new Error('worker crashed: heap limit')
    const origin = 'https://api.example.test'
    const { storage } = makeStore(t, 'kovo-declared-incomplete-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [origin] })
    storage.upsertProjectSpecRaw(run.projectId, {
      name: 'api.json',
      kind: 'openapi',
      origin,
      content: JSON.stringify({ openapi: '3.0.0', paths: { '/api/items/{id}': { delete: {} } } }),
    })
    storage.upsertProjectSpecRaw(run.projectId, {
      name: 'schema.graphql',
      kind: 'graphql',
      origin,
      content: 'type Query { status: String }',
    })

    const result = await ingestDeclaredApiSurfaceAsync({
      storage,
      runId,
      scopeRevision: run.scopeRevision,
      origin,
    })

    const incomplete = storage
      .eventsAfter(runId, 0, 200)
      .filter(event => event.kind === 'phase0.inspection_incomplete')
    // One incomplete pre-parse (the OpenAPI spec; the SDL is never worker-parsed), at its read-order index.
    assert.equal(incomplete.length, 1)
    const { path, ...detail } = incomplete[0]!.detail as Record<string, unknown>
    assert.deepEqual(detail, {
      origin,
      stage: 'declared_spec',
      reason: 'worker crashed: heap limit',
    })
    assert.match(String(path), /^spec\[[01]\]$/)
    assert.equal(result.specs, 1)
    assert.equal(result.graphqlCatalogs?.length, 1, 'SDL catalog stays advisory')
    const endpoints = storage
      .listEndpoints(runId, { origin })
      .map(e => `${e.method} ${e.pathTemplate}`)
    assert.ok(
      endpoints.some(e => e.startsWith('DELETE /api/items/')),
      endpoints.join(','),
    )
    assert.ok(!endpoints.includes('POST /graphql'), endpoints.join(','))
  })
})
