/**
 * Tool & transcript ingestion ceilings: the durable transcript keeps 64 KB strings, the swarm's per-tool-result byte
 * budget is the registered window-scaled bound, and the wire catalog evicts by richness instead of refusing later
 * routes.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  resolveToolOutputMaxBytes,
  TOOL_OUTPUT_BUDGET_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { MAX_TRANSCRIPT_STRING_CHARS } from '../src/server/engine/live-transcript-writer.ts'
import { resolveSwarmContextBudget } from '../src/server/engine/swarm-worker.ts'
import {
  buildRedactedBodySkeleton,
  WireTemplateCatalog,
} from '../src/server/engine/wire-template-catalog.ts'

test('durable transcript keeps 64 KB strings; swarm tool results use the registered window-scaled budget', () => {
  assert.equal(MAX_TRANSCRIPT_STRING_CHARS, 64_000)
  for (const effectiveContextWindow of [32_000, 128_000, 1_000_000]) {
    const budget = resolveSwarmContextBudget({ effectiveContextWindow, maxOutputTokens: 4_096 })
    assert.equal(budget.toolResultBytes, resolveToolOutputMaxBytes(effectiveContextWindow))
    assert.ok(budget.toolResultBytes >= TOOL_OUTPUT_BUDGET_BOUNDS.minBytes)
    assert.ok(budget.toolResultBytes <= TOOL_OUTPUT_BUDGET_BOUNDS.hardMaxBytes)
  }
})

test('wire catalog evicts by richness/distinctness instead of refusing later routes', () => {
  const origin = 'https://app.example.test'
  const catalog = new WireTemplateCatalog({ maxExemplars: 16 })
  for (let i = 0; i < 16; i += 1) {
    assert.ok(
      catalog.record({
        origin,
        method: 'GET',
        path: '/api/items',
        responseStatus: 200,
        personaLabel: `p${i}`,
      }),
    )
  }
  const fresh = catalog.record({
    origin,
    method: 'POST',
    path: '/api/orders',
    responseStatus: 201,
    requestBody: '{"sku":"a"}',
    requestHeaders: { 'content-type': 'application/json' },
    personaLabel: 'p0',
  })
  assert.ok(fresh, 'a new route displaces a redundant exemplar instead of being dropped')
  assert.equal(catalog.size, 16)
  assert.ok(catalog.list({ method: 'POST' }).length === 1)
  assert.deepEqual([catalog.stats().evicted, catalog.stats().rejected], [1, 0])

  const distinct = new WireTemplateCatalog({ maxExemplars: 16 })
  for (let i = 0; i < 16; i += 1)
    distinct.record({
      origin,
      method: 'GET',
      path: `/api/r${i}`,
      responseStatus: 200,
      personaLabel: 'p0',
    })
  const poorer = distinct.record({
    origin,
    method: 'GET',
    path: '/api/r3',
    responseStatus: 404,
    personaLabel: 'p1',
  })
  assert.equal(poorer, null, 'a less distinct newcomer never displaces a sole route exemplar')
  assert.deepEqual([distinct.stats().evicted, distinct.stats().rejected, distinct.size], [0, 1, 16])
})

test('wire catalog GraphQL query skeleton keeps up to 4,096 chars', () => {
  const query = `query Big { ${'field '.repeat(1000)}}`
  const sk = buildRedactedBodySkeleton(JSON.stringify({ query }), '/graphql', {
    contentType: 'application/json',
  })
  assert.equal(sk?.kind, 'graphql')
  assert.equal(sk?.graphqlQuery?.length, 4_096)
})
