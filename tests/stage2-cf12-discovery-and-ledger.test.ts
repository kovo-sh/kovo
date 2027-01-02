/** A declared operation keeps every request-body key, however many it declares (<5s, unmocked). */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { readDeclaredSpecDocument } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { declaredBodyFieldPaths } from '../src/server/discovery/graph/world-graph-openapi-body.ts'

describe('declared request bodies are never truncated', () => {
  const names = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => `${prefix}${i}`)
  const schemaOf = (keys: readonly string[]) => ({
    type: 'object',
    properties: Object.fromEntries(keys.map(k => [k, { type: 'string' }])),
  })
  const keysOf = (schema: object) =>
    readDeclaredSpecDocument(
      {
        openapi: '3.0.0',
        paths: {
          '/items': { post: { requestBody: { content: { 'application/json': { schema } } } } },
        },
      },
      { kind: 'single_document' },
    ).operations.flatMap(op => declaredBodyFieldPaths(op.bodies).map(b => b.name))

  test('direct properties', () => {
    const keys = names('field', 37)
    assert.deepEqual(keysOf(schemaOf(keys)), keys)
  })

  test('properties merged across allOf, deduplicated in declaration order', () => {
    const own = names('own', 12)
    const base = names('base', 12)
    assert.deepEqual(
      keysOf({ ...schemaOf(own), allOf: [schemaOf(base), schemaOf([own[0]!, 'last'])] }),
      [...own, ...base, 'last'],
    )
  })
})
