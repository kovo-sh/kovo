/**
 * A `$ref` JSON pointer may pass through an array index (`#/paths/~1a/get/parameters/0`, RFC 6901 section 4), which
 * bundlers emit when they deduplicate a repeated parameter or schema. The referenced declaration keeps its names.
 * Clean twin: a token that is not a canonical in-range index resolves to nothing and is counted as unresolved.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { declaredBodyFieldPaths } from '../src/server/discovery/graph/world-graph-openapi-body.ts'
import { readDeclaredSpecDocument } from '../src/server/discovery/graph/world-graph-openapi.ts'

/** `/copies` declares its one parameter and its body schema only through the two references. */
function readCopies(parameterRef: string, schemaRef: string) {
  const read = readDeclaredSpecDocument(
    {
      openapi: '3.0.3',
      paths: {
        '/items': {
          get: {
            parameters: [
              { name: 'cursor', in: 'query' },
              { name: 'workspace_id', in: 'query' },
            ],
          },
        },
        '/copies': {
          post: {
            parameters: [{ $ref: parameterRef }],
            requestBody: { content: { 'application/json': { schema: { $ref: schemaRef } } } },
          },
        },
      },
      components: {
        schemas: {
          Item: {
            allOf: [
              { type: 'object', properties: { title: { type: 'string' } } },
              { type: 'object', properties: { owner_id: { type: 'string' } } },
            ],
          },
        },
      },
    },
    { kind: 'single_document' },
  )
  const op = read.operations.find(candidate => candidate.rawPath === '/copies')
  assert.ok(op)
  return {
    params: op.params,
    bodyKeys: declaredBodyFieldPaths(op.bodies).map(slot => slot.name),
    unresolved: read.unresolvedPathRefs,
  }
}

const PARAMETERS = '#/paths/~1items/get/parameters'
const SCHEMAS = '#/components/schemas/Item/allOf'

describe('declared spec $ref pointers through an array index', () => {
  test('the referenced parameter and body schema keep their declared names', () => {
    for (const index of ['1', '%31']) {
      assert.deepEqual(readCopies(`${PARAMETERS}/${index}`, `${SCHEMAS}/${index}`), {
        params: [{ name: 'workspace_id', location: 'query' }],
        bodyKeys: ['owner_id'],
        unresolved: 0,
      })
    }
  })

  test('clean twin: a non-canonical or out-of-range token stays unresolved', () => {
    for (const token of ['length', '2', '01', '-1', '-', '+1', '1.0', '1e0', '', ' 1', 'at']) {
      assert.deepEqual(
        readCopies(`${PARAMETERS}/${token}`, `${SCHEMAS}/${token}`),
        { params: [], bodyKeys: [], unresolved: 2 },
        `token ${JSON.stringify(token)}`,
      )
    }
  })
})
