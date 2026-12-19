/**
 * Declared OpenAPI 3 documents whose `servers[0].url` uses server variables (`{var}`) must still mount every
 * declared path under the URL's path prefix: OpenAPI 3 requires each server variable to declare a `default`, so
 * substitution is deterministic. Clean twin: a non-templated server URL keeps its prefix.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { declaredSpecDocumentOperations } from '../src/server/discovery/graph/world-graph-openapi.ts'

const paths = { '/items/{id}': { get: { parameters: [{ name: 'id', in: 'path' }] } } }

describe('declared OpenAPI server-variable base prefix', () => {
  test('templated host with defaults keeps the /api/v1 mount', () => {
    const doc = {
      openapi: '3.0.3',
      servers: [
        { url: 'https://{env}.example.com/api/v1', variables: { env: { default: 'prod' } } },
      ],
      paths,
    }
    const [op] = declaredSpecDocumentOperations(doc)
    assert.equal(op?.routePath, '/api/v1/items/{id}')
  })

  test('templated path segment resolves through its declared default', () => {
    const doc = {
      openapi: '3.0.3',
      servers: [{ url: '/{basePath}', variables: { basePath: { default: 'api/v2' } } }],
      paths,
    }
    const [op] = declaredSpecDocumentOperations(doc)
    assert.equal(op?.routePath, '/api/v2/items/{id}')
  })

  test('clean twin: untemplated absolute server URL keeps its prefix', () => {
    const doc = { openapi: '3.0.3', servers: [{ url: 'https://prod.example.com/api/v1' }], paths }
    const [op] = declaredSpecDocumentOperations(doc)
    assert.equal(op?.routePath, '/api/v1/items/{id}')
  })
})
