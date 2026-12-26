/**
 * Declared OpenAPI 3 documents whose `servers[0].url` uses server variables (`{var}`) must still mount every
 * declared path under the URL's path prefix: OpenAPI 3 requires each server variable to declare a `default`, so
 * substitution is deterministic. Clean twin: a non-templated server URL keeps its prefix.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  readDeclaredSpecDocument,
  placeDeclaredRoute,
} from '../src/server/discovery/graph/world-graph-openapi.ts'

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
    const [op] = readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations
    assert.equal(op?.routePath, '/api/v1/items/{id}')
  })

  test('templated path segment resolves through its declared default', () => {
    const doc = {
      openapi: '3.0.3',
      servers: [{ url: '/{basePath}', variables: { basePath: { default: 'api/v2' } } }],
      paths,
    }
    const [op] = readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations
    assert.equal(op?.routePath, '/api/v2/items/{id}')
  })

  test('clean twin: untemplated absolute server URL keeps its prefix', () => {
    const doc = { openapi: '3.0.3', servers: [{ url: 'https://prod.example.com/api/v1' }], paths }
    const [op] = readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations
    assert.equal(op?.routePath, '/api/v1/items/{id}')
  })
})

describe('path, operation and secondary servers', () => {
  const APP = 'https://app.example.com'
  const FILES = 'https://files.example.com'
  const routesOf = (doc: Record<string, unknown>, readable: readonly string[]) =>
    Object.fromEntries(
      readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations.map(op => [
        `${op.method} ${op.rawPath}`,
        placeDeclaredRoute(op, [APP], o => readable.includes(o)).routes.map(
          r => `${r.origin}${r.routePath}`,
        ),
      ]),
    )
  const doc = {
    openapi: '3.0.3',
    servers: [{ url: `${APP}/api` }, { url: '/beta' }],
    paths: {
      '/items': { get: {} },
      '/files': {
        servers: [{ url: `${FILES}/v1` }],
        get: {},
        put: {
          servers: [{ url: 'https://{h}.example.com/v2', variables: { h: { default: 'files' } } }],
        },
      },
    },
  }

  test('the innermost servers win and every in-scope server mounts the route', () => {
    assert.deepEqual(routesOf(doc, [APP, FILES]), {
      'GET /items': [`${APP}/api/items`, `${APP}/beta/items`],
      'GET /files': [`${FILES}/v1/files`],
      'PUT /files': [`${FILES}/v2/files`],
    })
  })

  test('clean twin: an out-of-scope origin gets no row; its default prefix rebinds to the target', () => {
    assert.deepEqual(routesOf(doc, [APP]), {
      'GET /items': [`${APP}/api/items`, `${APP}/beta/items`],
      'GET /files': [`${APP}/v1/files`],
      'PUT /files': [`${APP}/v2/files`],
    })
  })

  test('clean twin: an out-of-scope secondary server adds nothing beside an in-scope one', () => {
    const servers = [{ url: `${APP}/api` }, { url: 'https://outside.example.net/x' }]
    assert.deepEqual(
      routesOf({ openapi: '3.0.3', servers, paths: { '/items': { get: {} } } }, [APP]),
      {
        'GET /items': [`${APP}/api/items`],
      },
    )
  })
})
