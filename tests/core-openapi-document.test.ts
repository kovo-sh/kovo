/**
 * Structural OpenAPI detection (C76 M12): an API spec is recognized by its parsed shape (`openapi`/`swagger` version
 * + `paths` object), never by its file name — `api/v1.yaml` is indexed, `swagger-ui-config.json` is not.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { isOpenApiDocument } from '../src/server/core/http/openapi-document.ts'
// Importing the facade binds the repo-sync host port the walk reads.
import '../src/server/remediation/github-repo-sync.ts'
import { walkClonedRepo } from '../src/server/remediation/github-repo-sync-walk.ts'

const V1_YAML = `openapi: 3.0.3
info:
  title: Fixture API
  version: 1.0.0
paths:
  /items:
    get:
      responses:
        '200':
          description: ok
`

const SWAGGER_UI_CONFIG = JSON.stringify({
  url: '/api/v1.yaml',
  deepLinking: true,
  layout: 'BaseLayout',
})

test('isOpenApiDocument requires a string or numeric version plus a paths object', () => {
  assert.equal(isOpenApiDocument({ openapi: '3.1.0', paths: {} }), true)
  assert.equal(isOpenApiDocument({ swagger: '2.0', paths: { '/a': {} } }), true)
  assert.equal(isOpenApiDocument({ openapi: '3.1.0' }), false)
  assert.equal(
    isOpenApiDocument({ openapi: 3, paths: {} }),
    true,
    'YAML 1.2 reads an unquoted `openapi: 3.0` as a number',
  )
  assert.equal(isOpenApiDocument({ openapi: '3.1.0', paths: [] }), false)
  assert.equal(isOpenApiDocument([{ openapi: '3.1.0', paths: {} }]), false)
  assert.equal(isOpenApiDocument(null), false)
  assert.equal(isOpenApiDocument(JSON.parse(SWAGGER_UI_CONFIG)), false)
})

test('walkClonedRepo indexes api/v1.yaml by structure and skips swagger-ui-config.json', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-walk-openapi-struct-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'api'), { recursive: true })
  writeFileSync(join(root, 'api', 'v1.yaml'), V1_YAML)
  writeFileSync(join(root, 'swagger-ui-config.json'), SWAGGER_UI_CONFIG)
  writeFileSync(join(root, 'broken.yaml'), 'openapi: [unterminated\n')

  const warnings: string[] = []
  const walked = walkClonedRepo(root, [], 64 * 1024, warnings)

  assert.deepEqual(
    walked.schemaFiles.map(f => [f.path, f.category]),
    [['api/v1.yaml', 'openapi']],
  )
  assert.equal(walked.schemaFiles[0]?.content, V1_YAML)
  assert.deepEqual(walked.unreadableFiles, [{ path: 'broken.yaml', reason: 'unparseable' }])
  assert.deepEqual(warnings, [])
})
