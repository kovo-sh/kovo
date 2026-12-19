/**
 * Cloned-tree walk indexes EVERY repo API schema (OpenAPI / GraphQL) as a project spec: the walk is bounded by the
 * registered repo admission ceilings, so no unregistered per-repo schema count cap may drop discovery input.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
// Importing the facade binds the repo-sync host port the walk reads.
import '../src/server/remediation/github-repo-sync.ts'
import { walkClonedRepo } from '../src/server/remediation/github-repo-sync-walk.ts'

const OPENAPI_SPEC_JSON = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'Fixture API', version: '1.0.0' },
  paths: {
    '/items/{id}': {
      get: {
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'ok' } },
      },
    },
  },
})

test('walkClonedRepo indexes all API schemas without a count cap', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-walk-schema-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const schemaCount = 40
  mkdirSync(join(root, 'specs'), { recursive: true })
  for (let i = 0; i < schemaCount; i += 1) {
    const name = String(i).padStart(2, '0')
    if (i % 2 === 0) {
      writeFileSync(join(root, 'specs', `svc${name}.json`), OPENAPI_SPEC_JSON)
    } else {
      writeFileSync(join(root, 'specs', `svc${name}.graphql`), 'type Query { ok: Boolean }')
    }
  }

  const warnings: string[] = []
  const walked = walkClonedRepo(root, [], 64 * 1024, warnings)

  assert.equal(walked.schemaFiles.length, schemaCount)
  assert.equal(walked.schemaFiles.filter(f => f.category === 'openapi').length, schemaCount / 2)
  assert.equal(walked.schemaFiles.filter(f => f.category === 'graphql').length, schemaCount / 2)
  assert.ok(walked.schemaFiles.some(f => f.path === 'specs/svc39.graphql'))
  assert.deepEqual(warnings, [])
})

test('walkClonedRepo still skips an oversized schema with a warning', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-walk-schema-big-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  writeFileSync(
    join(root, 'openapi.json'),
    `{"openapi":"3.0.0","paths":{},"pad":"${'x'.repeat(4096)}"}`,
  )

  const warnings: string[] = []
  const walked = walkClonedRepo(root, [], 1024, warnings)

  assert.equal(walked.schemaFiles.length, 0)
  assert.equal(warnings.length, 1)
  assert.ok(
    warnings[0]?.startsWith(
      'Skipped oversized JSON/YAML document (not checked for OpenAPI structure) openapi.json',
    ),
  )
})
