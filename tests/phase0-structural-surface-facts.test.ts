/**
 * Phase-0 structural surface facts (Rung-1, hermetic, < 5s):
 *   1. YAML OpenAPI documents past the former 6,000-line cut parse completely; documents over the shared walker byte
 *      ceiling fail closed and are counted (`parseFailures` / `maxFileBytes` truncation), never a silent prefix;
 *   2. the ONE Phase-0 param write derives nothing from parameter names (`valid`, `paid`, `android` are not
 *      identifiers or anti-forgery tokens); a declared path slot is the structural identifier fact.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ParamLocation } from '../src/domain.ts'
import { upsertSurfaceParam } from '../src/server/discovery/providers/phase0/surface-classifier.ts'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'

/** OpenAPI YAML with `n` paths, 3 lines each (header adds 4). */
function bigOpenApiYaml(n: number): string {
  const lines = ['openapi: 3.0.0', 'info:', '  title: t', 'paths:']
  for (let i = 0; i < n; i += 1)
    lines.push(`  /items${i}/{itemId}:`, '    get:', '      responses: {}')
  return lines.join('\n')
}

describe('bounded YAML parser: byte ceiling, never a silent line cut', () => {
  test('a >6,000-line YAML spec parses every path', () => {
    const yaml = bigOpenApiYaml(2500)
    assert.ok(yaml.split('\n').length > 7000)
    const doc = parseJsonOrYaml(yaml) as { paths: Record<string, unknown> }
    assert.equal(Object.keys(doc.paths).length, 2500)
    const ir = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'api.yaml', content: yaml }] },
      signal: null,
    })
    assert.equal(ir.records.length, 2500)
    assert.equal(ir.diagnostics.parseFailures, 0)
    assert.deepEqual(ir.truncated, [])
  })

  test('a YAML document over the byte ceiling fails closed and is counted, never truncated', () => {
    const pad = `# ${'x'.repeat(1024)}\n`.repeat(Math.ceil(DECLARED_SPEC_MAX_FILE_BYTES / 1024) + 1)
    const yaml = `${bigOpenApiYaml(3)}\n${pad}`
    assert.ok(Buffer.byteLength(yaml) > DECLARED_SPEC_MAX_FILE_BYTES)
    assert.equal(parseJsonOrYaml(yaml), null)
    const ir = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'api.yaml', content: yaml }] },
      signal: null,
    })
    assert.equal(ir.records.length, 0)
    const counted = ir.diagnostics.parseFailures + ir.truncated.reduce((n, t) => n + t.dropped, 0)
    assert.equal(counted, 1, `cut must be recorded: ${JSON.stringify(ir)}`)
  })
})

/** Facts the shared param write persists for one (name, location) slot. */
function persistedFacts(
  name: string,
  location: ParamLocation,
): { isCsrf?: boolean; isObjectId?: boolean } | null {
  let row: { isCsrf?: boolean; isObjectId?: boolean } | null = null
  const storage = {
    upsertEndpointParam: ({ isCsrf, isObjectId }: { isCsrf?: boolean; isObjectId?: boolean }) => {
      row = { isCsrf, isObjectId }
      return undefined as never
    },
  }
  upsertSurfaceParam(storage, { runId: 'r', endpointId: 'e', name, location, source: 'test' })
  return row
}

describe('the shared surface param write stores structural facts only', () => {
  test('non-path names are never object ids or anti-forgery tokens', () => {
    for (const name of ['valid', 'paid', 'android', 'id', 'userId', '_csrf'])
      for (const location of ['query', 'json', 'form', 'header', 'cookie'] as const)
        assert.deepEqual(
          persistedFacts(name, location),
          { isCsrf: false, isObjectId: false },
          `${location}:${name}`,
        )
  })

  test('a declared path slot is the identifier fact for any name; it never implies a CSRF token', () => {
    for (const name of ['valid', 'id', '_csrf'])
      assert.deepEqual(persistedFacts(name, 'path'), { isCsrf: false, isObjectId: true }, name)
  })

  test('a wire-unsafe name is rejected before any row is written', () => {
    assert.equal(persistedFacts('__proto__', 'path'), null)
    assert.equal(persistedFacts('a b', 'json'), null)
  })
})
