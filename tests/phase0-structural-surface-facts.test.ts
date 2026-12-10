/**
 * Phase-0 structural surface facts (Rung-1, hermetic, < 5s):
 *   1. YAML OpenAPI documents past the former 6,000-line cut parse completely; documents over the shared walker byte
 *      ceiling fail closed and are counted in `RouteIRDiagnostics.parseFailures` (never a silent truncated prefix);
 *   2. the surface classifier derives nothing from parameter names (`valid`, `paid`, `android` are not identifiers);
 *      a declared path slot is the structural identifier fact; endpoint rank is the neutral column default.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  isDeclaredPathSlot,
  NEUTRAL_ENDPOINT_RISK,
  PHASE0_SURFACE_CLASSIFIER,
} from '../src/server/discovery/providers/phase0/surface-classifier.ts'
import {
  MAX_YAML_DOCUMENT_BYTES,
  parseJsonOrYaml,
} from '../src/server/discovery/providers/phase0/surface-parsers.ts'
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
    const pad = `# ${'x'.repeat(1024)}\n`.repeat(Math.ceil(MAX_YAML_DOCUMENT_BYTES / 1024) + 1)
    const yaml = `${bigOpenApiYaml(3)}\n${pad}`
    assert.ok(Buffer.byteLength(yaml) > MAX_YAML_DOCUMENT_BYTES)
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

describe('surface classifier stores structural facts only', () => {
  test('non-identifier names are never object ids or anti-forgery tokens', () => {
    for (const name of ['valid', 'paid', 'android', 'id', 'userId', '_csrf'])
      for (const c of [PHASE0_SURFACE_CLASSIFIER.isObjectId, PHASE0_SURFACE_CLASSIFIER.isCsrf])
        assert.equal(c(name), false, name)
  })

  test('a declared path slot is the identifier fact; query/body slots are not', () => {
    assert.equal(isDeclaredPathSlot('path'), true)
    for (const loc of ['query', 'json', 'form', 'header', 'cookie'] as const)
      assert.equal(isDeclaredPathSlot(loc), false, loc)
  })

  test('endpoint rank is neutral regardless of method or path shape', () => {
    assert.equal(
      PHASE0_SURFACE_CLASSIFIER.riskOf('DELETE', '/v1/paid/{valid}'),
      NEUTRAL_ENDPOINT_RISK,
    )
    assert.equal(PHASE0_SURFACE_CLASSIFIER.riskOf('GET', '/'), NEUTRAL_ENDPOINT_RISK)
  })
})
