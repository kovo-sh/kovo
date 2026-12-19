/**
 * Declared-spec YAML byte budget (Rung-1, hermetic, < 5s): the shared YAML parser admits every document up to the ONE
 * registered declared-document ceiling (`DECLARED_SPEC_MAX_FILE_BYTES`, the route-IR `declared_spec` walk's
 * `maxFileBytes`). A > 512 KiB OpenAPI YAML spec — larger than the former hidden parser-local ceiling that silently
 * dropped every operation while the walk reported no truncation — parses whole; a document over the registered
 * ceiling is a `maxFileBytes` truncation row (the `routeIrTruncated` source), never a silent drop.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import { DECLARED_SPEC_ROUTE_IR_BUDGET } from '../src/server/discovery/route-ir/walker.ts'

const FORMER_PARSER_CEILING_BYTES = 512 * 1024

/** OpenAPI YAML with `n` operations, each carrying a `padBytes`-long description (generated-spec shape). */
function openApiYaml(n: number, padBytes: number): string {
  const lines = ['openapi: 3.1.0', 'info:', '  title: generated', '  version: "1"', 'paths:']
  for (let i = 0; i < n; i += 1) {
    lines.push(
      `  /threads${i}/{threadId}:`,
      '    get:',
      `      operationId: getThread${i}`,
      `      description: ${'d'.repeat(padBytes)}`,
      '      parameters:',
      '        - { name: threadId, in: path, required: true, schema: { type: string } }',
      '      responses: {}',
    )
  }
  return lines.join('\n')
}

describe('declared-spec YAML budget: one registered ceiling, surfaced truncation', () => {
  test('the parser ceiling is the registered declared-spec walk ceiling', () => {
    assert.equal(DECLARED_SPEC_ROUTE_IR_BUDGET.maxFileBytes, DECLARED_SPEC_MAX_FILE_BYTES)
    assert.ok(DECLARED_SPEC_MAX_FILE_BYTES > FORMER_PARSER_CEILING_BYTES)
  })

  test('a > 512 KiB OpenAPI YAML spec parses every operation with no failure or truncation', () => {
    const yaml = openApiYaml(277, 1800)
    assert.ok(Buffer.byteLength(yaml) > FORMER_PARSER_CEILING_BYTES)
    const doc = parseJsonOrYaml(yaml) as { paths: Record<string, unknown> }
    assert.equal(Object.keys(doc.paths).length, 277)
    const ir = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'api/openapi.yaml', content: yaml }] },
      signal: null,
    })
    assert.equal(ir.records.length, 277)
    assert.equal(ir.diagnostics.parseFailures, 0)
    assert.deepEqual(ir.truncated, [])
    assert.deepEqual(ir.records.find(r => r.pathTemplate === '/threads0/:threadId')?.paramSlots, [
      { name: 'threadId', location: 'path' },
    ])
  })

  test('a spec over the registered ceiling is a maxFileBytes truncation row; in-budget siblings still parse', () => {
    const header = openApiYaml(2, 16)
    const pad = `# ${'x'.repeat(1022)}\n`.repeat(Math.ceil(DECLARED_SPEC_MAX_FILE_BYTES / 1024) + 1)
    const over = `${header}\n${pad}`
    assert.ok(Buffer.byteLength(over) > DECLARED_SPEC_MAX_FILE_BYTES)
    const ir = extractDeclaredRouteIR({
      source: {
        kind: 'files',
        files: [
          { path: 'big/openapi.yaml', content: over },
          { path: 'api/openapi.yaml', content: openApiYaml(277, 1800) },
        ],
      },
      signal: null,
    })
    assert.equal(ir.records.length, 277)
    assert.ok(ir.records.every(r => r.sourceFile === 'api/openapi.yaml'))
    assert.deepEqual(
      ir.truncated.map(t => ({ budget: t.budget, limit: t.limit, dropped: t.dropped })),
      [{ budget: 'maxFileBytes', limit: DECLARED_SPEC_MAX_FILE_BYTES, dropped: 1 }],
    )
  })
})
