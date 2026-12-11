/**
 * Advisory declared-spec routes (`openapi-routes.jsonl`) ride the ONE repo topology walk and never seed coverage.
 *   1. a multi-endpoint OpenAPI repo publishes `openapi-routes.jsonl` (real parameter slots) beside `repo-files.txt` /
 *      `repo-tree.md` on the seam's run-shared plane and in the projected `/surface/`, while the coverage ledger seeds
 *      0 route-IR obligations (`coverage.seeded.route_ir` never bumps, 0 Tier-0 open rows);
 *   2. every advisory row's spec file is a line of the same walk's `repo-files.txt`, and neither surface writer imports
 *      a `sink-*` module (no route-bound sink hypothesis walk).
 * Hermetic (temp repo), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { projectCodingSurface } from '../src/server/app/coding-surface-projector.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { createRuntimeCoverageBinding } from '../src/server/engine/runtime-coverage-binding.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://127.0.0.1:7319'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

const SPEC = [
  'openapi: 3.0.0',
  'info:',
  '  title: fixture',
  '  version: "1"',
  'paths:',
  '  /projects:',
  '    get:',
  '      responses: {}',
  '    post:',
  '      requestBody:',
  '        content:',
  '          application/json:',
  '            schema:',
  '              type: object',
  '              properties:',
  '                name: { type: string }',
  '      responses: {}',
  '  /projects/{projectId}:',
  '    get:',
  '      responses: {}',
  '    delete:',
  '      responses: {}',
  '  /projects/{projectId}/members:',
  '    put:',
  '      parameters:',
  '        - { name: role, in: query, schema: { type: string } }',
  '      responses: {}',
  '',
].join('\n')
const DECLARED = [
  'GET /projects',
  'POST /projects',
  'GET /projects/:projectId',
  'DELETE /projects/:projectId',
  'PUT /projects/:projectId/members',
]

function writeRepo(): string {
  const root = tmp('kovo-advisory-routes-repo-')
  const files: Record<string, string> = {
    'api/openapi.yaml': SPEC,
    'src/server.ts': "export const handler = (req: Request) => new Response('ok')\n",
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

interface Row {
  readonly method: string
  readonly pathTemplate: string
  readonly sourceFile: string
  readonly paramSlots: readonly { readonly name: string; readonly location: string }[]
}
const readRows = (dir: string): Row[] =>
  readFileSync(join(dir, 'openapi-routes.jsonl'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as Row)
const opsOf = (rows: readonly Row[]) => rows.map(r => `${r.method} ${r.pathTemplate}`).sort()

describe('advisory openapi-routes.jsonl', () => {
  it('publishes declared routes on the shared plane and /surface/ while seeding 0 route-IR obligations', async () => {
    const repo = writeRepo()
    const seamCounters: Record<string, number> = {}
    const surface = createSeamSurface({
      repoRoot: repo,
      externalReport: null,
      listTemplates: () => [],
      rolePairs: () => [],
      bump: (name, delta = 1) => void (seamCounters[name] = (seamCounters[name] ?? 0) + delta),
    })
    assert.ok((seamCounters['surface.repo_topology.files'] ?? 0) > 0)
    assert.equal(seamCounters['surface.openapi_routes.records'], DECLARED.length)
    const shared = tmp('kovo-advisory-routes-shared-')
    surface.seedSharedPlane(shared)
    const sharedRows = readRows(shared)
    assert.deepEqual(opsOf(sharedRows), [...DECLARED].sort())
    const members = sharedRows.find(r => r.pathTemplate === '/projects/:projectId/members')
    assert.deepEqual(
      members?.paramSlots.map(s => `${s.location}:${s.name}`).sort(),
      ['path:projectId', 'query:role'],
      'advisory rows keep the declared parameter slots',
    )

    const outDir = join(tmp('kovo-advisory-routes-out-'), 'surface')
    const projection = await projectCodingSurface({
      outDir,
      targetUrl: `${ORIGIN}/`,
      allowedOrigins: [ORIGIN],
      personas: [],
      repoDir: repo,
      mode: 'accelerated',
      capturedWireTemplates: [],
      readRoleDenials: () => [],
    })
    assert.ok(projection.filesWritten.includes('openapi-routes.jsonl'))
    for (const gone of ['route-ir.json', 'sink-hypotheses.json'])
      assert.ok(!projection.filesWritten.includes(gone), `${gone} is no longer projected`)
    assert.equal(projection.routeIr?.records, DECLARED.length)
    assert.deepEqual(opsOf(readRows(outDir)), [...DECLARED].sort())

    const counters: Record<string, number> = {}
    const coverage = createRuntimeCoverageBinding({
      origin: ORIGIN,
      personas: [
        { id: 'member', authenticated: true },
        { id: 'anonymous', authenticated: false },
      ],
      whiteBox: true,
      factLog: {
        getExchange: () => undefined,
        orderedExchanges: () => [],
      } as unknown as HostFactLog,
      bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
    })
    after(() => coverage.dispose())
    coverage.seedFromProjection(projection, { templates: [] })
    assert.equal(counters['coverage.seeded.route_ir'] ?? 0, 0)
    assert.equal(counters['coverage.seeded.sink_hypotheses'], undefined)
    assert.ok((counters['coverage.seeded.source_modules'] ?? 0) > 0, 'source modules still seed')
    assert.deepEqual(coverage.port.exportSnapshot().obligations, [])
    assert.equal(coverage.port.getSummary().byTier[0].open, 0, 'no undrainable Tier-0 spec rows')
  })

  it('reads specs from the topology walk and imports no sink-hypothesis module', async () => {
    const repo = writeRepo()
    const outDir = join(tmp('kovo-advisory-routes-walk-'), 'surface')
    const projection = await projectCodingSurface({
      outDir,
      targetUrl: `${ORIGIN}/`,
      allowedOrigins: [ORIGIN],
      personas: [],
      repoDir: repo,
      mode: 'minimal',
      capturedWireTemplates: [],
      readRoleDenials: () => [],
    })
    assert.ok((projection.repoTopology?.files ?? 0) > 0)
    const walked = new Set(readFileSync(join(outDir, 'repo-files.txt'), 'utf8').split('\n'))
    const rows = readRows(outDir)
    assert.equal(rows.length, DECLARED.length)
    assert.ok(
      rows.every(r => walked.has(r.sourceFile)),
      'every spec file came from the one walk',
    )

    const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
    const config = loadResolverConfig(root)
    for (const file of [
      'src/server/app/coding-surface-projector.ts',
      'src/server/engine/coding-swarm/seam-surface.ts',
    ]) {
      const sinkEdges = extractResolvedImports(file, config)
        .map(e => e.resolved ?? e.specifier)
        .filter(p => /(^|\/)sink-[^/]*\.ts$/.test(p))
      assert.deepEqual(sinkEdges, [], `${file} imports no sink-* module`)
    }
  })
})
