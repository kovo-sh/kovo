/**
 * Turn-0 surface facts (Rung 1, hermetic, `$0`, < 5s) over the REAL `createSeamSurface` plane seed and card builder:
 *   - `declared_routes` counts the distinct `openapi-routes.jsonl` operations on black- and white-box runs alike;
 *   - the observed live base prefixes render beside declared repo routes;
 *   - namespace rows keep every HTTP method, and a route seen as both a wire and a `/surface/` template counts once;
 *   - `repo-tree.md` and the complete `code-graph-heads.tsv` stay on disk: the card carries pointers only;
 *   - the plane README documents every Turn-0 route / persona doc.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { resolveSwarmSessionBriefMaxBytes } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { REPO_TREE_DOC } from '../src/server/discovery/repo-topology.ts'
import { ROUTE_COVERAGE_FILE } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  createSeamSurface,
  PLANE_PERSONAS_FILE,
  type OpenapiRouteRow,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  CODE_GRAPH_HEADS_FILE,
  CODE_GRAPH_SUMMARY_FILE,
  OPENAPI_ROUTES_DOC,
  renderSharedPlaneReadme,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  buildRootOrientationCard,
  type ObservedSurfaceLine,
  type RootOrientationCardInput,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { ROUTE_LEDGER_FILE } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-link1-'))
  dirs.push(d)
  return d
}

const SPEC = JSON.stringify({
  openapi: '3.0.0',
  info: { title: 'app-a', version: '1' },
  paths: {
    '/notes': { get: { responses: {} }, post: { responses: {} } },
    '/notes/{id}': { delete: { responses: {} } },
  },
})

const HEADS = 15
/** 15 classes with 15 distinct decorators and bases: more heads than the overview line shows. */
const PYTHON = Array.from(
  { length: HEADS },
  (_, i) => `@guard_${i}\nclass View${i}(Base${i}):\n    pass\n`,
).join('\n')

const row = (method: string, pathTemplate: string): OpenapiRouteRow => ({
  opKey: `${method} ${pathTemplate}`,
  method,
  pathTemplate,
  sourceFile: 'project-spec',
  line: 1,
  guardChain: [],
  paramSlots: [],
})

/** Seed one plane through the production surface binding. */
async function seed(
  files: Readonly<Record<string, string>> | null,
  runtimeSpecRows: readonly OpenapiRouteRow[],
): Promise<string> {
  const plane = tmp()
  const repoRoot = files === null ? null : tmp()
  for (const [rel, body] of Object.entries(files ?? {})) {
    const abs = join(repoRoot!, rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, body)
  }
  const surface = createSeamSurface({
    runtime: liveHostRuntime,
    repoRoot,
    externalReport: null,
    runtimeSpecRows,
    listTemplates: () => [],
    rolePairs: () => [],
    bump: () => {},
  })
  await surface.seedSharedPlane(plane, new AbortController().signal)
  await surface.drainCodeGraph()
  return plane
}

const card = (planeHostDir: string, over: Partial<RootOrientationCardInput> = {}) =>
  buildRootOrientationCard({
    whitebox: false,
    planeHostDir,
    observed: [],
    bootEvidence: [],
    authPaths: [],
    floorSummary: 'floor ok',
    personas: [],
    maxBytes: resolveSwarmSessionBriefMaxBytes(128_000),
    ...over,
  })

describe('declared_routes and live prefixes', () => {
  test('black-box: project-spec rows count; a spec-less run says so', async () => {
    const withSpec = await seed(null, [row('GET', '/a'), row('POST', '/a'), row('GET', '/a')])
    const c = card(withSpec)
    assert.match(c.text, /^Structural counts: declared_routes=2 \(openapi-routes\.jsonl\)$/m)
    assert.equal(c.repoTopologyBytes, 0)
    assert.match(card(await seed(null, [])).text, /declared_routes=0 \(no declared or served spec/)
  })

  test('white-box: repo and project specs count together and the live prefix still renders', async () => {
    const plane = await seed({ 'openapi.json': SPEC }, [
      row('GET', '/notes'), // already declared by the repo
      row('DELETE', '/notes/:noteId'), // the same shape under another placeholder spelling
      row('PUT', '/project-only'),
    ])
    const live = ['/ctx/notes', '/ctx/tags', '/ctx/users']
    const { text } = card(plane, {
      whitebox: true,
      bootEvidence: live.map(path => ({ kind: 'live_shape' as const, path })),
    })
    assert.match(text, /^Structural counts: files=1 declared_routes=4 \(openapi-routes\.jsonl\)$/m)
    assert.match(text, /^Observed live base prefix\(es\): \/ctx$/m)
  })
})

describe('observed routes keep their HTTP methods', () => {
  const template = (
    source: 'wire' | 'surface',
    method: string,
    pathTemplate: string,
    opId?: string,
  ) =>
    ({
      protocol: 'rest',
      record: {
        source,
        method,
        pathTemplate,
        ...(opId ? { opId } : {}),
        sources: [],
        provenance: 'captured',
      },
    }) as ObservedSurfaceLine
  const both = (method: string, path: string, opId?: string) => [
    template('wire', method, path, opId),
    template('surface', method, path, opId),
  ]

  test('wire + surface spellings of one route count once; every verb survives', () => {
    const observed = [
      ...both('GET', '/api/notes/:id'),
      ...both('delete', '/api/notes/:id'),
      ...both('POST', '/api/notes'),
      ...both('POST', '/rpc', 'ListUsers'),
    ]
    assert.equal(observed.length, 8)
    const lines = card(tmp(), { observed }).text.split('\n')
    assert.ok(lines.includes('Observed surface by API namespace (4 distinct route(s)):'))
    assert.ok(lines.includes('/api 3: DELETE×1 GET×1 POST×1'), lines.join('\n'))
    assert.ok(lines.includes('  DELETE,GET /api/notes/:id'))
    assert.ok(lines.includes('  POST /api/notes'))
    assert.ok(lines.includes('  POST /rpc #ListUsers'))
    assert.equal(lines.filter(l => l.endsWith('/api/notes/:id')).length, 1)
  })

  test('a tight ceiling drops route rows before any namespace row', () => {
    const observed = Array.from({ length: 300 }, (_, i) => both('GET', `/n${i % 5}/r${i}`)).flat()
    const c = card(tmp(), { observed, maxBytes: 2048 })
    assert.ok(c.bytes <= 2048)
    assert.ok(c.omittedLines > 0)
    for (let n = 0; n < 5; n++) assert.ok(c.text.includes(`/n${n} 60: GET×60`), c.text)
  })
})

describe('source topology stays on disk', () => {
  test('a large tree adds a pointer, never its rows; every graph head is on disk with file:line', async () => {
    const files: Record<string, string> = { 'app/views.py': PYTHON }
    for (let i = 0; i < 400; i++) files[`pkg/module-${i}/note.txt`] = 'x\n'
    const plane = await seed(files, [])
    const tree = readFileSync(join(plane, REPO_TREE_DOC), 'utf8')
    assert.ok(tree.includes('pkg/module-399/'))
    const c = card(plane, { whitebox: true })
    assert.equal(c.text.includes('pkg/module-'), false)
    assert.ok(c.repoTopologyBytes > 0 && c.repoTopologyBytes < Buffer.byteLength(tree))
    assert.match(
      c.text,
      /^Source topology on disk .*repo-tree\.md \(\d+ line\(s\)\), code-graph-heads\.tsv \(30 line\(s\)\)$/m,
    )

    const heads = readFileSync(join(plane, CODE_GRAPH_HEADS_FILE), 'utf8').trim().split('\n')
    for (let i = 0; i < HEADS; i++) {
      const at = `app/views\\.py:${i * 4 + 1}`
      assert.ok(
        heads.some(h => new RegExp(`^decoration\\tguard_${i}\\t1\\t${at}$`).test(h)),
        `guard_${i} at ${at}\n${heads.join('\n')}`,
      )
      assert.ok(heads.some(h => h.startsWith(`heritage\tBase${i}\t1\tapp/views.py:`)))
    }
    const summary = readFileSync(join(plane, CODE_GRAPH_SUMMARY_FILE), 'utf8')
    assert.match(summary, /^decorators {2}guard_0 1 \(app\/views\.py:1\) · .*\(\+3 more\)$/m)
  })
})

test('the plane README documents every Turn-0 route / persona doc', () => {
  const readme = renderSharedPlaneReadme()
  for (const doc of [
    OPENAPI_ROUTES_DOC,
    PLANE_PERSONAS_FILE,
    ROUTE_LEDGER_FILE,
    ROUTE_COVERAGE_FILE,
    CODE_GRAPH_HEADS_FILE,
  ])
    assert.ok(readme.includes(`## /kovo-shared/${doc}\n`), doc)
  assert.ok(readme.includes(String.raw`"\(.sourceFile):\(.line)"`), 'the jq interpolation survives')
})
