/**
 * Stage-1 `$0` structural index + brief-only white-box audit lane (C56 W0 M11a).
 *   1. the live seam's `seedSharedPlane` writes a deterministic `structural-index.jsonl` (declared route / spec /
 *      schema rows projected from the ONE surface walk) beside the topology docs; a black-box seam writes nothing;
 *   2. the index builder is order-independent (byte-identical rows for a shuffled input);
 *   3. the Root brief points at the index docs only when source is mounted and states the raw audit-worker host
 *      mechanics (no path-prefix lease, overlap with verify areas, board leads) without an audit-lane mandate; the host
 *      never appends lane text to a sub-worker brief (the `child_audit` head owns it).
 * Hermetic (temp repo), < 5s.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  buildStage1StructuralIndex,
  STRUCTURAL_INDEX_DOC,
  type StructuralIndexRow,
} from '../src/server/discovery/stage1-structural-index.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  renderRootBrief,
  renderRootWorkerBrief,
  type RootBriefFacts,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'

const ORIGIN = 'http://127.0.0.1:7319'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

const SPEC = [
  'openapi: 3.0.0',
  'info: { title: fixture, version: "1" }',
  'paths:',
  '  /items/{itemId}:',
  '    get: { responses: {} }',
  '    delete: { responses: {} }',
  '',
].join('\n')

function writeRepo(): string {
  const root = tmp('kovo-stage1-repo-')
  const files: Record<string, string> = {
    'api/openapi.yaml': SPEC,
    'db/schema.graphql': 'type Item { id: ID! }\n',
    'db/migrations/001.sql': 'create table item (id int);\n',
    'src/server.ts': "export const handler = () => 'ok'\n",
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const readIndex = (dir: string): StructuralIndexRow[] =>
  readFileSync(join(dir, STRUCTURAL_INDEX_DOC), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as StructuralIndexRow)

describe('stage-1 structural index', () => {
  it('the live seam seeds route / spec / schema rows from the one walk; black-box seeds nothing', async () => {
    const counters: Record<string, number> = {}
    const surface = createSeamSurface({
      runtime: liveHostRuntime,
      repoRoot: writeRepo(),
      externalReport: null,
      runtimeSpecRows: [],
      listTemplates: () => [],
      rolePairs: () => [],
      bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
    })
    const shared = tmp('kovo-stage1-shared-')
    await surface.seedSharedPlane(shared, new AbortController().signal)
    const rows = readIndex(shared)
    const routes = rows.filter(r => r.kind === 'route')
    assert.deepEqual(
      routes.map(r => `${r.method} ${r.pathTemplate}`),
      ['DELETE /items/:itemId', 'GET /items/:itemId'],
    )
    for (const r of routes) {
      assert.match(r.declaredAt, /^api\/openapi\.yaml:\d+$/)
      assert.equal(r.handlerAt, null)
      assert.deepEqual(r.params, [{ name: 'itemId', location: 'path' }])
    }
    assert.deepEqual(
      rows.filter(r => r.kind === 'spec'),
      [{ kind: 'spec', path: 'api/openapi.yaml', operations: 2 }],
    )
    assert.deepEqual(
      rows.filter(r => r.kind === 'schema'),
      [
        { kind: 'schema', path: 'db/migrations/001.sql', format: '.sql' },
        { kind: 'schema', path: 'db/schema.graphql', format: '.graphql' },
      ],
    )
    assert.deepEqual(
      [
        counters['surface.structural_index.routes'],
        counters['surface.structural_index.specs'],
        counters['surface.structural_index.schemas'],
      ],
      [2, 1, 2],
    )

    const blackShared = tmp('kovo-stage1-bb-')
    createSeamSurface({
      runtime: liveHostRuntime,
      repoRoot: null,
      externalReport: null,
      runtimeSpecRows: [],
      listTemplates: () => [],
      rolePairs: () => [],
      bump: () => {},
    }).seedSharedPlane(blackShared, new AbortController().signal)
    assert.equal(existsSync(join(blackShared, STRUCTURAL_INDEX_DOC)), false)
  })

  it('is deterministic: a shuffled input yields byte-identical rows', () => {
    const rec = (method: string, path: string, line: number): RouteGuardIRRecord => ({
      opKey: `http:${method} ${path}`,
      protocol: 'http',
      framework: 'openapi',
      method,
      pathTemplate: path,
      sourceFile: 'spec.json',
      line,
      mountChain: [],
      guardChain: [],
      paramSlots: [],
      handler: line === 9 ? { file: 'src/h.ts', line: 3 } : undefined,
      provenance: 'proven',
      confidence: 1,
    })
    const records = [rec('POST', '/b', 9), rec('GET', '/a', 2), rec('GET', '/b', 5)]
    const files = ['z.proto', 'a.ts', 'm.prisma', '']
    const a = buildStage1StructuralIndex({ repoFiles: files, declaredRoutes: records })
    const b = buildStage1StructuralIndex({
      repoFiles: [...files].reverse(),
      declaredRoutes: [...records].reverse(),
    })
    assert.equal(JSON.stringify(a), JSON.stringify(b))
    assert.deepEqual(
      a.rows.map(r => (r.kind === 'route' ? `${r.opKey}@${r.handlerAt}` : `${r.kind}:${r.path}`)),
      [
        'http:GET /a@null',
        'http:GET /b@null',
        'http:POST /b@src/h.ts:3',
        'spec:spec.json',
        'schema:m.prisma',
        'schema:z.proto',
      ],
    )
  })
})

describe('white-box audit lane', () => {
  const facts = (whitebox: boolean): RootBriefFacts => ({
    target: ORIGIN,
    targetMode: whitebox
      ? { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: ORIGIN }
      : { kind: 'blackbox', liveBaseUrl: ORIGIN },
    orientationCard: 'Host deterministic floor (already ran): no confirmations',
    maxChildren: 4,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })

  it('the Root brief points at the index docs only when source is mounted, never mandating audit workers', () => {
    const white = renderRootBrief(facts(true))
    assert.ok(white.includes(`/kovo-shared/${STRUCTURAL_INDEX_DOC}`))
    assert.equal(
      white.includes('repo-map.json'),
      false,
      'the retired Turn-0 repo map never renders',
    )
    assert.equal(
      white.includes('entrypoint-sink-index.jsonl'),
      false,
      'the retired index pointer never renders',
    )
    assert.equal(white.includes('audit:'), false, 'no audit-vs-verify lane split (DJBLH S2a)')
    assert.equal(white.includes('no target egress'), false, 'no false egress-block claim')
    assert.doesNotMatch(
      white,
      /White-box audit lane|beside verify workers whenever source is mounted|opt-in|rare\b/,
    )
    assert.doesNotMatch(
      white,
      /\b(must|required|mandatory)\b/i,
      'facts only, no audit quota or gate',
    )
    const black = renderRootBrief(facts(false))
    assert.equal(black.includes(STRUCTURAL_INDEX_DOC), false)
    assert.equal(black.includes('repo-map.json'), false)
  })

  it('a sub-worker brief stays the Root-written assignment verbatim (no host-appended lane text)', () => {
    for (const mode of ['audit', 'verify'] as const) {
      const brief = renderRootWorkerBrief('w1', { mode, area: 'src/items', brief: 'Review items.' })
      assert.equal(brief, `[root brief for w1 — mode ${mode}, area src/items]\nReview items.`)
    }
  })
})
