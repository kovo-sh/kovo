/**
 * Stage-1 `$0` declared routes + brief-only white-box audit lane (C56 W0 M11a).
 *   1. the live seam's `seedSharedPlane` writes the declared operations of the ONE surface walk to
 *      `openapi-routes.jsonl` beside the topology docs; a black-box seam writes nothing;
 *   2. the Root brief points at the source docs only when source is mounted and carries no
 *      audit-lane mandate; the host never appends lane text to a sub-worker brief.
 * Hermetic (temp repo), < 5s.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  renderRootBrief,
  renderRootWorkerBrief,
  type RootBriefFacts,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  createSeamSurface,
  OPENAPI_ROUTES_DOC,
  planeOpenapiRoutesOf,
} from '../src/server/engine/coding-swarm/seam-surface.ts'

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

describe('stage-1 declared routes', () => {
  it('the live seam seeds route rows from the one walk; black-box seeds nothing', async () => {
    const counters: Record<string, number> = {}
    const surface = createSeamSurface({
      timeline: UNRECORDED_TURN0,
      runtime: liveHostRuntime,
      repoRoot: writeRepo(),
      origins: ['http://127.0.0.1:9'],
      externalReport: null,
      runtimeSpecRows: [],
      listTemplates: () => [],
      rolePairs: () => [],
      bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
    })
    const shared = tmp('kovo-stage1-shared-')
    await surface.seedSharedPlane(shared, new AbortController().signal)
    const routes = planeOpenapiRoutesOf(shared)
    assert.deepEqual(routes.map(r => `${r.method} ${r.pathTemplate}`).sort(), [
      'DELETE /items/:itemId',
      'GET /items/:itemId',
    ])
    for (const r of routes) {
      assert.equal(r.sourceFile, 'api/openapi.yaml')
      assert.ok(Number.isInteger(r.line) && r.line > 0, String(r.line))
      assert.deepEqual(r.paramSlots, [{ name: 'itemId', location: 'path' }])
    }
    assert.equal(counters['surface.openapi_routes.records'], 2)
    assert.equal(counters['surface.mounted'], 1)
    assert.equal(existsSync(join(shared, 'structural-index.jsonl')), false, 'retired doc')

    const blackShared = tmp('kovo-stage1-bb-')
    createSeamSurface({
      timeline: UNRECORDED_TURN0,
      runtime: liveHostRuntime,
      repoRoot: null,
      origins: ['http://127.0.0.1:9'],
      externalReport: null,
      runtimeSpecRows: [],
      listTemplates: () => [],
      rolePairs: () => [],
      bump: () => {},
    }).seedSharedPlane(blackShared, new AbortController().signal)
    assert.equal(existsSync(join(blackShared, OPENAPI_ROUTES_DOC)), false)
  })
})

describe('white-box audit lane', () => {
  const facts = (whitebox: boolean): RootBriefFacts => ({
    target: ORIGIN,
    targetMode: whitebox
      ? { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: ORIGIN }
      : { kind: 'blackbox', liveBaseUrl: ORIGIN },
    maxChildren: 4,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })

  it('the Root brief points at the source docs only when source is mounted, never mandating audit workers', () => {
    const white = renderRootBrief(facts(true))
    assert.ok(white.includes('/kovo-shared/code-graph.md'))
    assert.equal(white.includes('structural-index'), false, 'the retired index never renders')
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
    assert.equal(black.includes('code-graph.md'), false)
    assert.equal(black.includes('repo-map.json'), false)
  })

  it('a sub-worker brief stays the Root-written assignment verbatim (no host-appended lane text)', () => {
    const brief = renderRootWorkerBrief('w1', { area: 'src/items', brief: 'Review items.' })
    assert.equal(brief, '[root brief for w1 — area src/items]\nReview items.')
  })
})
