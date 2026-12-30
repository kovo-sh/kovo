/**
 * Turn-0 plane docs (Rung 1, hermetic, `$0`, < 5s) over the REAL `createSeamSurface` plane seed:
 *   - the whole `repo-tree.md` and the complete `code-graph-heads.tsv` are on disk;
 *   - the plane README documents every Turn-0 route / persona doc.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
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
import { ROUTE_LEDGER_FILE } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { codeGraphSettled } from './helpers/code-graph-settled.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-link1-'))
  dirs.push(d)
  return d
}

const HEADS = 15
/** 15 classes with 15 distinct decorators and bases: more heads than the overview line shows. */
const PYTHON = Array.from(
  { length: HEADS },
  (_, i) => `@guard_${i}\nclass View${i}(Base${i}):\n    pass\n`,
).join('\n')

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
    timeline: UNRECORDED_TURN0,
    runtime: liveHostRuntime,
    repoRoot,
    origins: ['http://127.0.0.1:9'],
    externalReport: null,
    runtimeSpecRows,
    listTemplates: () => [],
    rolePairs: () => [],
    bump: () => {},
  })
  await surface.seedSharedPlane(plane, new AbortController().signal)
  await codeGraphSettled(plane)
  await surface.drainCodeGraph()
  return plane
}

describe('source topology stays on disk', () => {
  test('the whole tree and every graph head is on disk with file:line', async () => {
    const files: Record<string, string> = { 'app/views.py': PYTHON }
    for (let i = 0; i < 400; i++) files[`pkg/module-${i}/note.txt`] = 'x\n'
    const plane = await seed(files, [])
    const tree = readFileSync(join(plane, REPO_TREE_DOC), 'utf8')
    assert.ok(tree.includes('pkg/module-399/'))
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
