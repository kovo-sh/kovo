/**
 * Reverse-import-graph test selector (`scripts/lib/test-impact.ts`) on the real repository: the review, simulator and
 * arena entry points resolve fully. Regex-scanner
 * superset and dynamic-import table freshness (one shared graph build):
 * `tests/test-impact-graph-real-repo-shared-graph.test.ts`.
 * Hermetic-fixture cases: `tests/test-impact-graph-hermetic.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildImportGraph } from '../scripts/lib/test-impact.ts'
import { resolveUrlAndBarrelEdges } from '../scripts/lib/test-impact-url-barrel.mts'
import { REPO_ROOT } from './helpers/test-impact-fixture.ts'

describe('real repository', () => {
  test('review, simulator and arena entry points have fully resolved imports', () => {
    const files = [
      'scripts/lib/merge-train-kernel-review.mts',
      'scripts/synth-llm.ts',
      'scripts/arena-race.ts',
    ]
    const graph = buildImportGraph(REPO_ROOT, files, false, new Set(), true)
    for (const file of files) {
      assert.ok(graph.forward.has(file), `expected ${file} in the graph`)
      assert.ok(!graph.opaque.has(file), `unexpected opaque import in ${file}`)
    }
    const arena = 'scripts/arena-race.ts'
    const folded = resolveUrlAndBarrelEdges(REPO_ROOT, [arena]).get(arena)
    assert.deepEqual(
      folded?.dynamicSites.flatMap(site => site.resolutions),
      [
        { kind: 'scope', dir: 'src/server/experiments' },
        { kind: 'module', target: 'scripts/lib/warm-farm-topology.mjs' },
      ],
    )
  })
})
