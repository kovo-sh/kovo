/**
 * Swarm hypothesis cutover surface invariants (hermetic, <1s):
 * - `SessionStaticSurface` stays structurally assignable to the app-knowledge index's `AppKnowledgeStaticSurface`
 *   (compile-time).
 * - No pipeline flag rides along (`scripts/pipeline-flags-baseline.json` stays `[]`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { AppKnowledgeStaticSurface } from '../src/server/engine/app-knowledge-index.ts'
import type { SessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { PIPELINE_FLAG_RE } from '../scripts/check-seam-reachability.ts'

/** Compile-time pin: `SessionStaticSurface` must stay structurally assignable to the index's static surface. */
const sessionSurfaceCompat = (s: SessionStaticSurface): AppKnowledgeStaticSurface => s

describe('swarm hypothesis cutover surface', () => {
  it('rides no pipeline flag (baseline stays []) and the cutover files mint no KOVO_ pipeline toggle', () => {
    const baseline = JSON.parse(readFileSync('scripts/pipeline-flags-baseline.json', 'utf8')) as {
      pipelineFlags: string[]
    }
    assert.deepEqual(baseline.pipelineFlags, [])
    for (const file of [
      'src/server/engine/app-knowledge-index.ts',
      'src/server/engine/swarm-blackboard.ts',
      'src/server/engine/swarm-worker.ts',
      'src/server/engine/live-adapters.ts',
    ]) {
      const tokens = readFileSync(file, 'utf8').match(/KOVO_[A-Z0-9_]+/g) ?? []
      assert.deepEqual(
        tokens.filter(t => PIPELINE_FLAG_RE.test(t)),
        [],
        file,
      )
    }
  })
})
