/**
 * Kitchen-sink import leak guard: the leaf helpers (atomic write, snapshot reader, LIVE-block grammar, the
 * async-spawn test helper) and the scripts that used to reach them through `scripts/sync-priorities.mjs` /
 * `scripts/recall-cliff-detector.mts` must load ZERO `src/` modules, so a script test importing them never
 * pulls `src/server/kernel/**` or `src/server/runtime/**` into its import closure (false kernel edges for the
 * test-impact selector). Real loads: a child process imports them under the repo's runtime module tracer.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { traceTestImports } from '../scripts/lib/test-import-trace.mts'

const ROOT = join(import.meta.dirname, '..')
const SRC_FREE_MODULES = [
  'scripts/lib/atomic-write.mts',
  'scripts/lib/recall-funnel-snapshot.mts',
  'scripts/lib/live-block.mts',
  'tests/helpers/spawn-async.ts',
  'scripts/lib/worker-registry.mjs',
  'scripts/lib/opus-review-cache.mjs',
  'scripts/plans.mjs',
  'scripts/check-worker-brief.mjs',
  'scripts/dispatch-worker.mjs',
  'scripts/opus-diff-review.mjs',
] as const

test('leaf helpers and their former kitchen-sink importers load zero src/ modules', t => {
  const dir = mkdtempSync(join(tmpdir(), 'leaf-import-closure-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const entry = join(dir, 'entry.mjs')
  writeFileSync(
    entry,
    SRC_FREE_MODULES.map(
      m => `await import(${JSON.stringify(pathToFileURL(join(ROOT, m)).href)})`,
    ).join('\n'),
  )
  const [trace] = traceTestImports(ROOT, [entry])
  assert.equal(trace!.status, 0, 'every module imports cleanly')
  for (const m of SRC_FREE_MODULES) assert.ok(trace!.modules.includes(m), `${m} was loaded`)
  const leaks = trace!.edges.filter(e => e.to.startsWith('src/'))
  assert.deepEqual(
    leaks,
    [],
    `src/ modules reached: ${leaks.map(e => `${e.from} -> ${e.to}`).join(', ')}`,
  )
})
