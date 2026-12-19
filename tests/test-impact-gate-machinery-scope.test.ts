/**
 * The gate machinery split: the RUNNER (`gateRunnerFiles`: the files that run the suites or plan the lane) always runs
 * the full lane; the SELECTOR (`gateSelectorFiles`: the selection code's import closure) is FULL for every caller but
 * the gate's lane plan, which traces it and unions the base selector. Every other `scripts/**` helper (pool, lease,
 * lock, hang classifier, dispatcher-only loads) is graph-scoped like any code.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildImportGraph,
  computeImpactedTests,
  gateRunnerFiles,
  gateSelectorFiles,
} from '../scripts/lib/test-impact.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

describe('gate machinery scope', () => {
  const runner = gateRunnerFiles()
  const selector = gateSelectorFiles()

  test('the runner is the suite runner and lane planner only', () => {
    for (const f of [
      'scripts/worker-gate.sh',
      'scripts/run-fast-tests.sh',
      'scripts/run-fast-tests.mjs',
      'scripts/pool-scheduler.mjs',
      'scripts/runtime-profile.ts',
      'scripts/test-tiers.ts',
      'scripts/lib/gate-lane-plan.mts',
    ])
      assert.ok(runner.has(f), `${f} must stay a gate runner file`)
    for (const f of ['scripts/lib/test-impact.ts', 'scripts/lib/gate-graph-select.mts'])
      assert.ok(!runner.has(f), `${f} is selector code, not the runner`)
  })

  test('the selector is the selection code closure (roots, their call-site loads, static imports below)', () => {
    for (const f of [
      'scripts/lib/test-impact.ts',
      'scripts/lib/test-impact-graph.ts',
      'scripts/lib/test-impact-routes.mts',
      'scripts/lib/gate-graph-select.mts',
      'scripts/lib/preflight-test-select.ts',
      'scripts/lib/test-impact-repo-guards.mts', // a root's call-site load (require(esm))
      'scripts/lib/test-impact-url-barrel.mts',
    ])
      assert.ok(selector.has(f), `${f} must be selector code`)
    for (const f of runner) assert.ok(!selector.has(f), `${f} is a runner file, not selector code`)
  })

  test('pool, lease, lock and hang-classifier helpers are neither runner nor selector', () => {
    for (const f of [
      'scripts/lib/pool-leases.mjs',
      'scripts/lib/file-lock.mts',
      'scripts/lib/gate-worker-health.mts',
      'scripts/lib/fast-test-hang-classifier.mts',
      'scripts/lib/forbid-local-heavy.mts',
      'scripts/lib/docker-node-gc.mjs',
      'scripts/lib/merge-batch-publish.mts',
    ]) {
      assert.ok(!runner.has(f), `${f} is not a runner file`)
      assert.ok(!selector.has(f), `${f} is not selector code`)
    }
  })

  test('every shell-loaded runner module is named by a shell root (no stale pin)', () => {
    const shell = ['scripts/run-fast-tests.sh', 'scripts/worker-gate.sh']
      .map(f => readFileSync(join(ROOT, f), 'utf8'))
      .join('\n')
    for (const f of [
      'scripts/pool-scheduler.mjs',
      'scripts/runtime-profile.ts',
      'scripts/test-tiers.ts',
    ])
      assert.ok(shell.includes(f), `${f} not named by a shell root`)
    assert.ok(shell.includes('scripts/lib/gate-lane-plan.mts'))
  })

  test('selector code is FULL by default and traced only on request; a runner file is always FULL', () => {
    const lane = { kernelScope: 'pre-enqueue-closure', maxClosureRatio: 1 } as const
    const sel = computeImpactedTests(ROOT, ['scripts/lib/test-impact-session.ts'], lane)
    assert.equal(sel.mode, 'full')
    assert.match(
      sel.reason,
      /touches gate selection machinery: scripts\/lib\/test-impact-session\.ts$/,
    )
    const run = computeImpactedTests(ROOT, ['scripts/run-fast-tests.mjs'], {
      ...lane,
      selectorCode: 'traced',
    })
    assert.equal(run.mode, 'full')
    assert.match(run.reason, /touches gate selection machinery: scripts\/run-fast-tests\.mjs$/)
  })

  test('lazyImports holds import targets reached only by call-site loads', t => {
    const dir = mkdtempSync(join(tmpdir(), 'gm-scope-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    mkdirSync(join(dir, 'scripts'))
    const w = (f: string, src: string): void => writeFileSync(join(dir, 'scripts', f), src)
    w(
      'a.mjs',
      [
        "import { b } from './b.mjs'",
        "import './d.mjs'",
        "export async function run() { await import('./c.mjs'); await import('./d.mjs') }",
      ].join('\n'),
    )
    for (const f of ['b.mjs', 'c.mjs', 'd.mjs']) w(f, 'export const b = 1\n')
    const g = buildImportGraph(dir, ['scripts/a.mjs'], true)
    assert.deepEqual([...g.forward.get('scripts/a.mjs')!.keys()].sort(), [
      'scripts/b.mjs',
      'scripts/c.mjs',
      'scripts/d.mjs',
    ])
    assert.deepEqual(
      [...(g.lazyImports.get('scripts/a.mjs') ?? [])],
      ['scripts/c.mjs'],
      'a static import of d wins',
    )
    assert.equal(g.lazyImports.has('scripts/b.mjs'), false)
  })
})
