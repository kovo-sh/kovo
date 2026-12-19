/**
 * GATE-MACHINERY-SCOPE (a): the gate's always-FULL machinery set is the code the gate itself executes. Entry roots'
 * call-site loads run in the gate and count; below the roots only static imports do, so dispatcher-only helpers a
 * pool-scheduler subcommand loads lazily (`gc`, the orphan reaper) and merge-batch reruns stay graph-scoped.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildImportGraph, gateMachineryFiles } from '../scripts/lib/test-impact.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

describe('gate machinery scope', () => {
  const machinery = gateMachineryFiles()

  test('keeps the picker, the runners, their lazily loaded selector helpers, and the shell-loaded modules', () => {
    for (const f of [
      'scripts/lib/test-impact.ts',
      'scripts/lib/gate-graph-select.mts',
      'scripts/lib/preflight-test-select.ts',
      'scripts/test-tiers.ts',
      'scripts/run-fast-tests.mjs',
      'scripts/run-fast-tests.sh',
      'scripts/worker-gate.sh',
      'scripts/lib/test-impact-repo-guards.mts', // a root's call-site load (require(esm))
      'scripts/lib/test-impact-url-barrel.mts',
      'scripts/pool-scheduler.mjs',
      'scripts/lib/pool-leases.mjs', // pool-scheduler gate/shard placement path (static)
      'scripts/lib/forbid-local-heavy.mts',
      'scripts/lib/fast-test-hang-classifier.mts',
      'scripts/runtime-profile.ts',
    ])
      assert.ok(machinery.has(f), `${f} must stay gate machinery`)
  })

  test('frees dispatcher-only helpers and merge-batch reruns reached only through call-site loads', () => {
    for (const f of [
      'scripts/lib/docker-node-gc.mjs',
      'scripts/lib/pool-orphan-reaper.mts',
      'scripts/lib/merge-batch-remote-rerun.mts',
      'scripts/lib/merge-batch-publish.mts',
    ])
      assert.ok(!machinery.has(f), `${f} is not gate machinery`)
  })

  test('every shell-loaded machinery module is named by a shell root (no stale pin)', () => {
    const shell = ['scripts/run-fast-tests.sh', 'scripts/worker-gate.sh']
      .map(f => readFileSync(join(ROOT, f), 'utf8'))
      .join('\n')
    for (const f of [
      'scripts/pool-scheduler.mjs',
      'scripts/lib/fast-test-hang-classifier.mts',
      'scripts/runtime-profile.ts',
    ])
      assert.ok(shell.includes(f), `${f} not named by a shell root`)
    assert.ok(shell.includes('lib/forbid-local-heavy.mts'))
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
