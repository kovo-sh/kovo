/**
 * One post-landing full-suite path (G6 / R5): `scripts/lib/post-merge-full-sweep.mts` is the only runner that sweeps
 * main after a landing. It holds the sweep lock, confirms failures on the same sha, and stamps `main-red.lock`. The
 * culprit revert after that is only `scripts/lib/merge-train-red-revert.mts` (lock-id custody, culprit ticket reopened).
 * The retired `merge-train-postland-full.mts` was a second runner beside it with its own lock file, ledger, and
 * `agents/revert-<8>` builder. This guard fails if any script brings a second runner back onto the sweep lock
 * primitive, or wires a runner beside the landing hook.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const config = loadResolverConfig(root)
const SCRIPT_EXT = /\.(?:mts|mjs|ts)$/

function scriptFiles(dir: string): string[] {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap(e => {
    const rel = `${dir}/${e.name}`
    if (e.isDirectory()) return e.name === 'node_modules' ? [] : scriptFiles(rel)
    return SCRIPT_EXT.test(e.name) ? [rel] : []
  })
}

const edges = new Map(scriptFiles('scripts').map(f => [f, extractResolvedImports(f, config)]))
const importersOf = (target: string): string[] =>
  [...edges]
    .filter(([, es]) => es.some(e => e.resolved === target))
    .map(([f]) => f)
    .sort()

test('only post-merge-full-sweep.mts runs on the post-landing sweep lock', () => {
  assert.deepEqual(importersOf('scripts/lib/post-merge-full-sweep-lock.mts'), [
    'scripts/lib/post-merge-full-sweep.mts',
  ])
})

test('merge-batch reaches the post-landing sweep only through the landing fast-forward hook', () => {
  assert.deepEqual(
    importersOf('scripts/lib/post-merge-full-sweep.mts').includes('scripts/merge-batch.mjs'),
    false,
  )
  const batch = (edges.get('scripts/merge-batch.mjs') ?? []).map(e => e.resolved ?? e.specifier)
  assert.equal(
    batch.some(r => /postland-full/.test(r)),
    false,
    'merge-batch.mjs must not start a second post-landing runner',
  )
  assert.ok(
    (edges.get('scripts/lib/merge-batch-landing.mts') ?? []).some(
      e => e.resolved === 'scripts/lib/post-merge-full-sweep.mts',
    ),
  )
})

test('the red-lock culprit revert stays the single merge-train-red-revert path', () => {
  assert.ok(
    importersOf('scripts/lib/merge-train-red-revert.mts').includes(
      'scripts/merge-queue-daemon.mjs',
    ),
  )
  assert.deepEqual(
    [...edges.keys()].filter(f => /postland-full/.test(f)),
    [],
  )
})
