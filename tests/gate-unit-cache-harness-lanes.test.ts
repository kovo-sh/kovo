/**
 * Gate unit cache harness key per lane (`scripts/lib/gate-unit-cache-tree.mts` `HARNESS_ROOTS`, design §3.2: the
 * harness names the runner + preloads that RUN a unit, never selection code):
 *   - the test lane is keyed on the fast-test runner, its driver, the hermetic env / TAP judge and the unit-process
 *     preloads (with their runtime imports): editing `run-static-checks.ts`, `test-tiers.ts`, the leak baseline (a
 *     traced read of the leak preload), an unrelated script or a module reached only through an `import type` leaves
 *     its digest alone, while editing the runner, a preload or a preload's runtime import changes it;
 *   - the static lane is keyed on the static-check runner (`run-static-checks.ts` edits change it);
 *   - any other lane is keyed on every lane's runner (never narrower than a real lane);
 *   - only runtime edges are followed (`import type` / `export type` are erased; an inline `{ type X }` import, a
 *     literal `import()` and `require()` still load their module);
 *   - the coordinator re-derives an entry's harness under the lane of its own unit id (`verifyAgainstTree`).
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  harnessKey,
  verifyAgainstTree,
  worktreeReader,
  type BlobReader,
  type GitTree,
} from '../scripts/lib/gate-unit-cache-tree.mts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const real = worktreeReader(REPO)

/** The real checkout with `edits` applied (a path mapped to null reads as absent). */
const edited =
  (edits: Readonly<Record<string, string | null>>): BlobReader =>
  paths => {
    const base = real(paths)
    return new Map(
      paths.map(p => {
        if (!(p in edits)) return [p, base.get(p) ?? null] as const
        const text = edits[p]
        return [p, text === null || text === undefined ? null : Buffer.from(text)] as const
      }),
    )
  }

/** `path`'s real text plus a trailing comment line (an edit that keeps every import edge). */
const appended = (path: string): Record<string, string> => {
  const text = real([path]).get(path)
  assert.ok(text, `${path} exists in this checkout`)
  return { [path]: `${text.toString('utf8')}\n// edited\n` }
}

const digest = (lane: string, read: BlobReader = real) => harnessKey(read, lane, {}).digest

test('test lane: selection code, the static runner and unrelated scripts are no input; the runner and preloads are', () => {
  const base = digest('test')
  for (const path of [
    'scripts/run-static-checks.ts',
    'scripts/test-tiers.ts',
    'scripts/handle-leak-baseline.json',
    'scripts/check-unwired.ts',
    // Reached from the tracer only through `import type { Taint }`: erased before the tracer runs.
    'scripts/lib/gate-unit-cache.mts',
  ])
    assert.equal(digest('test', edited(appended(path))), base, `${path} must not key the test lane`)
  for (const path of [
    'scripts/run-fast-tests.sh',
    'scripts/lib/fast-test-runner-driver.mts',
    'scripts/runtime-profile.ts',
    'scripts/lib/leak-detector-preload.ts',
    'scripts/lib/fast-test-cpu-preload.mts',
    'scripts/lib/fast-test-shared-program-hook.mts',
    // Runtime imports of the preloads (loaded before the unit tracer installs, so never traced reads).
    'scripts/lib/gate-unit-metrology.mts',
    'scripts/lib/test-import-trace.mts',
    'scripts/lib/gate-unit-cache-tracer-hooks.mts',
    'scripts/lib/static-program-cache.mts',
  ])
    assert.notEqual(digest('test', edited(appended(path))), base, `${path} must key the test lane`)
  assert.notEqual(digest('test', edited({ 'scripts/run-fast-tests.sh': null })), base, 'absent')
})

test('static lane: the static-check runner keys it; the fast-test runner does not; any other lane takes both', () => {
  const base = digest('static')
  assert.notEqual(digest('static', edited(appended('scripts/run-static-checks.ts'))), base)
  assert.notEqual(digest('static', edited(appended('scripts/lib/static-program-cache.mts'))), base)
  assert.equal(digest('static', edited(appended('scripts/run-fast-tests.sh'))), base)
  assert.equal(digest('static', edited(appended('scripts/lib/leak-detector-preload.ts'))), base)
  const other = digest('fixture-lane')
  assert.notEqual(digest('fixture-lane', edited(appended('scripts/run-static-checks.ts'))), other)
  assert.notEqual(digest('fixture-lane', edited(appended('scripts/run-fast-tests.sh'))), other)
  assert.notEqual(other, base)
  assert.notEqual(other, digest('test'))
})

test('only runtime import edges are followed', () => {
  const root = 'scripts/lib/fast-test-cpu-preload.mts'
  const files: Record<string, string> = {
    [root]: [
      "import type { A } from './type-only.mts'",
      "export type { B } from './type-reexport.mts'",
      "import { type C } from './inline-type.mts'",
      "import { d } from './value.mts'",
      "export { e } from './reexport.mts'",
      "const f = await import('./dynamic.mts')",
      "const g = require('./required.cjs')",
      "import h = require('./import-equals.cjs')",
      "import pkg from 'bare-package'",
    ].join('\n'),
    'scripts/lib/value.mts': "import type { X } from './value-type-only.mts'\nimport './value-side.mts'\n",
  }
  const asked = new Set<string>()
  const read: BlobReader = paths => {
    paths.forEach(p => asked.add(p))
    return new Map(paths.map(p => [p, p in files ? Buffer.from(files[p]!) : null] as const))
  }
  harnessKey(read, 'test', {})
  for (const p of [
    'inline-type.mts',
    'value.mts',
    'reexport.mts',
    'dynamic.mts',
    'required.cjs',
    'import-equals.cjs',
    'value-side.mts',
  ])
    assert.ok(asked.has(`scripts/lib/${p}`), `${p} is a runtime edge`)
  for (const p of ['type-only.mts', 'type-reexport.mts', 'value-type-only.mts'])
    assert.ok(!asked.has(`scripts/lib/${p}`), `${p} is erased before it runs`)
  assert.ok(![...asked].some(p => p.includes('bare-package')), 'bare packages are the toolchain deps')
})

test('verify: an entry is re-derived under the harness of its own unit lane', () => {
  const tree: GitTree = { tree: 'none', entry: () => null, read: real }
  const entry = (unit: string, lane: string) => ({
    unit,
    producer: { tree: 'none' },
    harness: harnessKey(real, lane, {}),
    reads: [],
  })
  assert.equal(verifyAgainstTree(tree, entry('static:--shard 1/4', 'static')), null)
  assert.equal(verifyAgainstTree(tree, entry('test:tests/a.test.ts', 'test')), null)
  assert.equal(verifyAgainstTree(tree, entry('static:--shard 1/4', 'test'))?.reason, 'harness')
  assert.equal(verifyAgainstTree(tree, entry('test:tests/a.test.ts', 'static'))?.reason, 'harness')
})
