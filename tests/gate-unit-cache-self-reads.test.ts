/**
 * Gate unit cache self-reads: the unit tracer's own modules (`test-import-trace`, `gate-unit-cache-tracer-hooks`,
 * `gate-unit-cache-host-paths`), loaded from the checkout's `scripts/lib`, are harness keyed once per lane
 * (`gate-unit-cache-tree.mts` HARNESS_ROOTS), never per-unit reads. A unit's read set holds only what the unit itself
 * read: an unrelated `scripts/lib` edit or addition leaves it a hit, while a unit that really lists `scripts/lib`
 * still misses when a file joins it (soundness twin).
 */
import assert from 'node:assert/strict'
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { runTracedUnit, type Lookup } from '../scripts/lib/gate-unit-cache.mts'
import { harnessKey, type BlobReader } from '../scripts/lib/gate-unit-cache-tree.mts'
import { entries, PATH, twin, type Twin } from './helpers/gate-unit-tracer-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-self-reads-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const TRACER_MODULES = [
  'test-import-trace.mts',
  'gate-unit-cache-tracer-hooks.mts',
  'gate-unit-cache-host-paths.mts',
] as const

/**
 * Run `t`'s unit with the tracer loaded from the twin's harness path (`scripts/lib/*.mts`, verbatim copies of this
 * checkout's), as a real checkout's gate lane loads it. Under an outer traced unit (the gate tracing this very test
 * file) the outer tracer installs first and loads this copy through its resolve hook: still harness, never a read.
 */
function runAtHarnessPath(t: Twin): Lookup {
  for (const m of TRACER_MODULES)
    copyFileSync(join('scripts', 'lib', m), join(t.root, 'scripts', 'lib', m))
  const env = { PATH }
  const spec = { name: 'unit', argv: ['unit.mjs'], env, tempRoots: [], inputs: [], runs: [] }
  const tracer = join(t.root, 'scripts', 'lib', TRACER_MODULES[0])
  const cmd = { tracer, execArgv: [], script: 'unit.mjs', args: [], cwd: t.root, env }
  const r = runTracedUnit(t.session().begin(spec), cmd)
  assert.equal(r.status, 0, t.lines.join('\n'))
  return r.lookup
}

const recordedPaths = (t: Twin): string[] =>
  entries(t).flatMap(f =>
    (
      JSON.parse(readFileSync(join(t.cache, 'gate-unit-cache', f), 'utf8')) as {
        reads: { path?: string }[]
      }
    ).reads.flatMap(r => (r.path === undefined ? [] : [r.path])),
  )

test('a unit records zero tracer / cache self-reads and survives an unrelated scripts/lib edit', () => {
  const t = twin(
    scratch,
    'plain',
    `import { readFileSync } from 'node:fs'\nreadFileSync('fixture.json', 'utf8')\n`,
    {
      'fixture.json': '{"a":1}',
      'scripts/lib/unrelated.mts': 'export const a = 1\n',
    },
  )
  assert.deepEqual(runAtHarnessPath(t), { would: 'miss', reason: 'no_entry' })
  const paths = recordedPaths(t)
  assert.ok(paths.includes('fixture.json'), paths.join('\n'))
  assert.deepEqual(
    paths.filter(
      p => p.includes('test-import-trace') || p.includes('gate-unit-cache') || p === 'scripts/lib',
    ),
    [],
    paths.join(' '),
  )
  writeFileSync(join(t.root, 'scripts', 'lib', 'unrelated.mts'), 'export const a = 2\n')
  writeFileSync(join(t.root, 'scripts', 'lib', 'added.mts'), 'export {}\n')
  assert.equal(runAtHarnessPath(t).would, 'hit', t.lines.join('\n'))
  // A real input still invalidates.
  writeFileSync(join(t.root, 'fixture.json'), '{"a":2}')
  assert.deepEqual(runAtHarnessPath(t), { would: 'miss', reason: 'read_changed:fixture.json' })
})

test('soundness twin: a unit that itself lists scripts/lib keeps the listing and misses when a file joins it', () => {
  const t = twin(
    scratch,
    'lists',
    `import { readdirSync } from 'node:fs'\nreaddirSync('scripts/lib')\n`,
  )
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.ok(recordedPaths(t).includes('scripts/lib'))
  writeFileSync(join(t.root, 'scripts', 'lib', 'added.mts'), 'export {}\n')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:dir:scripts/lib' })
})

test('the tracer modules key every lane harness, so dropping their per-unit reads loses no input', () => {
  const real: BlobReader = paths =>
    new Map(paths.map(p => [p, existsSync(p) ? readFileSync(p) : null] as const))
  const editing =
    (path: string): BlobReader =>
    paths => {
      const m = new Map(real(paths))
      if (m.has(path))
        m.set(path, Buffer.concat([m.get(path) ?? Buffer.alloc(0), Buffer.from('\n// edited\n')]))
      return m
    }
  for (const lane of ['test', 'static', 'fixture-lane'])
    for (const path of [
      'scripts/lib/test-import-trace.mts',
      'scripts/lib/gate-unit-cache-tracer-hooks.mts',
      'scripts/lib/gate-unit-cache-host-paths.mts',
    ])
      assert.notEqual(
        harnessKey(editing(path), lane, {}).digest,
        harnessKey(real, lane, {}).digest,
        `${path} must key the ${lane} lane`,
      )
})
