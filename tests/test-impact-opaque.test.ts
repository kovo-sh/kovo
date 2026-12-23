/**
 * Test-10x C1 (`scripts/lib/test-impact-opaque.mts` + the URL folder's temp-dir roots): a reached test is a sink for
 * `path` edges, a scoped-routed JSON seeds its direct observers only, `mkdtemp(tmpdir())` imports are external (never
 * an opaque repo wildcard), the reviewed dynamic-import registry narrows run-static-checks (to the gate registry's
 * static_check sites) / serve edges, and the real
 * selector CLI keeps a non-kernel fixture edit on the spine (live-repo bounds: test-impact-kernel-closure.test.ts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildImportGraph } from '../scripts/lib/test-impact-graph.ts'
import {
  directObserverTests,
  reverseReach,
  type ReachScope,
} from '../scripts/lib/test-impact-opaque.mts'
import { resolveUrlAndBarrelEdges } from '../scripts/lib/test-impact-url-barrel.mts'
import { ALWAYS_ON, makeFixture, T, write } from './helpers/test-impact-fixture.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

function scope(
  edges: ReadonlyArray<readonly [from: string, to: string, kind: 'import' | 'path']>,
  changed: readonly string[],
): ReachScope {
  const reverse = new Map<string, string[]>()
  const reverseImport = new Map<string, string[]>()
  for (const [from, to, kind] of edges)
    for (const map of kind === 'import' ? [reverse, reverseImport] : [reverse])
      map.set(to, [...(map.get(to) ?? []), from])
  const tests = new Set(edges.flatMap(([a, b]) => [a, b]).filter(f => f.endsWith('.test.ts')))
  return {
    reverse,
    reverseIndirect: reverse,
    reverseImport,
    changed: new Set(changed),
    tests,
    narrow: undefined,
  }
}

test('reach: a reached test is a path-edge sink; a changed test keeps its path readers', () => {
  const edges = [
    ['tests/a.test.ts', 'src/lib.ts', 'import'],
    ['scripts/runner.ts', 'src/lib.ts', 'import'],
    ['tests/spawner.test.ts', 'scripts/runner.ts', 'path'],
    ['scripts/census.ts', 'tests/a.test.ts', 'path'],
    ['tests/census.test.ts', 'scripts/census.ts', 'import'],
    ['tests/b.test.ts', 'tests/a.test.ts', 'import'],
  ] as const
  const lib = reverseReach(scope(edges, ['src/lib.ts']), ['src/lib.ts'])
  assert.deepEqual(
    [...lib].sort(),
    [
      'scripts/runner.ts',
      'src/lib.ts',
      'tests/a.test.ts',
      'tests/b.test.ts',
      'tests/spawner.test.ts',
    ],
    'a spawned script keeps its path referrers; a reached test only its importers',
  )
  const own = reverseReach(scope(edges, ['tests/a.test.ts']), ['tests/a.test.ts'])
  assert.ok(own.has('tests/census.test.ts'), 'a changed test text reaches the census reading it')
})

test('scoped JSON: direct referrer tests + importers of a direct referrer, never wider closures', () => {
  const s = scope(
    [
      ['scripts/reader.ts', 'scripts/w.json', 'path'],
      ['tests/direct.test.ts', 'scripts/w.json', 'path'],
      ['tests/reader.test.ts', 'scripts/reader.ts', 'import'],
      ['scripts/wider.ts', 'scripts/reader.ts', 'import'],
      ['tests/wider.test.ts', 'scripts/wider.ts', 'import'],
    ],
    ['scripts/w.json'],
  )
  assert.deepEqual(directObserverTests(s, 'scripts/w.json').sort(), [
    'tests/direct.test.ts',
    'tests/reader.test.ts',
  ])
})

test('folder: imports below a mkdtemp(tmpdir()) root are external; a cwd-relative mkdtemp stays opaque', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ti-opaque-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const file = 'scripts/tmp-loader.mts'
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, file),
    [
      "import { mkdtempSync, realpathSync } from 'node:fs'",
      "import { tmpdir } from 'node:os'",
      "import { join } from 'node:path'",
      "import { pathToFileURL } from 'node:url'",
      'export async function load(app: string) {',
      "  const dir = mkdtempSync(join(tmpdir(), 'x-'))",
      "  await import(pathToFileURL(join(dir, app, 'src/app.mjs')).href)",
      "  await import(pathToFileURL(join(realpathSync(mkdtempSync(join(tmpdir(), 'y-'))), 'a.mjs')).href)",
      "  await import(pathToFileURL(join(mkdtempSync('rel-'), 'b.mjs')).href)",
      '}',
      '',
    ].join('\n'),
  )
  const sites = resolveUrlAndBarrelEdges(root, [file]).get(file)?.dynamicSites ?? []
  assert.deepEqual(
    sites.map(s => s.resolutions.map(r => r.kind)),
    [['external'], ['external'], ['opaque']],
  )
})

test('registry: run-static-checks loads the gate registry checks only; serve.ts loads its bundle entries', () => {
  const graph = buildImportGraph(ROOT, ['scripts/run-static-checks.ts', 'scripts/serve.ts'])
  const checks = [...(graph.forward.get('scripts/run-static-checks.ts') ?? [])]
    .filter(([, kind]) => kind === 'import')
    .map(([f]) => f)
  assert.ok(
    checks.includes('scripts/check-empty-catch.ts'),
    'a registry static_check script is an edge',
  )
  assert.ok(
    !checks.includes('scripts/check-kis-flips.mts'),
    'a check-* outside the registry is no edge',
  )
  assert.ok(!checks.includes('scripts/kovo-dispatch.mjs'), 'a non-check script is no scope edge')
  const serve = graph.forward.get('scripts/serve.ts')
  for (const entry of ['src/server.ts', 'src/router.tsx'])
    assert.equal(serve?.get(entry), 'import', `serve.ts -> ${entry}`)
  assert.equal(
    serve?.has('src/components/access-policy-import.tsx'),
    false,
    'no blanket src/ scope',
  )
  for (const f of ['scripts/run-static-checks.ts', 'scripts/serve.ts'])
    assert.equal(graph.opaque.has(f), false, `${f} is not opaque`)
})

test('registry: the bounded model checker loads its family modules only, never all of scripts/lib', () => {
  const registry = 'scripts/lib/clean-twin-bmc-registry.mts'
  const graph = buildImportGraph(ROOT, [registry])
  const loaded = [...(graph.forward.get(registry)?.keys() ?? [])]
  for (const family of ['jwt', 'header'])
    assert.ok(loaded.includes(`scripts/lib/clean-twin-bmc-family-${family}.mts`), loaded.join('\n'))
  assert.deepEqual(
    loaded.filter(f => !f.startsWith('scripts/lib/clean-twin-bmc-family-')),
    [],
  )
  assert.equal(graph.opaque.has(registry), false)
})

test('real process: the selector CLI keeps a non-kernel edit on the spine and a mkdtemp loader non-opaque', t => {
  const root = makeFixture(t)
  write(root, 'tests/kernel-other.test.ts', T(''))
  write(
    root,
    'tests/helpers/launch.ts',
    [
      "import { mkdtempSync } from 'node:fs'",
      "import { tmpdir } from 'node:os'",
      "import { join } from 'node:path'",
      "import { pathToFileURL } from 'node:url'",
      'export async function launch(name: string) {',
      "  const dir = mkdtempSync(join(tmpdir(), 'app-'))",
      "  return import(pathToFileURL(join(dir, name, 'app.mjs')).href)",
      '}',
      '',
    ].join('\n'),
  )
  write(
    root,
    'tests/launch.test.ts',
    T("import { launch } from './helpers/launch.ts'\nvoid launch"),
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_FORCE_FULL: '0',
    KOVO_CACHE_DIR: root,
  }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/lib/test-impact.ts'), '--root', root, '--changed', 'src/c.ts'],
    { cwd: root, env, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout) as {
    mode: string
    kernelTouched: boolean
    alwaysOnTests: string[]
    selectedTests: string[]
    opaqueTests: string[]
  }
  assert.equal(out.mode, 'scoped', r.stdout)
  assert.equal(out.kernelTouched, false)
  for (const s of ALWAYS_ON) assert.ok(out.alwaysOnTests.includes(s), `spine ${s}`)
  assert.equal(
    out.selectedTests.includes('tests/kernel-other.test.ts'),
    false,
    'kernel-* is kernel-lane only',
  )
  assert.ok(out.opaqueTests.includes('tests/opaque.test.ts'), 'the fixture env loader stays opaque')
  assert.equal(
    out.opaqueTests.includes('tests/launch.test.ts'),
    false,
    'a mkdtemp(tmpdir()) loader is external',
  )
})
