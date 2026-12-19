/**
 * URL / `pathToFileURL` / named-barrel analyzer (`scripts/lib/test-impact-url-barrel.mts`) and runtime import tracer
 * (`scripts/lib/test-import-trace.mts`): live opaque-source audit, fixture folding per pattern, named-barrel
 * narrowing through `export *`, and real-process CLIs over temp fixture repos.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  auditOpaqueSources,
  narrowedDependents,
  resolveUrlAndBarrelEdges,
  type SpecifierResolution,
} from '../scripts/lib/test-impact-url-barrel.mts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ANALYZER_CLI = join(REPO_ROOT, 'scripts/lib/test-impact-url-barrel.mts')
const TRACE_CLI = join(REPO_ROOT, 'scripts/lib/test-import-trace.mts')

function fixtureRepo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-url-barrel-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** Commit the fixture as the diff base (`HEAD`): a changed module's pre-change text is its git object there. */
function commitAll(root: string): void {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')))
  const git = (...args: string[]): void => {
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: root,
      env,
      stdio: 'ignore',
    })
  }
  git('init', '-q')
  git('add', '-A')
  git('-c', 'commit.gpgsign=false', 'commit', '-qm', 'base')
}
const BASE_HEAD = { kind: 'git', ref: 'HEAD' } as const

function runCli(
  cli: string,
  args: readonly string[],
): { status: number | null; stdout: string; stderr: string } {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, [cli, ...args], { cwd: REPO_ROOT, env, encoding: 'utf8' })
  if (r.error) throw r.error
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

test('live: every script/src non-literal import() site test-impact marks opaque now resolves', () => {
  const audit = auditOpaqueSources(REPO_ROOT)
  assert.deepEqual(audit.remainingScriptSources, [], 'script/src dynamic sources still opaque')
  const scriptSources = audit.opaqueDynamicSources.filter(f => !f.startsWith('tests/'))
  const edges = resolveUrlAndBarrelEdges(REPO_ROOT, scriptSources)
  for (const file of scriptSources) {
    const e = edges.get(file)
    assert.ok(
      e && !e.opaque && e.dynamicSites.length > 0,
      `${file}: resolved non-literal dynamic sites`,
    )
  }
  assert.ok(
    audit.opaqueTestsAfter <= audit.opaqueTestsBefore,
    'resolution never widens the opaque test set',
  )
})

const LOADER_LINES: ReadonlyArray<readonly [string, readonly SpecifierResolution[]]> = [
  ["import { readdirSync } from 'node:fs'", []],
  ["import { dirname, join, resolve } from 'node:path'", []],
  ["import { fileURLToPath, pathToFileURL } from 'node:url'", []],
  ['const HERE = dirname(fileURLToPath(import.meta.url))', []],
  ["const HREF = new URL('./lib/alpha.mjs', import.meta.url).href", []],
  ['await import(HREF)', [{ kind: 'module', target: 'scripts/lib/alpha.mjs' }]],
  [
    "await import(pathToFileURL(resolve(HERE, 'lib/beta.mjs')).href)",
    [{ kind: 'module', target: 'scripts/lib/beta.mts' }],
  ],
  [
    'const lib = (rel: string) => import(new URL(rel, import.meta.url).href)',
    [
      { kind: 'module', target: 'scripts/lib/alpha.mjs' },
      { kind: 'module', target: 'scripts/lib/gamma.mts' },
    ],
  ],
  ["await lib('./lib/alpha.mjs')", []],
  ["await lib('./lib/gamma.mts')", []],
  [
    'await import(`${HREF}?v=${Date.now()}`)',
    [{ kind: 'module', target: 'scripts/lib/alpha.mjs' }],
  ],
  ["await import('./lib/' + 'beta.mts')", [{ kind: 'module', target: 'scripts/lib/beta.mts' }]],
  [
    'export const plugin = (dir: string) => import(pathToFileURL(dir).href)',
    [{ kind: 'caller-supplied', via: 'parameter dir.href' }],
  ],
  [
    'await import(pathToFileURL(resolve(process.argv[2] as string)).href)',
    [{ kind: 'caller-supplied', via: 'process.argv.[index].href' }],
  ],
  [
    "for (const n of readdirSync(join(HERE, 'plugins'))) await import(join(HERE, 'plugins', n, 'index.mts'))",
    [{ kind: 'scope', dir: 'scripts/plugins' }],
  ],
  [
    'await import(process.env.KOVO_FIXTURE_MODULE as string)',
    [{ kind: 'opaque', reason: 'runtime value (process.env.KOVO_FIXTURE_MODULE)' }],
  ],
  ["await import('node:' + 'os')", [{ kind: 'external', specifier: 'node:os' }]],
]

test('fixture: URL, pathToFileURL, helper, query, concat, caller, scope, and data sites fold per pattern', t => {
  const root = fixtureRepo(t, {
    'scripts/loader.mts': `${LOADER_LINES.map(([line]) => line).join('\n')}\n`,
    'scripts/lib/alpha.mjs': 'export const alpha = 1\n',
    'scripts/lib/beta.mts': 'export const beta = 2\n',
    'scripts/lib/gamma.mts': 'export const gamma = 3\n',
    'scripts/plugins/one/index.mts': 'export const one = 1\n',
    'scripts/helper-data.mts': [
      'const load = (rel: string) => import(new URL(rel, import.meta.url).href)',
      "await load('./lib/alpha.mjs')",
      'await load(process.env.KOVO_FIXTURE_REL as string)',
    ].join('\n'),
  })
  const edges = resolveUrlAndBarrelEdges(root, ['scripts/loader.mts', 'scripts/helper-data.mts'])
  const loader = edges.get('scripts/loader.mts')
  assert.ok(loader)
  const byLine = new Map(loader.dynamicSites.map(s => [s.line, s.resolutions]))
  LOADER_LINES.forEach(([line, expected], i) => {
    if (expected.length > 0) assert.deepEqual(byLine.get(i + 1), expected, `line ${i + 1}: ${line}`)
  })
  assert.equal(loader.dynamicSites.length, LOADER_LINES.filter(([, e]) => e.length > 0).length)
  assert.equal(loader.opaque, true, 'one env-derived specifier keeps the file opaque')
  const helper = edges.get('scripts/helper-data.mts')
  assert.ok(helper)
  assert.equal(helper.opaque, true, 'a helper called with a runtime value fails closed')
  assert.ok(
    helper.dynamicSites[0].resolutions.some(
      r => r.kind === 'module' && r.target === 'scripts/lib/alpha.mjs',
    ),
  )
})

const BARREL_REPO: Readonly<Record<string, string>> = {
  'src/a.ts': 'export const a = 1\n',
  'src/b.ts': 'export function b(): number {\n  return 2\n}\n',
  'src/fx.ts': 'export const fx = 3\nObject.assign(globalThis, { fxLoaded: true })\n',
  'src/barrel.ts':
    "export { a } from './a.ts'\nexport { b } from './b.ts'\nexport { fx } from './fx.ts'\n",
  'src/star.ts': "export * from './a.ts'\nexport { b } from './b.ts'\n",
  'src/use-a.ts': "import { a } from './barrel.ts'\nexport const useA = a\n",
  'src/use-b.ts': "import { b } from './barrel.ts'\nexport const useB = b()\n",
  'src/use-ns.ts': "import * as all from './barrel.ts'\nexport const useNs = all\n",
  'src/use-star.ts': "import { b } from './star.ts'\nexport const useStar = b()\n",
}
const CONSUMERS = ['src/use-a.ts', 'src/use-b.ts', 'src/use-ns.ts', 'src/use-star.ts']

test('named barrel: an edit selects only consumers of the edited symbol; export * narrows, effects fail closed', t => {
  const root = fixtureRepo(t, BARREL_REPO)
  commitAll(root)
  assert.deepEqual(narrowedDependents(root, CONSUMERS, 'src/b.ts', BASE_HEAD), [
    'src/use-b.ts',
    'src/use-ns.ts',
    'src/use-star.ts',
  ])
  // `star.ts` re-exports `a` through `export *`: its `b`-only consumer narrows away (resolved export list).
  assert.deepEqual(narrowedDependents(root, CONSUMERS, 'src/a.ts', BASE_HEAD), [
    'src/use-a.ts',
    'src/use-ns.ts',
  ])
  // `fx.ts` has a top-level side effect: every consumer evaluating the barrel observes it.
  assert.deepEqual(narrowedDependents(root, CONSUMERS, 'src/fx.ts', BASE_HEAD), [
    'src/use-a.ts',
    'src/use-b.ts',
    'src/use-ns.ts',
  ])
  assert.deepEqual(narrowedDependents(root, CONSUMERS, 'src/barrel.ts', BASE_HEAD), [
    'src/use-a.ts',
    'src/use-b.ts',
    'src/use-ns.ts',
  ])
  const barrel = resolveUrlAndBarrelEdges(root, ['src/barrel.ts', 'src/star.ts'])
  assert.equal(barrel.get('src/barrel.ts')?.opaque, false)
  assert.equal(barrel.get('src/star.ts')?.opaque, false)
})

test('real process: analyzer CLI audits a fixture repo and answers narrowed-dependent queries', t => {
  const resolvedRoot = fixtureRepo(t, {
    'tests/uses-loader.test.ts': "import '../scripts/loader.mts'\n",
    'scripts/loader.mts':
      "const HREF = new URL('./lib/alpha.mjs', import.meta.url).href\nawait import(HREF)\n",
    'scripts/lib/alpha.mjs': 'export const alpha = 1\n',
  })
  const ok = runCli(ANALYZER_CLI, ['--root', resolvedRoot, '--json'])
  assert.equal(ok.status, 0, ok.stderr)
  const audit = JSON.parse(ok.stdout) as {
    opaqueDynamicSources: string[]
    opaqueTestsAfter: number
  }
  assert.deepEqual(audit.opaqueDynamicSources, ['scripts/loader.mts'])
  assert.equal(audit.opaqueTestsAfter, 0)

  const opaqueRoot = fixtureRepo(t, {
    'tests/uses-env.test.ts': "import '../scripts/env-loader.mts'\n",
    'scripts/env-loader.mts': 'await import(process.env.KOVO_FIXTURE_MODULE as string)\n',
  })
  const bad = runCli(ANALYZER_CLI, ['--root', opaqueRoot])
  assert.equal(bad.status, 1, 'an unresolved script source fails the audit')
  assert.ok(bad.stdout.includes('OPAQUE scripts/env-loader.mts'), bad.stdout)

  const barrelRoot = fixtureRepo(t, BARREL_REPO)
  commitAll(barrelRoot)
  const q = runCli(ANALYZER_CLI, [
    '--root',
    barrelRoot,
    '--changed',
    'src/b.ts',
    '--candidates',
    CONSUMERS.join(','),
    '--base',
    'HEAD',
  ])
  assert.equal(q.status, 0, q.stderr)
  assert.deepEqual(JSON.parse(q.stdout), {
    changed: 'src/b.ts',
    dependents: ['src/use-b.ts', 'src/use-ns.ts', 'src/use-star.ts'],
  })
})

test('real process: test-import-trace records exact runtime ESM, dynamic import, and CJS load edges', t => {
  const root = fixtureRepo(t, {
    'tests/sample.test.mjs': [
      "import { test } from 'node:test'",
      "import { createRequire } from 'node:module'",
      "import { value } from '../lib/dep.mjs'",
      'const require = createRequire(import.meta.url)',
      "test('loads', async () => {",
      "  const legacy = require('../lib/legacy.cjs')",
      "  const lazy = await import('../lib/' + 'lazy.mjs')",
      "  if (value + legacy.n + lazy.k !== 6) throw new Error('unexpected module values')",
      '})',
    ].join('\n'),
    'lib/dep.mjs': "import { inner } from './inner.mjs'\nexport const value = inner\n",
    'lib/inner.mjs': 'export const inner = 1\n',
    'lib/legacy.cjs': 'module.exports = { n: 2 }\n',
    'lib/lazy.mjs': 'export const k = 3\n',
    'lib/unused.mjs': 'export const unused = 0\n',
  })
  const r = runCli(TRACE_CLI, ['--root', root, '--json', 'tests/sample.test.mjs'])
  assert.equal(r.status, 0, r.stderr)
  const [trace] = JSON.parse(r.stdout) as Array<{
    test: string
    status: number
    edges: Array<{ from: string; to: string }>
    modules: string[]
  }>
  assert.equal(trace.status, 0, 'the traced test itself passed')
  assert.deepEqual(trace.edges, [
    { from: '', to: 'tests/sample.test.mjs' },
    { from: 'lib/dep.mjs', to: 'lib/inner.mjs' },
    { from: 'tests/sample.test.mjs', to: 'lib/dep.mjs' },
    { from: 'tests/sample.test.mjs', to: 'lib/lazy.mjs' },
    { from: 'tests/sample.test.mjs', to: 'lib/legacy.cjs' },
  ])
  assert.ok(!trace.modules.includes('lib/unused.mjs'), 'only modules actually loaded are recorded')

  const missing = runCli(TRACE_CLI, ['--root', root, 'tests/missing.test.mjs'])
  assert.equal(missing.status, 1, 'a test that cannot load leaves an incomplete trace: fail closed')
})
