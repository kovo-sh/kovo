/**
 * Test-Suite 10x W2B graph decouplings: the `run-safety-budgets -> operation-ir` cycle break (the registry re-exports
 * the parse window from the REST codec leaf), symbol-level barrel / facade narrowing wired into `scripts/lib/test-impact.ts`
 * (`scripts/lib/test-impact-barrel-symbols.mts`) with its fail-closed negative controls, and the check-script engine
 * fence (`scripts/check-layer-boundaries.ts` rule 10) beside the text-only coaching-prose ratchet.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { checkScriptEngineImports } from '../scripts/lib/check-script-engine-fence.ts'
import { symbolObservers } from '../scripts/lib/test-impact-barrel-symbols.mts'
import { buildImportGraph, computeImpactedTests } from '../scripts/lib/test-impact.ts'
import { loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { MAX_JSON_PARSE_CHARS as REGISTRY_CHARS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { MAX_JSON_PARSE_CHARS as CODEC_CHARS } from '../src/server/protocol/codecs/rest.ts'
import { MAX_JSON_PARSE_CHARS as IR_CHARS } from '../src/server/protocol/operation-ir.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

function fixtureRepo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-barrel-symbols-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** Commit the fixture as the diff base (`HEAD`): a changed module's pre-change text is its git object there. */
function commitAll(root: string): string {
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
  return root
}
const BASE_HEAD = { kind: 'git', ref: 'HEAD' } as const
const B_DIFF: ReadonlySet<string> = new Set(['src/b.ts'])

function runNode(script: string, args: readonly string[]) {
  const env: NodeJS.ProcessEnv = { ...process.env, NODE_TEST_CONTEXT: '' }
  delete env.KOVO_GATE_BASE_REF
  delete env.KOVO_GATE_FULL
  delete env.KOVO_GATE_FORCE_FULL
  const r = spawnSync(process.execPath, [script, ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    timeout: 30_000,
  })
  if (r.error) throw r.error
  return r
}

test('budgets registry re-exports the parse window from the REST codec leaf, never the operation-ir facade', () => {
  assert.equal(REGISTRY_CHARS, CODEC_CHARS)
  assert.equal(IR_CHARS, CODEC_CHARS)
  const transport = 'src/server/core/budgets/run-safety-budgets-transport.ts'
  const g = buildImportGraph(REPO_ROOT, [transport])
  const closure = new Set([transport])
  for (const stack = [transport]; stack.length > 0;)
    for (const [to, kind] of g.forward.get(stack.pop()!) ?? [])
      if (kind === 'import' && !closure.has(to)) stack.push((closure.add(to), to))
  assert.ok(closure.has('src/server/protocol/codecs/rest.ts'))
  for (const codec of [
    'src/server/protocol/operation-ir.ts',
    'src/server/protocol/codecs/graphql.ts',
    'src/server/protocol/codecs/graphql-ws.ts',
    'src/server/protocol/codecs/jsonrpc-ws.ts',
    'src/server/protocol/codecs/next-action.ts',
    'src/server/protocol/codecs/socketio.ts',
    'src/server/protocol/codecs/trpc.ts',
  ])
    assert.ok(!closure.has(codec), `${transport} must not import ${codec}`)
})

const BARREL_REPO: Readonly<Record<string, string>> = {
  'src/a.ts': 'export const a = 1\n',
  'src/b.ts': 'export function b(): number {\n  return 2\n}\n',
  'src/barrel.ts': "export { a } from './a.ts'\nexport { b } from './b.ts'\n",
  'src/star.ts': "export * from './a.ts'\nexport * from './b.ts'\n",
  // Declaration-only mixed facade: local declarations + re-exports, pure builtin initializers.
  'src/facade.ts': [
    "import { a } from './a.ts'",
    "import { b } from './b.ts'",
    "const KEYS = new Set(['x', 'y'])",
    'const twice = (n: number) => n * 2',
    'export const useA = () => twice(a) + KEYS.size',
    'export const useB = () => b()',
    "export { a } from './a.ts'",
    '',
  ].join('\n'),
  'src/fx-barrel.ts':
    "export { a } from './a.ts'\nexport { b } from './b.ts'\nconsole.log('loaded')\n",
  'src/cycle-1.ts': "export * from './cycle-2.ts'\nexport { b } from './b.ts'\n",
  'src/cycle-2.ts': "export * from './cycle-1.ts'\nexport { a } from './a.ts'\n",
  'src/dyn.ts': "export { a } from './a.ts'\nexport const load = () => import('./b.ts')\n",
  'tests/barrel-a.test.ts': "import { a } from '../src/barrel.ts'\nconsole.log(a)\n",
  'tests/barrel-b.test.ts': "import { b } from '../src/barrel.ts'\nconsole.log(b())\n",
  'tests/star-a.test.ts': "import { a } from '../src/star.ts'\nconsole.log(a)\n",
  'tests/star-b.test.ts': "import { b } from '../src/star.ts'\nconsole.log(b())\n",
  'tests/facade-a.test.ts': "import { useA } from '../src/facade.ts'\nconsole.log(useA())\n",
  'tests/facade-b.test.ts': "import { useB } from '../src/facade.ts'\nconsole.log(useB())\n",
  'tests/ns.test.ts': "import * as all from '../src/barrel.ts'\nconsole.log(all)\n",
  'tests/fx-barrel-a.test.ts': "import { a } from '../src/fx-barrel.ts'\nconsole.log(a)\n",
  'tests/unresolved.test.ts': "import { missing } from '../src/barrel.ts'\nconsole.log(missing)\n",
  'tests/cycle-a.test.ts': "import { a } from '../src/cycle-1.ts'\nconsole.log(a)\n",
  'tests/dyn-a.test.ts': "import { a } from '../src/dyn.ts'\nconsole.log(a)\n",
  'tests/direct-a.test.ts': "import { a } from '../src/a.ts'\nconsole.log(a)\n",
}
const TESTS = Object.keys(BARREL_REPO).filter(f => f.startsWith('tests/'))

/** Fail-closed controls: namespace import, side-effectful barrel, unresolved name, re-export cycle, dynamic import. */
const FAIL_CLOSED = [
  'tests/cycle-a.test.ts',
  'tests/dyn-a.test.ts',
  'tests/fx-barrel-a.test.ts',
  'tests/ns.test.ts',
  'tests/unresolved.test.ts',
]

/** Edit of `b.ts`: its symbol consumers plus every fail-closed control; never an `a`-only consumer. */
const NARROWED_B = [
  'tests/barrel-b.test.ts',
  'tests/cycle-a.test.ts',
  'tests/dyn-a.test.ts',
  'tests/facade-b.test.ts',
  'tests/fx-barrel-a.test.ts',
  'tests/ns.test.ts',
  'tests/star-b.test.ts',
  'tests/unresolved.test.ts',
]

test('pure barrel, export *, and mixed facade narrow to the consumers of the edited symbol', t => {
  const root = commitAll(fixtureRepo(t, BARREL_REPO))
  const observers = symbolObservers(
    root,
    buildImportGraph(root, TESTS),
    ['src/b.ts'],
    BASE_HEAD,
    B_DIFF,
  )
  assert.deepEqual(TESTS.filter(f => observers.has(f)).sort(), NARROWED_B)
  for (const f of ['src/barrel.ts', 'src/star.ts', 'src/facade.ts']) assert.ok(observers.has(f), f)
})

test('side-effectful barrel, namespace import, unresolved name, cycle, and import() always fail closed', t => {
  const root = commitAll(fixtureRepo(t, BARREL_REPO))
  const graph = buildImportGraph(root, TESTS)
  const observers = symbolObservers(root, graph, ['src/b.ts'], BASE_HEAD, B_DIFF)
  for (const f of FAIL_CLOSED) assert.ok(observers.has(f), `${f} must fail closed`)
  // A changed module with a top-level effect is observed by every evaluator, whatever names it imports.
  writeFileSync(join(root, 'src/b.ts'), 'export const b = () => 2\nconsole.log(b())\n')
  const effectful = symbolObservers(root, graph, ['src/b.ts'], BASE_HEAD, B_DIFF)
  for (const f of ['tests/barrel-a.test.ts', 'tests/star-a.test.ts', 'tests/facade-a.test.ts'])
    assert.ok(effectful.has(f), `${f} evaluates an effectful changed module`)
  assert.ok(!effectful.has('tests/direct-a.test.ts'), 'a test never evaluating b.ts stays out')
})

test('export * over a module with an unresolvable export list fails closed (nested star included)', t => {
  const root = fixtureRepo(t, {
    'src/a.ts': 'export const a = 1\n',
    'src/lazy.ts': "export const lazy = () => import('./a.ts')\n",
    'src/outer.ts': "export * from './lazy.ts'\nexport const own = 2\n",
    'src/star-lazy.ts': "export * from './outer.ts'\nexport { a } from './a.ts'\n",
    'tests/star-lazy-a.test.ts': "import { a } from '../src/star-lazy.ts'\nconsole.log(a)\n",
    'tests/star-lazy-own.test.ts': "import { own } from '../src/star-lazy.ts'\nconsole.log(own)\n",
  })
  const tests = ['tests/star-lazy-a.test.ts', 'tests/star-lazy-own.test.ts']
  const graph = buildImportGraph(root, tests)
  const observers = symbolObservers(root, graph, ['src/lazy.ts'], { kind: 'unknown' }, new Set())
  for (const f of tests) assert.ok(observers.has(f), `${f} must fail closed`)
})

test('real process: test-impact CLI selects only symbol observers of a pure leaf edit', t => {
  const root = commitAll(fixtureRepo(t, BARREL_REPO))
  const cli = join(REPO_ROOT, 'scripts/lib/test-impact.ts')
  const args = ['--root', root, '--changed', 'src/b.ts', '--max-ratio', '1', '--base', 'HEAD']
  const r = runNode(cli, args)
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout) as { mode: string; closureTests: string[] }
  assert.equal(out.mode, 'scoped', r.stdout)
  assert.deepEqual(out.closureTests, NARROWED_B)
  // The same selection in-process, plus a data-seeded change keeping its full reach (never narrowed).
  const scoped = computeImpactedTests(root, ['src/a.ts'], {
    maxClosureRatio: 1,
    changeBase: BASE_HEAD,
  })
  assert.ok(!scoped.closureTests.includes('tests/barrel-b.test.ts'), scoped.reason)
  assert.ok(scoped.closureTests.includes('tests/barrel-a.test.ts'), scoped.reason)
})

test('coaching-prose ratchet is text-only: the check-script engine fence has zero live hits', () => {
  const live = checkScriptEngineImports(loadResolverConfig(REPO_ROOT))
  assert.deepEqual(live, [])
})

/** Minimal layer map (the `architecture-anti-entropy-guards` fixture shape) with an `engine` layer. */
const LAYER_MAP = {
  version: 1,
  layers: {
    core: { rank: 1, globs: ['src/server/core/**'] },
    engine: { rank: 2, globs: ['src/server/engine/**'] },
    worker: { globs: ['worker/**'], isolated: true },
  },
  allow: {
    core: { value: ['core'], typeOnly: [] },
    engine: { value: ['core', 'engine'], typeOnly: [] },
    worker: { value: ['worker'], typeOnly: [] },
  },
  workerProtocol: {
    file: 'worker/protocol.ts',
    typeOnlyImporters: ['src/server/runtime/sandbox/**'],
  },
  legacyAssign: {},
  entrypoints: ['worker/**'],
  seams: (
    JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/layer-map.json'), 'utf8')) as {
      seams: unknown
    }
  ).seams,
  fileCaps: { default: 2000, data: [] },
  maxFlatServerFiles: 0,
}

test('real process: check-layer-boundaries fails a check script value-importing src/server/engine/**', t => {
  const root = fixtureRepo(t, {
    'scripts/layer-map.json': JSON.stringify(LAYER_MAP),
    'scripts/layer-baseline.json': JSON.stringify({
      version: 1,
      forbiddenEdges: [],
      layerCycles: [],
      cycleEdges: [],
    }),
    'src/server/core/scope.ts': 'export const SCOPE = 1\n',
    'worker/protocol.ts': 'export interface Msg { id: string }\n',
    'src/server/engine/doctrine.ts': "export const DOCTRINE = 'prose text'\nexport type T = 1\n",
    'scripts/check-bad.mts':
      "import { DOCTRINE } from '../src/server/engine/doctrine.ts'\nconsole.log(DOCTRINE)\n",
    'scripts/check-ok.mts':
      "import type { T } from '../src/server/engine/doctrine.ts'\nexport const t: T = 1\n",
  })
  const cli = join(REPO_ROOT, 'scripts/check-layer-boundaries.ts')
  const bad = runNode(cli, ['--root', root, '--json'])
  assert.equal(bad.status, 1, bad.stderr)
  const report = JSON.parse(bad.stdout) as { violations: Array<{ kind: string; file?: string }> }
  assert.deepEqual(
    report.violations.filter(v => v.kind === 'check-script-engine-import').map(v => v.file),
    ['scripts/check-bad.mts'],
  )
  writeFileSync(
    join(root, 'scripts/check-bad.mts'),
    "const DOCTRINE = 'src/server/engine/doctrine.ts'\n",
  )
  const ok = runNode(cli, ['--root', root, '--json'])
  assert.equal(ok.status, 0, ok.stdout + ok.stderr)
})
