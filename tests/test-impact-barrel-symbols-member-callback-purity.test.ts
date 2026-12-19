/**
 * Proof (P1 candidate 4, fail-open): a callback passed as a PROPERTY ACCESS (`NAMES.map(registry.register)`) or a
 * conditional of names (`NAMES.map(flag ? a : b)`) is INVOKED during evaluation, but `pureArg` only resolves bare
 * identifiers and sends every other shape through `isPureInit`, which treats a property read as a pure value. The
 * changed module is then classed declaration-only, its evaluation is not observed, and a test that only reaches it
 * through a side-effect-only `import './c.ts'` is narrowed out although loading it now runs `register`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import ts from 'typescript-v6'
import { declarationOnly, symbolObservers } from '../scripts/lib/test-impact-barrel-symbols.mts'
import { buildImportGraph } from '../scripts/lib/test-impact.ts'

const parse = (text: string): ts.SourceFile =>
  ts.createSourceFile('c.ts', text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)

const REGISTRY_D = [
  'export const TABLE = new Set<string>()',
  'export const registry = {',
  '  register(k: string): string {',
  '    TABLE.add(k)',
  '    return k',
  '  },',
  '}',
  'export const pick = { a: (k: string) => k, b: (k: string) => k }',
  '',
].join('\n')
const C_BASE = "export const NAMES = ['x', 'y']\nexport const ROUTES = NAMES\n"
const C_EFFECT =
  "import { registry } from './d.ts'\nexport const NAMES = ['x', 'y']\n" +
  'export const ROUTES = NAMES.map(registry.register)\n'
const C_PURE = "export const NAMES = ['x', 'y']\nexport const ROUTES = NAMES.map(k => k.length)\n"
const M = [
  "import './c.ts'",
  "import { TABLE } from './d.ts'",
  'export const lookup = (k: string): boolean => TABLE.has(k)',
  '',
].join('\n')
const TEST = "import { lookup } from '../src/m.ts'\nconsole.log(lookup('x'))\n"

function fixtureRepo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-member-callback-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')))
  for (const args of [
    ['init', '-q'],
    ['add', '-A'],
    ['-c', 'commit.gpgsign=false', 'commit', '-qm', 'base'],
  ])
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: root,
      env,
      stdio: 'ignore',
    })
  return root
}

function observersAfterEdit(t: TestContext, headC: string): Set<string> {
  const root = fixtureRepo(t, {
    'src/c.ts': C_BASE,
    'src/d.ts': REGISTRY_D,
    'src/m.ts': M,
    'tests/lookup.test.ts': TEST,
  })
  writeFileSync(join(root, 'src/c.ts'), headC)
  const graph = buildImportGraph(root, ['tests/lookup.test.ts'])
  return symbolObservers(
    root,
    graph,
    ['src/c.ts'],
    { kind: 'git', ref: 'HEAD' },
    new Set(['src/c.ts']),
  )
}

test('a member-access or conditional callback runs during evaluation: the module is not declaration-only', () => {
  const member =
    "import { registry } from './d.ts'\nexport const R = ['x'].map(registry.register)\n"
  assert.equal(declarationOnly(parse(member)), false, 'xs.map(registry.register) invokes register')
  const cond =
    "import { pick } from './d.ts'\nexport const R = ['x'].map(Math.random() > 0 ? pick.a : pick.b)\n"
  assert.equal(
    declarationOnly(parse(cond)),
    false,
    'xs.map(flag ? pick.a : pick.b) invokes the picked callee',
  )
})

test('side-effect-only import of a changed module that now calls registry.register keeps the test selected', t => {
  const observers = observersAfterEdit(t, C_EFFECT)
  assert.ok(observers.has('src/m.ts'), 'm.ts evaluates c.ts, whose top level now mutates d.TABLE')
  assert.ok(
    observers.has('tests/lookup.test.ts'),
    'the lookup test observes the register side effect',
  )
})

test('clean twin: a pure inline callback edit still narrows the side-effect-only importer out', t => {
  const observers = observersAfterEdit(t, C_PURE)
  assert.ok(
    !observers.has('tests/lookup.test.ts'),
    'pure evaluation of c.ts is unobservable through m.ts',
  )
})
