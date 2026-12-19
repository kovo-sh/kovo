/**
 * QA bc0a9429d P1: a change that DELETES a changed module's top-level side effect (a registration call, or an import
 * of an effectful module) leaves a declaration-only head. Its evaluation was still observable at the base, so every
 * test evaluating it stays selected: `symbolObservers` requires purity on BOTH sides (base text = the git object at
 * `merge-base(ref, HEAD)`), and an unreadable base text or unknown base ref fails closed (observable).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type ChangeBase, symbolObservers } from '../scripts/lib/test-impact-barrel-symbols.mts'
import { buildImportGraph } from '../scripts/lib/test-impact.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const GIT_ENV = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)

function write(root: string, files: Readonly<Record<string, string>>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

function git(root: string, ...args: string[]): string {
  const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
  return execFileSync('git', [...id, ...args], { cwd: root, env: GIT_ENV, encoding: 'utf8' }).trim()
}

/** A git fixture: `base` committed, then `head` committed on top. Returns the root and the base sha. */
function twoCommitRepo(
  t: TestContext,
  base: Readonly<Record<string, string>>,
  head: Readonly<Record<string, string>>,
): { root: string; baseSha: string } {
  const root = mkdtempSync(join(tmpdir(), 'kovo-deleted-effect-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(root, base)
  git(root, 'init', '-q')
  git(root, 'add', '-A')
  git(root, 'commit', '-qm', 'base')
  const baseSha = git(root, 'rev-parse', 'HEAD')
  write(root, head)
  git(root, 'add', '-A')
  git(root, 'commit', '-qm', 'head')
  return { root, baseSha }
}

const REGISTRY =
  "export const seen: string[] = []\nexport function registerX(): void {\n  seen.push('x')\n}\n"
const REG_BASE = "import { registerX } from './registry.ts'\nexport const reg = 2\nregisterX()\n"
const REG_HEAD =
  "import { registerX } from './registry.ts'\nexport const reg = 2\nexport { registerX }\n"
const REPO: Readonly<Record<string, string>> = {
  'src/a.ts': 'export const a = 1\n',
  'src/registry.ts': REGISTRY,
  'src/reg.ts': REG_BASE,
  'src/barrel.ts': "export { a } from './a.ts'\nexport { reg } from './reg.ts'\n",
  // Relies on `reg.ts`'s top-level registration: evaluating the barrel fills `seen`.
  'tests/uses-a.test.ts':
    "import { a } from '../src/barrel.ts'\nimport { seen } from '../src/registry.ts'\nconsole.log(a, seen)\n",
  'tests/direct-a.test.ts': "import { a } from '../src/a.ts'\nconsole.log(a)\n",
}
const TESTS = Object.keys(REPO).filter(f => f.startsWith('tests/'))

function observersOf(root: string, changed: string, base: ChangeBase): Set<string> {
  return symbolObservers(root, buildImportGraph(root, TESTS), [changed], base, new Set([changed]))
}

test('a deleted top-level registration keeps every evaluator of the module selected', t => {
  const { root, baseSha } = twoCommitRepo(t, REPO, { 'src/reg.ts': REG_HEAD })
  const observers = observersOf(root, 'src/reg.ts', { kind: 'git', ref: baseSha })
  assert.ok(observers.has('tests/uses-a.test.ts'), 'the registration was observable at the base')
  assert.ok(!observers.has('tests/direct-a.test.ts'), 'a test never evaluating reg.ts stays out')
})

test('a deleted import of an effectful module keeps every evaluator selected', t => {
  const effect = "import { registerX } from './registry.ts'\nregisterX()\n"
  const { root, baseSha } = twoCommitRepo(
    t,
    {
      ...REPO,
      'src/effect.ts': effect,
      'src/reg.ts': "import './effect.ts'\nexport const reg = 2\n",
    },
    { 'src/reg.ts': 'export const reg = 2\n' },
  )
  const observers = observersOf(root, 'src/reg.ts', { kind: 'git', ref: baseSha })
  assert.ok(observers.has('tests/uses-a.test.ts'), 'the base import closure evaluated effect.ts')
})

test('negative control: a module pure at base and head still narrows; unreadable or unknown base fails closed', t => {
  const pure = { ...REPO, 'src/reg.ts': REG_HEAD }
  const { root, baseSha } = twoCommitRepo(t, pure, { 'src/reg.ts': REG_HEAD.replace('= 2', '= 3') })
  const narrowed = observersOf(root, 'src/reg.ts', { kind: 'git', ref: baseSha })
  assert.ok(!narrowed.has('tests/uses-a.test.ts'), 'pure on both sides: evaluation is unobservable')
  assert.ok(observersOf(root, 'src/reg.ts', { kind: 'unknown' }).has('tests/uses-a.test.ts'))
  assert.ok(
    observersOf(root, 'src/reg.ts', { kind: 'git', ref: 'no-such-ref' }).has(
      'tests/uses-a.test.ts',
    ),
  )
  // A module added since the base has no base text: observable.
  const withoutReg = Object.fromEntries(Object.entries(pure).filter(([f]) => f !== 'src/reg.ts'))
  const added = twoCommitRepo(t, withoutReg, { 'src/reg.ts': REG_HEAD })
  const fresh = observersOf(added.root, 'src/reg.ts', { kind: 'git', ref: added.baseSha })
  assert.ok(fresh.has('tests/uses-a.test.ts'), 'no base text: fail closed')
})

test('real process: test-impact --base keeps the test relying on a deleted registration', t => {
  const { root, baseSha } = twoCommitRepo(t, REPO, { 'src/reg.ts': REG_HEAD })
  const env: NodeJS.ProcessEnv = { ...GIT_ENV, NODE_TEST_CONTEXT: '' }
  delete env.KOVO_GATE_FULL
  delete env.KOVO_GATE_FORCE_FULL
  const cli = join(REPO_ROOT, 'scripts/lib/test-impact.ts')
  const r = spawnSync(
    process.execPath,
    [cli, '--root', root, '--base', baseSha, '--max-ratio', '1'],
    {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      timeout: 30_000,
    },
  )
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout) as {
    mode: string
    changedFiles: string[]
    closureTests: string[]
  }
  assert.equal(out.mode, 'scoped', r.stdout)
  assert.deepEqual(out.changedFiles, ['src/reg.ts'])
  assert.deepEqual(out.closureTests, ['tests/uses-a.test.ts'])
})
